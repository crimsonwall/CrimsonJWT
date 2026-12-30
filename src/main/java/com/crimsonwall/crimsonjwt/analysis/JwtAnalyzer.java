/*
 * Crimson JWT - JWT Analyser for ZAP.
 *
 * Renico Koen / Crimson Wall / 2026
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.crimsonwall.crimsonjwt.analysis;

import com.crimsonwall.crimsonjwt.jwt.JwtRecord;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Passive security analysis for a single token.
 *
 * <p>Checks are evidence-based: optional claims are not reported, HMAC is not flagged merely for
 * being HMAC, header indicators are downgraded unless they are actually exploitable, and
 * sensitive-data patterns are matched against typed claim values rather than a stringified map.
 */
public final class JwtAnalyzer {

    private static final Logger LOGGER = LogManager.getLogger(JwtAnalyzer.class);

    private static final Pattern SSN_PATTERN =
            Pattern.compile("(?<!\\d)\\d{3}-\\d{2}-\\d{4}(?!\\d)");
    private static final Pattern SSN_FIELD_PATTERN =
            Pattern.compile("^\\d{3}-?\\d{2}-?\\d{4}$");
    private static final Pattern CREDIT_CARD_PATTERN =
            Pattern.compile(
                    "\\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|6(?:011|5[0-9]{2})[0-9]{12}|3[47][0-9]{13}|3(?:0[0-5]|[68][0-9])[0-9]{11}|(?:2131|1800|35\\d{3})\\d{11})\\b");
    private static final Pattern PRIVATE_KEY_PATTERN =
            Pattern.compile("-----BEGIN\\s+(?:RSA\\s+|EC\\s+|OPENSSH\\s+)?PRIVATE\\s+KEY-----");
    private static final Pattern EMAIL_PATTERN =
            Pattern.compile("\\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}\\b");
    private static final Pattern SENSITIVE_KEY_PATTERN =
            Pattern.compile("(?i).*(password|passwd|pwd|passcode|secret|api[_-]?key).*");
    private static final Set<String> SSN_KEYS =
            Set.of("ssn", "social_security", "socialsecurity", "social_security_number");

    private static final long MAX_LIFETIME_SECONDS = 86400;

    private JwtAnalyzer() {}

    /** Backwards-compatible entry point that includes weak-secret cracking. */
    public static List<Finding> analyze(JwtRecord record) {
        return analyze(record, true);
    }

    /**
     * @param record the token to analyse
     * @param crackSecrets whether to run the HMAC dictionary check (can be slow; call off the EDT)
     */
    public static List<Finding> analyze(JwtRecord record, boolean crackSecrets) {
        List<Finding> findings = new ArrayList<>();
        try {
            if (record.isJwe()) {
                checkJwe(record, findings);
                return findings;
            }
            checkAlgorithm(record, findings);
            checkHeaderRisks(record, findings);
            checkClaims(record, findings);
            checkLifetime(record, findings);
            checkSensitiveData(record, findings);
            checkTokenReuse(record, findings);
            checkPlacement(record, findings);
            if (crackSecrets) {
                checkWeakSecret(record, findings);
            }
        } catch (Exception e) {
            LOGGER.debug("Error analyzing JWT {}: {}", record.getShortHash(), e.getMessage());
        }
        return findings;
    }

    private static void checkJwe(JwtRecord record, List<Finding> findings) {
        findings.add(
                new Finding(
                        FindingType.JWE_DETECTED,
                        Severity.INFO,
                        "This is a JSON Web Encryption (JWE) token with 5 parts. The payload is encrypted "
                                + "and cannot be analysed without the decryption key. Only the protected header "
                                + "is readable.",
                        "typ",
                        "JWE"));

        String alg = record.getHeaderField("alg");
        if (alg != null && "RSA1_5".equalsIgnoreCase(alg)) {
            findings.add(
                    new Finding(
                            FindingType.JWE_WEAK_ALG,
                            Severity.MEDIUM,
                            "JWE uses 'RSA1_5' for key management, which is vulnerable to padding-oracle attacks. "
                                    + "Use RSA-OAEP-256 or ECDH-ES instead.",
                            "alg",
                            alg));
        }
    }

    private static void checkAlgorithm(JwtRecord record, List<Finding> findings) {
        String alg = record.getAlgorithm();
        boolean emptySignature = record.getSignature() == null || record.getSignature().isBlank();

        if (alg == null) {
            if (emptySignature) {
                findings.add(
                        new Finding(
                                FindingType.UNSIGNED,
                                Severity.CRITICAL,
                                "Token has no algorithm header and no signature. It can be forged by anyone.",
                                "alg",
                                null));
            } else {
                findings.add(
                        new Finding(
                                FindingType.MISSING_ALG,
                                Severity.HIGH,
                                "Token has no 'alg' header. Verification libraries may fall back to unsafe defaults.",
                                "alg",
                                null));
            }
            return;
        }

        if ("none".equalsIgnoreCase(alg) || emptySignature) {
            findings.add(
                    new Finding(
                            FindingType.UNSIGNED,
                            Severity.CRITICAL,
                            "Token has no signature ('alg: "
                                    + alg
                                    + "' or empty signature) and can be forged by anyone.",
                            "alg",
                            alg));
        }

        // HMAC is not itself a weakness; the dictionary check flags actually weak secrets.
        if (alg.toUpperCase(Locale.ROOT).startsWith("RS")) {
            String jku = record.getHeaderField("jku");
            String x5u = record.getHeaderField("x5u");
            if (jku != null || x5u != null) {
                findings.add(
                        new Finding(
                                FindingType.ALG_CONFUSION_CANDIDATE,
                                Severity.LOW,
                                "Token uses an RSA algorithm together with a key URL header (jku/x5u). "
                                        + "Verify the server pins its own key and does not accept attacker-supplied keys.",
                                jku != null ? "jku" : "x5u",
                                jku != null ? jku : x5u));
            }
        }
    }

    private static void checkHeaderRisks(JwtRecord record, List<Finding> findings) {
        String kid = record.getHeaderField("kid");
        if (kid != null) {
            if (kid.contains("../") || kid.contains("..\\") || kid.contains("\\") || kid.indexOf('\0') >= 0) {
                findings.add(
                        new Finding(
                                FindingType.KID_PATH_TRAVERSAL,
                                Severity.MEDIUM,
                                "kid contains path traversal or null-byte characters. If the server maps kid "
                                        + "to a key file, an attacker may be able to load arbitrary keys.",
                                "kid",
                                kid));
            }
            String lower = kid.toLowerCase(Locale.ROOT);
            if (kid.contains("'") || kid.contains("\"") || lower.contains(" or ") || kid.contains("--")) {
                findings.add(
                        new Finding(
                                FindingType.KID_SQL_METACHAR,
                                Severity.LOW,
                                "kid contains SQL metacharacters. This is an indicator only; test whether the server "
                                        + "uses kid unsafely in key lookup queries.",
                                "kid",
                                kid));
            }
        }

        String jku = record.getHeaderField("jku");
        if (jku != null) {
            findings.add(
                    new Finding(
                            FindingType.JKU_PRESENT,
                            Severity.LOW,
                            "Token includes a 'jku' (JWK Set URL) header pointing to "
                                    + jku
                                    + ". If the server fetches attacker-controlled URLs this enables key "
                                    + "confusion or SSRF. Confirm server-side allow-listing.",
                            "jku",
                            jku));
        }

        String x5u = record.getHeaderField("x5u");
        if (x5u != null) {
            findings.add(
                    new Finding(
                            FindingType.X5U_PRESENT,
                            Severity.LOW,
                            "Token includes an 'x5u' (X.509 URL) header pointing to "
                                    + x5u
                                    + ". Confirm the server allow-lists certificate URLs.",
                            "x5u",
                            x5u));
        }

        Object jwk = record.getHeaderFieldObject("jwk");
        if (jwk != null) {
            findings.add(
                    new Finding(
                            FindingType.EMBEDDED_JWK,
                            Severity.MEDIUM,
                            "Token embeds a 'jwk' key in its header. If the server trusts it, an attacker can "
                                    + "self-sign tokens.",
                            "jwk",
                            "<key data>"));
        }

        String crit = record.getHeaderField("crit");
        if (crit != null) {
            findings.add(
                    new Finding(
                            FindingType.CRIT_PRESENT,
                            Severity.INFO,
                            "Token uses a 'crit' (critical) header. Confirm that the application rejects "
                                    + "unrecognised critical extensions.",
                            "crit",
                            crit));
        }
    }

    private static void checkClaims(JwtRecord record, List<Finding> findings) {
        Long exp = record.getExpires();
        if (exp == null) {
            findings.add(
                    new Finding(
                            FindingType.NO_EXPIRATION,
                            Severity.MEDIUM,
                            "Token has no 'exp' (expiration) claim and does not expire. This increases the "
                                    + "impact of token theft.",
                            "exp",
                            null));
        } else if (record.isExpiredAt(record.getLastSeenEpochMs())) {
            findings.add(
                    new Finding(
                            FindingType.EXPIRED_IN_USE,
                            Severity.MEDIUM,
                            "Token was observed in traffic after its expiry time (exp: "
                                    + exp
                                    + "). The application may not be validating expiration.",
                            "exp",
                            exp));
        }
    }

    private static void checkLifetime(JwtRecord record, List<Finding> findings) {
        Long iat = record.getIssuedAt();
        Long exp = record.getExpires();
        if (iat == null || exp == null) return;
        long lifetime = exp - iat;
        if (lifetime <= 0) {
            findings.add(
                    new Finding(
                            FindingType.INVALID_LIFETIME,
                            Severity.MEDIUM,
                            "Token expiration (" + exp + ") is not later than issued-at (" + iat + ").",
                            "exp",
                            exp));
        } else if (lifetime > MAX_LIFETIME_SECONDS) {
            findings.add(
                    new Finding(
                            FindingType.EXCESSIVE_LIFETIME,
                            Severity.LOW,
                            "Token has a lifetime of "
                                    + (lifetime / 3600)
                                    + " hours. Long-lived tokens increase exposure if captured.",
                            "exp",
                            exp));
        }
    }

    private static void checkSensitiveData(JwtRecord record, List<Finding> findings) {
        boolean[] seen = new boolean[FindingType.values().length];
        scanSensitiveValues(record.getPayloadFields(), "", findings, seen);
    }

    private static void scanSensitiveValues(
            Object value, String fieldPath, List<Finding> findings, boolean[] seen) {
        if (value instanceof Map<?, ?> map) {
            for (Map.Entry<?, ?> e : map.entrySet()) {
                String key = e.getKey() == null ? "" : e.getKey().toString();
                String path = fieldPath.isEmpty() ? key : fieldPath + "." + key;
                scanSensitiveValues(e.getValue(), path, findings, seen);
            }
            return;
        }
        if (value instanceof Iterable<?> iter) {
            for (Object o : iter) {
                scanSensitiveValues(o, fieldPath, findings, seen);
            }
            return;
        }
        if (!(value instanceof String text) || text.isEmpty()) {
            return;
        }

        String lowerKey = fieldPath.toLowerCase(Locale.ROOT);
        String lastKey = lowerKey.contains(".")
                ? lowerKey.substring(lowerKey.lastIndexOf('.') + 1)
                : lowerKey;

        if (!seen[FindingType.PASSWORD_IN_PAYLOAD.ordinal()]
                && SENSITIVE_KEY_PATTERN.matcher(lastKey).matches()
                && !text.isBlank()
                && !"client_id".equals(lastKey)) {
            seen[FindingType.PASSWORD_IN_PAYLOAD.ordinal()] = true;
            findings.add(
                    new Finding(
                            FindingType.PASSWORD_IN_PAYLOAD,
                            Severity.MEDIUM,
                            "Claim '" + fieldPath + "' appears to contain a secret or password. JWTs are "
                                    + "base64-encoded, not encrypted.",
                            fieldPath,
                            "<redacted>"));
        }

        if (!seen[FindingType.PRIVATE_KEY_IN_PAYLOAD.ordinal()]
                && PRIVATE_KEY_PATTERN.matcher(text).find()) {
            seen[FindingType.PRIVATE_KEY_IN_PAYLOAD.ordinal()] = true;
            findings.add(
                    new Finding(
                            FindingType.PRIVATE_KEY_IN_PAYLOAD,
                            Severity.HIGH,
                            "Claim '" + fieldPath + "' contains a private key.",
                            fieldPath,
                            "<private key detected>"));
        }

        if (!seen[FindingType.SSN_IN_PAYLOAD.ordinal()]
                && ((SSN_PATTERN.matcher(text).find() && SSN_FIELD_PATTERN.matcher(text).matches())
                        || (SSN_KEYS.contains(lastKey) && SSN_FIELD_PATTERN.matcher(text).matches()))) {
            seen[FindingType.SSN_IN_PAYLOAD.ordinal()] = true;
            findings.add(
                    new Finding(
                            FindingType.SSN_IN_PAYLOAD,
                            Severity.MEDIUM,
                            "Claim '" + fieldPath + "' appears to contain a Social Security Number.",
                            fieldPath,
                            "<SSN detected>"));
        }

        if (!seen[FindingType.CREDIT_CARD_IN_PAYLOAD.ordinal()]
                && CREDIT_CARD_PATTERN.matcher(text).find()
                && passesLuhn(text)) {
            seen[FindingType.CREDIT_CARD_IN_PAYLOAD.ordinal()] = true;
            findings.add(
                    new Finding(
                            FindingType.CREDIT_CARD_IN_PAYLOAD,
                            Severity.MEDIUM,
                            "Claim '" + fieldPath + "' appears to contain a payment card number.",
                            fieldPath,
                            "<credit card detected>"));
        }

        if (!seen[FindingType.EMAIL_IN_PAYLOAD.ordinal()] && EMAIL_PATTERN.matcher(text).find()) {
            seen[FindingType.EMAIL_IN_PAYLOAD.ordinal()] = true;
            findings.add(
                    new Finding(
                            FindingType.EMAIL_IN_PAYLOAD,
                            Severity.LOW,
                            "Claim '" + fieldPath + "' contains an email address. Consider whether this PII is "
                                    + "necessary in the token.",
                            fieldPath,
                            "<email detected>"));
        }
    }

    private static boolean passesLuhn(String text) {
        String digits = text.replaceAll("[^0-9]", "");
        if (digits.length() < 12) return false;
        int sum = 0;
        boolean doubleDigit = false;
        for (int i = digits.length() - 1; i >= 0; i--) {
            int d = digits.charAt(i) - '0';
            if (doubleDigit) {
                d *= 2;
                if (d > 9) d -= 9;
            }
            sum += d;
            doubleDigit = !doubleDigit;
        }
        return sum % 10 == 0;
    }

    private static void checkTokenReuse(JwtRecord record, List<Finding> findings) {
        Set<String> tlds = record.getTlds();
        if (tlds.size() > 1) {
            findings.add(
                    new Finding(
                            FindingType.REUSED_ACROSS_DOMAINS,
                            Severity.LOW,
                            "The same token has been observed on multiple domains: "
                                    + String.join(", ", tlds)
                                    + ". This may indicate token scope leakage or cross-domain reuse.",
                            "domains",
                            String.join(", ", tlds)));
        }
    }

    private static void checkPlacement(JwtRecord record, List<Finding> findings) {
        Set<String> sources = record.getSources();
        boolean hasHeader = false;
        boolean hasCookie = false;
        for (String source : sources) {
            if (source.contains("header")) hasHeader = true;
            if (source.contains("cookie")) hasCookie = true;
        }
        if (hasHeader && hasCookie) {
            findings.add(
                    new Finding(
                            FindingType.BOTH_HEADER_AND_COOKIE,
                            Severity.INFO,
                            "Token has been observed in both a header and a cookie. This may indicate redundant "
                                    + "token handling or increased attack surface.",
                            "sources",
                            String.join(", ", sources)));
        }
    }

    private static void checkWeakSecret(JwtRecord record, List<Finding> findings) {
        String alg = record.getAlgorithm();
        if (alg == null || !alg.toUpperCase(Locale.ROOT).startsWith("HS")) {
            return;
        }
        try {
            var cracked = JwtCracker.crack(record);
            if (cracked.isPresent()) {
                String secret = cracked.get();
                findings.add(
                        new Finding(
                                FindingType.WEAK_HMAC_SECRET,
                                Severity.CRITICAL,
                                "Token uses "
                                        + alg
                                        + " and the secret was cracked: '"
                                        + (secret.isEmpty() ? "(empty string)" : secret)
                                        + "'. An attacker can forge arbitrary tokens with this secret.",
                                "alg",
                                secret));
            }
        } catch (Exception e) {
            LOGGER.debug("Secret cracking failed for {}: {}", record.getShortHash(), e.getMessage());
        }
    }
}
