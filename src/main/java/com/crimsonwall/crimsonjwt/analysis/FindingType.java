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

/**
 * Stable catalogue of JWT finding types. Each type supplies the alert identity and remediation
 * metadata used by {@link Finding}, the UI and {@link JwtAlertManager}.
 */
public enum FindingType {
    JWE_DETECTED(
            "jwt-jwe-detected",
            "JWE encrypted token detected",
            0,
            0,
            "No action is required for an encrypted JWE token. Ensure strong algorithms and key management are used.",
            AlertConfidence.HIGH),
    UNSIGNED(
            "jwt-unsigned",
            "Unsigned token",
            347,
            20,
            "Never accept tokens with 'alg: none' or empty signatures. Always verify the signature using the expected algorithm and key.",
            AlertConfidence.HIGH),
    MISSING_ALG(
            "jwt-missing-alg",
            "Missing algorithm header",
            327,
            20,
            "Include and validate an explicit 'alg' header and reject tokens whose algorithm is not on the server allow-list.",
            AlertConfidence.HIGH),
    KID_PATH_TRAVERSAL(
            "jwt-kid-path-traversal",
            "kid contains path traversal characters",
            22,
            20,
            "Validate the 'kid' header against a whitelist of expected key identifiers. Do not use 'kid' as a filesystem path.",
            AlertConfidence.MEDIUM),
    KID_SQL_METACHAR(
            "jwt-kid-sql-meta",
            "kid contains SQL metacharacters",
            89,
            19,
            "Do not concatenate 'kid' into SQL queries. Use parameterised queries and validate key identifiers against a whitelist.",
            AlertConfidence.LOW),
    JKU_PRESENT(
            "jwt-jku-present",
            "jku header present",
            918,
            20,
            "Whitelist allowed key URLs or use static key configuration. Validate the URL scheme, host and TLS certificate chain.",
            AlertConfidence.MEDIUM),
    X5U_PRESENT(
            "jwt-x5u-present",
            "x5u header present",
            918,
            20,
            "Whitelist allowed certificate URLs or use static key configuration. Validate the URL scheme, host and TLS certificate chain.",
            AlertConfidence.MEDIUM),
    EMBEDDED_JWK(
            "jwt-embedded-jwk",
            "Embedded JWK in header",
            347,
            20,
            "Do not accept tokens with embedded JWK keys. Fetch keys only from trusted, pre-configured sources.",
            AlertConfidence.MEDIUM),
    CRIT_PRESENT(
            "jwt-crit-present",
            "crit header present",
            20,
            20,
            "Verify that the application understands and enforces every header listed in 'crit', and rejects unknown critical extensions.",
            AlertConfidence.MEDIUM),
    ALG_CONFUSION_CANDIDATE(
            "jwt-alg-confusion",
            "Algorithm confusion candidate",
            327,
            20,
            "Explicitly whitelist allowed algorithms on the server side and never trust the 'alg' header without verification.",
            AlertConfidence.MEDIUM),
    NO_EXPIRATION(
            "jwt-no-expiration",
            "No expiration claim",
            613,
            20,
            "Set a short expiration time ('exp' claim) appropriate for the use case. Use refresh tokens for longer sessions.",
            AlertConfidence.HIGH),
    EXPIRED_IN_USE(
            "jwt-expired-in-use",
            "Expired token in use",
            613,
            20,
            "Reject expired tokens server-side and allow only a small clock-skew tolerance.",
            AlertConfidence.HIGH),
    INVALID_LIFETIME(
            "jwt-invalid-lifetime",
            "Invalid token lifetime",
            613,
            20,
            "Ensure 'exp' is later than 'iat' and validate the token lifetime on the server.",
            AlertConfidence.HIGH),
    EXCESSIVE_LIFETIME(
            "jwt-excessive-lifetime",
            "Excessive token lifetime",
            613,
            20,
            "Shorten access-token lifetimes and use refresh tokens for long-lived sessions.",
            AlertConfidence.HIGH),
    PASSWORD_IN_PAYLOAD(
            "jwt-password-in-payload",
            "Password in payload",
            312,
            13,
            "Never include passwords or secrets in JWT payloads. JWTs are base64-encoded, not encrypted.",
            AlertConfidence.MEDIUM),
    SSN_IN_PAYLOAD(
            "jwt-ssn-in-payload",
            "SSN in payload",
            312,
            13,
            "Do not include Social Security Numbers or other PII in JWT payloads. Use opaque identifiers instead.",
            AlertConfidence.MEDIUM),
    CREDIT_CARD_IN_PAYLOAD(
            "jwt-credit-card-in-payload",
            "Credit card in payload",
            312,
            13,
            "Payment card data must never be stored in JWT payloads.",
            AlertConfidence.MEDIUM),
    PRIVATE_KEY_IN_PAYLOAD(
            "jwt-private-key-in-payload",
            "Private key in payload",
            321,
            13,
            "Remove private keys from JWT payloads immediately and rotate the exposed key.",
            AlertConfidence.MEDIUM),
    EMAIL_IN_PAYLOAD(
            "jwt-email-in-payload",
            "Email in payload",
            312,
            13,
            "Consider whether an email address is necessary in the token; prefer an opaque user identifier.",
            AlertConfidence.LOW),
    REUSED_ACROSS_DOMAINS(
            "jwt-reused-across-domains",
            "Token reused across domains",
            284,
            20,
            "Scope tokens to a specific audience ('aud') and validate audience on each request. Do not share tokens across unrelated domains.",
            AlertConfidence.MEDIUM),
    BOTH_HEADER_AND_COOKIE(
            "jwt-multiple-placement",
            "Token in both header and cookie",
            200,
            20,
            "Use one consistent token transport. If cookies are used, prefer HttpOnly, Secure and SameSite attributes.",
            AlertConfidence.MEDIUM),
    WEAK_HMAC_SECRET(
            "jwt-weak-hmac-secret",
            "Weak HMAC secret cracked",
            321,
            20,
            "The JWT secret was cracked using a dictionary. Rotate immediately to a cryptographically random secret of at least 256 bits, or move to an asymmetric algorithm (RS256/ES256).",
            AlertConfidence.HIGH),
    JWE_WEAK_ALG(
            "jwt-jwe-weak-alg",
            "Weak JWE algorithm",
            327,
            13,
            "Avoid RSA1_5 for JWE key management; use RSA-OAEP-256 or ECDH-ES with an AEAD content encryption algorithm.",
            AlertConfidence.MEDIUM);

    /** Confidence values mirror ZAP's Alert confidence constants. */
    public enum AlertConfidence {
        LOW,
        MEDIUM,
        HIGH
    }

    private final String alertRef;
    private final String title;
    private final int cweId;
    private final int wascId;
    private final String solution;
    private final AlertConfidence confidence;

    FindingType(
            String alertRef,
            String title,
            int cweId,
            int wascId,
            String solution,
            AlertConfidence confidence) {
        this.alertRef = alertRef;
        this.title = title;
        this.cweId = cweId;
        this.wascId = wascId;
        this.solution = solution;
        this.confidence = confidence;
    }

    public String getAlertRef() {
        return alertRef;
    }

    public String getTitle() {
        return title;
    }

    public int getCweId() {
        return cweId;
    }

    public int getWascId() {
        return wascId;
    }

    public String getSolution() {
        return solution;
    }

    public AlertConfidence getConfidence() {
        return confidence;
    }
}
