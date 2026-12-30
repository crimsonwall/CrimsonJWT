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
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Tests HMAC-based JWT secrets against the bundled common-secrets list plus an optional user
 * wordlist.
 */
public final class JwtCracker {

    private static final Logger LOGGER = LogManager.getLogger(JwtCracker.class);

    private static final List<String> COMMON_SECRETS =
            List.of(
                    "",
                    "secret",
                    "password",
                    "your-256-bit-secret",
                    "super_secret",
                    "supersecret",
                    "mysecret",
                    "my_secret",
                    "jwt_secret",
                    "jwt-secret",
                    "jwtsecret",
                    "SecretKey",
                    "secret_key",
                    "secretkey",
                    "app_secret",
                    "appsecret",
                    "keycloak",
                    "changeit",
                    "changeme",
                    "default",
                    "test",
                    "testing",
                    "123456",
                    "12345678",
                    "123456789",
                    "1234567890",
                    "0123456789",
                    "111111",
                    "000000",
                    "1",
                    "12345",
                    "1234",
                    "123",
                    "12",
                    "admin",
                    "root",
                    "qwerty",
                    "abc123",
                    "letmein",
                    "welcome",
                    "monkey",
                    "dragon",
                    "master",
                    "login",
                    "HS256",
                    "HS512",
                    "RS256",
                    "none",
                    "token",
                    "bearer",
                    "jwt",
                    "auth",
                    "oauth",
                    "shhhhh",
                    "shh",
                    "ssh",
                    "signature",
                    "signing",
                    "signing_key",
                    "signkey",
                    "private_key",
                    "privatekey",
                    "c2VjcmV0",
                    "eW91ci0yNTYtYml0LXNlY3JldA==",
                    "thisisasecret",
                    "this_is_a_secret",
                    "my_secret_key",
                    "mysecretkey",
                    "s3cr3t",
                    "s3cret",
                    "secr3t",
                    "django-insecure",
                    "flask-secret",
                    "spring-secret",
                    "springboot",
                    "node-secret",
                    "express-secret",
                    "keyboard cat",
                    "laravel-secret",
                    "SomeRandomString",
                    "SomeRandomStringSomeRandomString",
                    "dev",
                    "development",
                    "production",
                    "staging",
                    "prod",
                    "stage",
                    "TODO_CHANGE_ME",
                    "TODO",
                    "FIX_ME",
                    "FIXME",
                    "CHANGE_ME",
                    "CHANGETHIS",
                    "REPLACE_ME",
                    "INSECURE",
                    "insecure",
                    "secret123",
                    "secret1234",
                    "secret12345",
                    "password123",
                    "password1234",
                    "qwerty123",
                    "letmein123",
                    "admin123",
                    "root123",
                    "test123",
                    "testing123",
                    "apikey",
                    "api_key",
                    "api-secret",
                    "api_secret",
                    "this is a secret key",
                    "the quick brown fox",
                    "all your base are belong to us",
                    "00000000-0000-0000-0000-000000000000",
                    "12345678-1234-1234-1234-123456789012");

    private static volatile List<String> extraSecrets = List.of();

    private JwtCracker() {}

    /** Replaces the optional user-supplied candidate list loaded from a wordlist. */
    public static void setExtraSecrets(List<String> secrets) {
        extraSecrets = secrets == null ? List.of() : List.copyOf(secrets);
    }

    /** Loads a newline-delimited wordlist file; blank lines and # comments are ignored. */
    public static List<String> loadWordlist(Path path) throws IOException {
        List<String> result = new ArrayList<>();
        for (String line : Files.readAllLines(path, StandardCharsets.UTF_8)) {
            if (line.isEmpty() || line.startsWith("#")) continue;
            result.add(line);
        }
        return result;
    }

    public static Optional<String> crack(JwtRecord record) {
        Set<String> candidates = new LinkedHashSet<>(COMMON_SECRETS);
        candidates.addAll(extraSecrets);
        return crack(record, new ArrayList<>(candidates));
    }

    public static Optional<String> crack(JwtRecord record, List<String> candidates) {
        String alg = record.getAlgorithm();
        if (alg == null || !alg.toUpperCase(Locale.ROOT).startsWith("HS")) {
            return Optional.empty();
        }
        String digestAlgorithm = digestAlgorithm(alg);
        if (digestAlgorithm == null) {
            return Optional.empty();
        }
        String rawToken = record.getRawToken();
        int lastDot = rawToken.lastIndexOf('.');
        if (lastDot < 0) return Optional.empty();
        String signingInput = rawToken.substring(0, lastDot);
        String expectedSignature = rawToken.substring(lastDot + 1);
        byte[] signingBytes = signingInput.getBytes(StandardCharsets.UTF_8);

        int tested = 0;
        for (String candidate : candidates) {
            try {
                byte[] signature =
                        hmac(digestAlgorithm, candidate.getBytes(StandardCharsets.UTF_8), signingBytes);
                String computed = base64UrlEncode(signature);
                if (constantTimeEquals(computed, expectedSignature)) {
                    LOGGER.info(
                            "Cracked JWT {} with candidate #{} (length={})",
                            record.getShortHash(),
                            tested,
                            candidate.length());
                    return Optional.of(candidate);
                }
            } catch (Exception e) {
                LOGGER.debug("Candidate failed: {}", e.getMessage());
            }
            tested++;
        }
        return Optional.empty();
    }

    /** Verifies an HMAC-signed record's signature with the supplied secret. */
    public static boolean verifyHs(JwtRecord record, String secret) {
        String alg = record.getAlgorithm();
        if (alg == null || !alg.toUpperCase(Locale.ROOT).startsWith("HS")) return false;
        String digest = digestAlgorithm(alg);
        if (digest == null) return false;
        String raw = record.getRawToken();
        int lastDot = raw.lastIndexOf('.');
        if (lastDot < 0) return false;
        String signingInput = raw.substring(0, lastDot);
        String expected = raw.substring(lastDot + 1);
        try {
            byte[] sig =
                    hmac(
                            digest,
                            (secret == null ? "" : secret).getBytes(StandardCharsets.UTF_8),
                            signingInput.getBytes(StandardCharsets.UTF_8));
            return constantTimeEquals(base64UrlEncode(sig), expected);
        } catch (Exception e) {
            return false;
        }
    }

    /** Builds a compact JWS using HMAC with the given JSON header/payload and secret. */
    public static String signHs(String alg, String headerJson, String payloadJson, String secret)
            throws Exception {
        String digest = digestAlgorithm(alg);
        if (digest == null) throw new IllegalArgumentException("Unsupported HMAC algorithm: " + alg);
        String headerPart =
                base64UrlEncode(headerJson.getBytes(StandardCharsets.UTF_8));
        String payloadPart =
                base64UrlEncode(payloadJson.getBytes(StandardCharsets.UTF_8));
        String signingInput = headerPart + "." + payloadPart;
        byte[] sig =
                hmac(
                        digest,
                        (secret == null ? "" : secret).getBytes(StandardCharsets.UTF_8),
                        signingInput.getBytes(StandardCharsets.UTF_8));
        return signingInput + "." + base64UrlEncode(sig);
    }

    private static String digestAlgorithm(String jwtAlg) {
        return switch (jwtAlg.toUpperCase(Locale.ROOT)) {
            case "HS256" -> "SHA-256";
            case "HS384" -> "SHA-384";
            case "HS512" -> "SHA-512";
            default -> null;
        };
    }

    /** Manual HMAC so empty keys are supported (SecretKeySpec rejects zero-length keys). */
    private static byte[] hmac(String digestAlgorithm, byte[] key, byte[] data)
            throws Exception {
        MessageDigest md = MessageDigest.getInstance(digestAlgorithm);
        int blockSize = digestAlgorithm.endsWith("512") || digestAlgorithm.endsWith("384") ? 128 : 64;
        byte[] k = key.length > blockSize ? md.digest(key) : key;
        byte[] keyBlock = new byte[blockSize];
        System.arraycopy(k, 0, keyBlock, 0, k.length);
        byte[] ipad = new byte[blockSize];
        byte[] opad = new byte[blockSize];
        for (int i = 0; i < blockSize; i++) {
            ipad[i] = (byte) (keyBlock[i] ^ 0x36);
            opad[i] = (byte) (keyBlock[i] ^ 0x5c);
        }
        md.reset();
        md.update(ipad);
        md.update(data);
        byte[] inner = md.digest();
        md.reset();
        md.update(opad);
        md.update(inner);
        return md.digest();
    }

    private static String base64UrlEncode(byte[] data) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(data);
    }

    private static boolean constantTimeEquals(String a, String b) {
        if (a.length() != b.length()) return false;
        int result = 0;
        for (int i = 0; i < a.length(); i++) {
            result |= a.charAt(i) ^ b.charAt(i);
        }
        return result == 0;
    }
}
