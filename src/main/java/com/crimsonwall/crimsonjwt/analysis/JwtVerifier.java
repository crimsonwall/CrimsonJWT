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
import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.util.Base64;
import java.util.Locale;
import org.json.JSONArray;
import org.json.JSONObject;

/** Offline/online JWS signature verification against a secret, PEM public key, JWKS URL or OIDC issuer. */
public final class JwtVerifier {

    public record Result(boolean valid, String message) {}

    private JwtVerifier() {}

    public static Result verify(JwtRecord record, String keyInput, String mode) {
        if (record.isJwe()) {
            return new Result(false, "JWE tokens are encrypted and cannot be signature-verified without the key.");
        }
        String alg = record.getAlgorithm();
        if (alg == null || alg.isBlank()) return new Result(false, "Token has no alg header.");
        if ("none".equalsIgnoreCase(alg) || record.getSignature().isBlank()) {
            return new Result(false, "Token is unsigned (alg: " + alg + ").");
        }
        String key = keyInput == null ? "" : keyInput.trim();
        try {
            if (alg.toUpperCase(Locale.ROOT).startsWith("HS")) {
                return JwtCracker.verifyHs(record, key)
                        ? new Result(true, "HMAC signature valid for alg " + alg)
                        : new Result(false, "HMAC signature is invalid for the supplied secret.");
            }
            if ("PEM".equals(mode) || key.contains("BEGIN PUBLIC KEY")) {
                return verifyWithPublicKey(record, parsePem(key));
            }
            if ("JWKS".equals(mode)) {
                if (!key.startsWith("http://") && !key.startsWith("https://")) {
                    return new Result(false, "Enter a JWKS URL.");
                }
                return verifyWithJwks(record, key);
            }
            if ("OIDC".equals(mode)) {
                String jwksUrl = discoverJwks(key.isBlank() ? record.getIssuer() : key);
                if (jwksUrl == null) {
                    return new Result(false, "Could not discover a JWKS URL from the issuer.");
                }
                return verifyWithJwks(record, jwksUrl);
            }
            if (key.startsWith("http://") || key.startsWith("https://") || key.isEmpty()) {
                if (!key.isEmpty()) {
                    try {
                        return verifyWithJwks(record, key);
                    } catch (Exception ignored) {
                        // fall through to OIDC discovery
                    }
                }
                String jwksUrl = discoverJwks(key.isBlank() ? record.getIssuer() : key);
                if (jwksUrl == null) {
                    return new Result(false, "Could not discover JWKS URL (supply a JWKS URL or PEM key).");
                }
                return verifyWithJwks(record, jwksUrl);
            }
            return new Result(false, "Unsupported verification input. Supply a secret, PEM public key or JWKS URL.");
        } catch (Exception e) {
            return new Result(false, "Verification failed: " + e.getMessage());
        }
    }

    private static String discoverJwks(String issuer) throws Exception {
        if (issuer == null || issuer.isBlank()) return null;
        if (issuer.contains("/jwks")) return issuer;
        String base = issuer.endsWith("/") ? issuer.substring(0, issuer.length() - 1) : issuer;
        String url = base + "/.well-known/openid-configuration";
        String body = httpGet(url);
        JSONObject json = new JSONObject(body);
        return json.optString("jwks_uri", null);
    }

    private static Result verifyWithJwks(JwtRecord record, String jwksUrl) throws Exception {
        String body = httpGet(jwksUrl);
        JSONObject json = new JSONObject(body);
        JSONArray keys = json.optJSONArray("keys");
        if (keys == null || keys.isEmpty()) return new Result(false, "JWKS contains no keys.");
        String kid = record.getHeaderField("kid");
        String alg = record.getAlgorithm();
        for (int i = 0; i < keys.length(); i++) {
            JSONObject jwk = keys.getJSONObject(i);
            String keyKid = jwk.optString("kid", "");
            if (kid != null && !keyKid.isEmpty() && !kid.equals(keyKid)) continue;
            String kty = jwk.optString("kty", "");
            if ("RSA".equals(kty)) {
                PublicKey pk = rsaFromJwk(jwk);
                if (pk != null) {
                    Result r = verifyWithPublicKey(record, pk);
                    if (r.valid()) return r;
                }
            } else if ("EC".equals(kty)) {
                PublicKey pk = ecFromJwk(jwk);
                if (pk != null) {
                    Result r = verifyWithPublicKey(record, pk);
                    if (r.valid()) return r;
                }
            } else if ("oct".equals(kty) && alg != null && alg.toUpperCase(Locale.ROOT).startsWith("HS")) {
                byte[] secret = Base64.getUrlDecoder().decode(jwk.optString("k", ""));
                if (JwtCracker.verifyHs(record, new String(secret, StandardCharsets.UTF_8))) {
                    return new Result(true, "HMAC signature valid using JWKS oct key.");
                }
            }
        }
        return new Result(false, "No JWKS key matched or signature was invalid.");
    }

    private static Result verifyWithPublicKey(JwtRecord record, PublicKey key) throws Exception {
        String alg = record.getAlgorithm().toUpperCase(Locale.ROOT);
        String raw = record.getRawToken();
        int lastDot = raw.lastIndexOf('.');
        String signingInput = raw.substring(0, lastDot);
        byte[] signatureBytes = Base64.getUrlDecoder().decode(raw.substring(lastDot + 1));
        String jca;
        PSSParameterSpec pss = null;
        switch (alg) {
            case "RS256" -> jca = "SHA256withRSA";
            case "RS384" -> jca = "SHA384withRSA";
            case "RS512" -> jca = "SHA512withRSA";
            case "ES256" -> jca = "SHA256withECDSAinP1363Format";
            case "ES384" -> jca = "SHA384withECDSAinP1363Format";
            case "ES512" -> jca = "SHA512withECDSAinP1363Format";
            case "PS256" -> {
                jca = "RSASSA-PSS";
                pss = new PSSParameterSpec("SHA-256", "MGF1", MGF1ParameterSpec.SHA256, 32, 1);
            }
            case "PS384" -> {
                jca = "RSASSA-PSS";
                pss = new PSSParameterSpec("SHA-384", "MGF1", MGF1ParameterSpec.SHA384, 48, 1);
            }
            case "PS512" -> {
                jca = "RSASSA-PSS";
                pss = new PSSParameterSpec("SHA-512", "MGF1", MGF1ParameterSpec.SHA512, 64, 1);
            }
            default -> {
                return new Result(false, "Unsupported algorithm for public-key verification: " + alg);
            }
        }
        Signature verifier = Signature.getInstance(jca);
        if (pss != null) verifier.setParameter(pss);
        verifier.initVerify(key);
        verifier.update(signingInput.getBytes(StandardCharsets.UTF_8));
        boolean ok = verifier.verify(signatureBytes);
        return new Result(ok, ok ? "Signature valid for alg " + alg : "Signature is invalid for the supplied public key.");
    }

    private static PublicKey parsePem(String pem) throws Exception {
        String cleaned =
                pem.replaceAll("-----BEGIN [^-]+-----", "")
                        .replaceAll("-----END [^-]+-----", "")
                        .replaceAll("\\s+", "");
        byte[] der = Base64.getDecoder().decode(cleaned);
        X509EncodedKeySpec spec = new X509EncodedKeySpec(der);
        try {
            return KeyFactory.getInstance("RSA").generatePublic(spec);
        } catch (Exception e) {
            return KeyFactory.getInstance("EC").generatePublic(spec);
        }
    }

    private static PublicKey rsaFromJwk(JSONObject jwk) throws Exception {
        byte[] n = Base64.getUrlDecoder().decode(jwk.getString("n"));
        byte[] e = Base64.getUrlDecoder().decode(jwk.getString("e"));
        RSAPublicKeySpec spec =
                new RSAPublicKeySpec(new BigInteger(1, n), new BigInteger(1, e));
        return KeyFactory.getInstance("RSA").generatePublic(spec);
    }

    private static PublicKey ecFromJwk(JSONObject jwk) throws Exception {
        String crv = jwk.optString("crv", "");
        String stdName =
                switch (crv) {
                    case "P-256" -> "secp256r1";
                    case "P-384" -> "secp384r1";
                    case "P-521" -> "secp521r1";
                    default -> null;
                };
        if (stdName == null) return null;
        AlgorithmParameters params = AlgorithmParameters.getInstance("EC");
        params.init(new ECGenParameterSpec(stdName));
        ECParameterSpec ecSpec = params.getParameterSpec(ECParameterSpec.class);
        byte[] x = Base64.getUrlDecoder().decode(jwk.getString("x"));
        byte[] y = Base64.getUrlDecoder().decode(jwk.getString("y"));
        ECPoint point = new ECPoint(new BigInteger(1, x), new BigInteger(1, y));
        return KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(point, ecSpec));
    }

    private static String httpGet(String url) throws Exception {
        HttpClient client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(8)).build();
        HttpRequest req =
                HttpRequest.newBuilder(URI.create(url))
                        .timeout(Duration.ofSeconds(10))
                        .header("Accept", "application/json")
                        .GET()
                        .build();
        HttpResponse<String> resp = client.send(req, HttpResponse.BodyHandlers.ofString());
        if (resp.statusCode() / 100 != 2) {
            throw new IllegalStateException("HTTP " + resp.statusCode() + " fetching " + url);
        }
        return resp.body();
    }
}
