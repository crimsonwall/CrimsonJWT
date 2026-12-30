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
package com.crimsonwall.crimsonjwt.jwt;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collections;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.json.JSONArray;
import org.json.JSONObject;

/**
 * Decodes JWT (JWS) and JWE tokens.
 *
 * <p>Recursion depth in {@link #toMap} and {@link #convert} is bounded at {@value #MAX_DEPTH} and
 * parser errors (including {@link StackOverflowError} from deeply nested JSON) are contained.
 */
public final class JwtDecoder {

    private static final Logger LOGGER = LogManager.getLogger(JwtDecoder.class);
    private static final Base64.Decoder URL_DECODER = Base64.getUrlDecoder();

    /** Maximum nesting depth for JSON conversion to prevent StackOverflowError. */
    private static final int MAX_DEPTH = 32;

    /** Maximum accepted token length; larger strings are rejected before decoding. */
    public static final int MAX_TOKEN_LENGTH = 64 * 1024;

    private JwtDecoder() {}

    public static String hashToken(String rawToken) {
        try {
            var digest = MessageDigest.getInstance("SHA-256");
            byte[] hash = digest.digest(rawToken.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(hash);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }

    /**
     * Decodes a raw JWT token string (JWS 3-part or JWE 5-part).
     *
     * @param rawToken the raw token string
     * @param tld the registrable domain / host where this token was observed
     * @param source the source label
     * @return a JwtRecord, or null if the token cannot be decoded
     */
    public static JwtRecord decode(String rawToken, String tld, String source) {
        if (rawToken == null) return null;
        String token = rawToken.trim();
        if (token.isEmpty() || token.length() > MAX_TOKEN_LENGTH) return null;
        // Keep trailing empty strings so unsigned tokens ("header.payload.") are not rejected.
        String[] parts = token.split("\\.", -1);

        if (parts.length == 5 && !parts[0].isEmpty()) {
            return decodeJwe(token, parts, tld, source);
        }
        if (parts.length != 3 || parts[0].isEmpty() || parts[1].isEmpty()) {
            LOGGER.debug("Skipping token with {} parts (expected 3 or 5)", parts.length);
            return null;
        }

        Map<String, Object> headerFields = decodeJsonPart(parts[0]);
        if (headerFields == null) {
            LOGGER.debug("Could not decode header part of token");
            return null;
        }
        Map<String, Object> payloadFields = decodeJsonPart(parts[1]);
        if (payloadFields == null) {
            LOGGER.debug("Could not decode payload part of token");
            return null;
        }

        String tokenHash = hashToken(token);
        long now = System.currentTimeMillis();
        return new JwtRecord(
                tokenHash, token, headerFields, payloadFields, parts[2], now, tld, source);
    }

    private static JwtRecord decodeJwe(
            String rawToken, String[] parts, String tld, String source) {
        Map<String, Object> headerFields = decodeJsonPart(parts[0]);
        if (headerFields == null) {
            LOGGER.debug("Could not decode JWE protected header");
            return null;
        }
        String tokenHash = hashToken(rawToken);
        long now = System.currentTimeMillis();
        Map<String, Object> emptyPayload = Collections.emptyMap();
        String sigSummary = "JWE:" + parts[1].length() + "ch:" + parts[3].length() + "ch";
        return new JwtRecord(
                tokenHash,
                rawToken,
                headerFields,
                emptyPayload,
                sigSummary,
                now,
                tld,
                source,
                true,
                parts[1].length(),
                parts[3].length());
    }

    private static Map<String, Object> decodeJsonPart(String base64Part) {
        try {
            byte[] decoded = URL_DECODER.decode(base64Part);
            String json = new String(decoded, StandardCharsets.UTF_8);
            JSONObject obj = new JSONObject(json);
            return toMap(obj, 0);
        } catch (Throwable t) {
            // Includes StackOverflowError from hostile deeply nested JSON.
            if (t instanceof InterruptedException) {
                Thread.currentThread().interrupt();
            }
            LOGGER.debug("JSON/base64 decode failed: {} - {}", t.getClass().getSimpleName(), t.getMessage());
            return null;
        }
    }

    private static Map<String, Object> toMap(JSONObject obj, int depth) {
        if (depth > MAX_DEPTH) {
            LOGGER.debug("JSON nesting depth exceeded {} — truncating", MAX_DEPTH);
            Map<String, Object> truncated = new LinkedHashMap<>();
            truncated.put("_truncated", "max depth exceeded");
            return truncated;
        }
        Map<String, Object> map = new LinkedHashMap<>();
        for (String key : obj.keySet()) {
            map.put(key, convert(obj.get(key), depth + 1));
        }
        return map;
    }

    private static Object convert(Object val, int depth) {
        if (depth > MAX_DEPTH) {
            return "_truncated";
        }
        if (val instanceof JSONObject obj) {
            return toMap(obj, depth);
        }
        if (val instanceof JSONArray arr) {
            List<Object> list = new ArrayList<>();
            for (int i = 0; i < arr.length(); i++) {
                list.add(convert(arr.get(i), depth + 1));
            }
            return list;
        }
        return val;
    }
}
