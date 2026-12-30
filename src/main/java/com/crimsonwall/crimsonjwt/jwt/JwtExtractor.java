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

import com.crimsonwall.crimsonjwt.util.DomainUtil;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.json.JSONArray;
import org.json.JSONObject;
import org.parosproxy.paros.network.HttpMessage;

/**
 * Extracts JWT tokens from HTTP messages or lightweight {@link MessageSnapshot}s.
 */
public final class JwtExtractor {

    private static final Logger LOGGER = LogManager.getLogger(JwtExtractor.class);

    /** Matches JWS tokens, including unsigned tokens with an empty signature. */
    private static final Pattern JWS_PATTERN =
            Pattern.compile(
                    "(?<![A-Za-z0-9_-])ey[A-Za-z0-9_-]{2,4096}\\.[A-Za-z0-9_-]{1,4096}\\.[A-Za-z0-9_-]{0,4096}(?![A-Za-z0-9_-]|\\.[A-Za-z0-9_-])");

    /** Matches JWE tokens (protected header + 4 parts). */
    private static final Pattern JWE_PATTERN =
            Pattern.compile(
                    "(?<![A-Za-z0-9_-])ey[A-Za-z0-9_-]{2,4096}\\.[A-Za-z0-9_-]*\\.[A-Za-z0-9_-]*\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+(?![A-Za-z0-9_-])");

    private static final Set<String> DEFAULT_TOKEN_NAMES =
            Set.of(
                    "token",
                    "access_token",
                    "id_token",
                    "jwt",
                    "refresh_token",
                    "auth",
                    "accesstoken",
                    "idtoken",
                    "refreshtoken",
                    "id_token_token");

    private static final int MAX_JSON_DEPTH = 32;
    private static final int MAX_JSON_VALUES = 10_000;

    public static final int DEFAULT_MAX_BODY_BYTES = 2 * 1024 * 1024;

    private JwtExtractor() {}

    /** Extra token parameter/field names configured by the user. */
    public static final class CustomNames {
        public static final CustomNames EMPTY = new CustomNames(Set.of());

        private final Set<String> names;

        public CustomNames(Set<String> names) {
            Set<String> lowered = new LinkedHashSet<>();
            if (names != null) {
                for (String n : names) {
                    if (n != null && !n.isBlank()) lowered.add(n.trim().toLowerCase(Locale.ROOT));
                }
            }
            this.names = Set.copyOf(lowered);
        }

        public static CustomNames fromCsv(String csv) {
            if (csv == null || csv.isBlank()) return EMPTY;
            Set<String> s = new LinkedHashSet<>();
            for (String part : csv.split(",")) {
                if (!part.isBlank()) s.add(part.trim());
            }
            return new CustomNames(s);
        }

        boolean matches(String name) {
            if (name == null) return false;
            String lower = name.toLowerCase(Locale.ROOT);
            return DEFAULT_TOKEN_NAMES.contains(lower) || names.contains(lower);
        }

        boolean isCustom(String name) {
            return name != null && names.contains(name.trim().toLowerCase(Locale.ROOT));
        }
    }

    public static List<ExtractedJwt> extract(HttpMessage msg) {
        MessageSnapshot snapshot =
                MessageSnapshot.capture(msg, DEFAULT_MAX_BODY_BYTES, CustomNames.EMPTY);
        return extract(snapshot, CustomNames.EMPTY);
    }

    public static List<ExtractedJwt> extract(MessageSnapshot snapshot, CustomNames customNames) {
        List<ExtractedJwt> results = new ArrayList<>();
        Set<String> seen = new HashSet<>();

        String tld = DomainUtil.extractRegistrableDomain(snapshot.getHost());
        String method = snapshot.getMethod();
        String uri = snapshot.getUri();

        extractFromHeaders(
                snapshot.getRequestHeaders(),
                false,
                tld,
                method,
                uri,
                customNames,
                results,
                seen);
        extractFromHeaders(
                snapshot.getResponseHeaders(),
                true,
                tld,
                method,
                uri,
                customNames,
                results,
                seen);
        extractFromCookies(
                snapshot.getRequestHeaders(), tld, method, uri, customNames, results, seen);
        extractFromSetCookie(
                snapshot.getResponseHeaders(), tld, method, uri, customNames, results, seen);
        extractFromQuery(
                snapshot.getQuery(), tld, method, uri, customNames, results, seen);

        extractFromBody(
                snapshot.getRequestBody(),
                "request-body",
                tld,
                method,
                uri,
                customNames,
                results,
                seen);
        extractFromBody(
                snapshot.getResponseBody(),
                "response-body",
                tld,
                method,
                uri,
                customNames,
                results,
                seen);
        if (!results.isEmpty()) {
            for (ExtractedJwt ej : results) {
                ej.record.setRequestTemplateIfAbsent(
                        snapshot.getMethod(),
                        snapshot.getUri(),
                        snapshot.getRequestHeaders(),
                        snapshot.getRequestBody());
            }
        }
        return results;
    }

    public static String getContentType(String headerValue) {
        if (headerValue == null) return "";
        int semi = headerValue.indexOf(';');
        if (semi >= 0) headerValue = headerValue.substring(0, semi);
        return headerValue.trim().toLowerCase(Locale.ROOT);
    }

    public static boolean isAllowedContentType(String contentType) {
        if (contentType == null || contentType.isEmpty()) return true;
        if (contentType.startsWith("application/json")
                || contentType.startsWith("application/jwt")
                || contentType.startsWith("application/x-www-form-urlencoded")
                || contentType.startsWith("text/")
                || (contentType.startsWith("application/") && contentType.endsWith("+json"))) {
            return true;
        }
        return false;
    }

    private static void extractFromHeaders(
            List<MessageSnapshot.Header> headers,
            boolean response,
            String tld,
            String method,
            String uri,
            CustomNames customNames,
            List<ExtractedJwt> results,
            Set<String> seen) {
        for (MessageSnapshot.Header header : headers) {
            String name = header.name();
            String value = header.value();
            if (value == null) continue;
            String lowerName = name == null ? "" : name.toLowerCase(Locale.ROOT);
            if (lowerName.equals("set-cookie")) {
                continue; // handled separately
            }
            if (lowerName.equals("cookie")) {
                continue; // handled by extractFromCookies with the proper source label
            }
            if (lowerName.equals("authorization")) {
                String trimmed = value.trim();
                if (trimmed.toLowerCase(Locale.ROOT).startsWith("bearer ")) {
                    String token = stripQuotes(trimmed.substring(7).trim());
                    addIfUnique(token, tld, method, uri, "authorization-header", results, seen);
                }
                matchJwt(value, tld, method, uri, "authorization-header", results, seen);
                continue;
            }
            if (customNames.matches(name)) {
                String token = stripQuotes(value.trim());
                addIfUnique(token, tld, method, uri, "header:" + name, results, seen);
            }
            String source = (response ? "response-header:" : "header:") + name;
            matchJwt(value, tld, method, uri, source, results, seen);
        }
    }

    private static void extractFromCookies(
            List<MessageSnapshot.Header> headers,
            String tld,
            String method,
            String uri,
            CustomNames customNames,
            List<ExtractedJwt> results,
            Set<String> seen) {
        for (MessageSnapshot.Header header : headers) {
            if (header.name() == null || !header.name().equalsIgnoreCase("Cookie")) continue;
            for (String cookie : header.value().split(";")) {
                String trimmed = cookie.trim();
                int eq = trimmed.indexOf('=');
                if (eq < 0) continue;
                String name = trimmed.substring(0, eq).trim();
                String rawValue = trimmed.substring(eq + 1).trim();
                String value = stripQuotes(rawValue);
                extractCookieValue(name, value, tld, method, uri, customNames, results, seen);
                if (value.indexOf('%') >= 0) {
                    String decoded = urlDecodeSafe(value);
                    if (decoded != null && !decoded.equals(value)) {
                        extractCookieValue(name, decoded, tld, method, uri, customNames, results, seen);
                    }
                }
            }
        }
    }

    private static void extractCookieValue(
            String name,
            String value,
            String tld,
            String method,
            String uri,
            CustomNames customNames,
            List<ExtractedJwt> results,
            Set<String> seen) {
        if (customNames.matches(name)) {
            addIfUnique(value, tld, method, uri, "cookie:" + name, results, seen);
        }
        matchJwt(value, tld, method, uri, "cookie", results, seen);
    }

    private static void extractFromSetCookie(
            List<MessageSnapshot.Header> headers,
            String tld,
            String method,
            String uri,
            CustomNames customNames,
            List<ExtractedJwt> results,
            Set<String> seen) {
        for (MessageSnapshot.Header header : headers) {
            if (header.name() == null || !header.name().equalsIgnoreCase("Set-Cookie")) continue;
            String value = header.value();
            if (value == null) continue;
            int semi = value.indexOf(';');
            String nvPair = semi >= 0 ? value.substring(0, semi) : value;
            int eq = nvPair.indexOf('=');
            if (eq < 0) continue;
            String name = nvPair.substring(0, eq).trim();
            String rawValue = stripQuotes(nvPair.substring(eq + 1).trim());
            extractCookieValue(
                    name, rawValue, tld, method, uri, customNames, results, seen);
            if (rawValue.indexOf('%') >= 0) {
                String decoded = urlDecodeSafe(rawValue);
                if (decoded != null && !decoded.equals(rawValue)) {
                    extractCookieValue(
                            name, decoded, tld, method, uri, customNames, results, seen);
                }
            }
        }
    }

    private static void extractFromQuery(
            String query,
            String tld,
            String method,
            String uri,
            CustomNames customNames,
            List<ExtractedJwt> results,
            Set<String> seen) {
        if (query == null || query.isEmpty()) return;
        for (String param : query.split("&")) {
            int eq = param.indexOf('=');
            if (eq < 0) continue;
            String rawName = param.substring(0, eq);
            String rawValue = param.substring(eq + 1);
            String name = urlDecodeSafe(rawName);
            String value = urlDecodeSafe(rawValue);
            if (name == null) name = rawName;
            if (value == null) value = rawValue;
            if (customNames.matches(name)) {
                addIfUnique(value.trim(), tld, method, uri, "query:" + name, results, seen);
            }
            matchJwt(value, tld, method, uri, "query", results, seen);
            if (!rawValue.equals(value)) {
                matchJwt(rawValue, tld, method, uri, "query", results, seen);
            }
        }
    }

    private static void extractFromBody(
            String body,
            String source,
            String tld,
            String method,
            String uri,
            CustomNames customNames,
            List<ExtractedJwt> results,
            Set<String> seen) {
        if (body == null || body.isBlank()) return;
        String trimmed = body.trim();
        if (trimmed.startsWith("{") || trimmed.startsWith("[")) {
            try {
                int[] budget = {MAX_JSON_VALUES};
                if (trimmed.startsWith("{")) {
                    JSONObject obj = new JSONObject(trimmed);
                    extractFromJsonValue(
                            obj, "", 0, source, tld, method, uri, customNames, results, seen, budget);
                } else {
                    JSONArray arr = new JSONArray(trimmed);
                    extractFromJsonValue(
                            arr, "", 0, source, tld, method, uri, customNames, results, seen, budget);
                }
                return;
            } catch (Throwable t) {
                if (t instanceof InterruptedException) Thread.currentThread().interrupt();
                // not valid JSON; fall through to regex/form scanning
            }
        }
        // Form-urlencoded values may be percent-encoded; decode values individually.
        if (trimmed.indexOf('=') > 0 && trimmed.indexOf('{') != 0) {
            boolean any = false;
            for (String pair : trimmed.split("&")) {
                int eq = pair.indexOf('=');
                if (eq <= 0) continue;
                String rawName = pair.substring(0, eq);
                String rawValue = pair.substring(eq + 1);
                if (rawName.contains(" ") || rawName.contains("\n")) continue;
                any = true;
                String name = urlDecodeSafe(rawName);
                String value = urlDecodeSafe(rawValue);
                if (name == null) name = rawName;
                if (value == null) value = rawValue;
                if (customNames.matches(name)) {
                    addIfUnique(value.trim(), tld, method, uri, source + ":" + name, results, seen);
                }
                matchJwt(value, tld, method, uri, source + ":" + name, results, seen);
            }
            if (any) {
                matchJwt(body, tld, method, uri, source, results, seen);
                return;
            }
        }
        matchJwt(body, tld, method, uri, source, results, seen);
    }

    private static void extractFromJsonValue(
            Object value,
            String keyPath,
            int depth,
            String source,
            String tld,
            String method,
            String uri,
            CustomNames customNames,
            List<ExtractedJwt> results,
            Set<String> seen,
            int[] budget) {
        if (depth > MAX_JSON_DEPTH || budget[0] <= 0) return;
        if (value instanceof JSONObject obj) {
            for (String key : obj.keySet()) {
                if (budget[0]-- <= 0) return;
                Object val = obj.opt(key);
                String path = keyPath.isEmpty() ? key : keyPath + "." + key;
                if (val instanceof String str) {
                    budget[0]--;
                    if (customNames.matches(key)) {
                        addIfUnique(
                                str.trim(), tld, method, uri, source + ":" + path, results, seen);
                    }
                    matchJwt(str, tld, method, uri, source + ":" + path, results, seen);
                } else if (val != null) {
                    extractFromJsonValue(
                            val,
                            path,
                            depth + 1,
                            source,
                            tld,
                            method,
                            uri,
                            customNames,
                            results,
                            seen,
                            budget);
                }
            }
        } else if (value instanceof JSONArray arr) {
            for (int i = 0; i < arr.length(); i++) {
                if (budget[0]-- <= 0) return;
                Object item = arr.opt(i);
                if (item instanceof String str) {
                    budget[0]--;
                    matchJwt(
                            str,
                            tld,
                            method,
                            uri,
                            source + (keyPath.isEmpty() ? "" : ":" + keyPath),
                            results,
                            seen);
                } else if (item != null) {
                    extractFromJsonValue(
                            item,
                            keyPath + "[" + i + "]",
                            depth + 1,
                            source,
                            tld,
                            method,
                            uri,
                            customNames,
                            results,
                            seen,
                            budget);
                }
            }
        }
    }

    private static void matchJwt(
            String text,
            String tld,
            String method,
            String uri,
            String source,
            List<ExtractedJwt> results,
            Set<String> seen) {
        if (text == null || text.length() < 20) return;
        Matcher jws = JWS_PATTERN.matcher(text);
        while (jws.find()) {
            addIfUnique(jws.group(), tld, method, uri, source, results, seen);
        }
        Matcher jwe = JWE_PATTERN.matcher(text);
        while (jwe.find()) {
            addIfUnique(jwe.group(), tld, method, uri, source, results, seen);
        }
    }

    private static void addIfUnique(
            String token,
            String tld,
            String method,
            String uri,
            String source,
            List<ExtractedJwt> results,
            Set<String> seen) {
        if (token == null) return;
        token = stripQuotes(token.trim());
        if (token.isEmpty() || token.length() > JwtDecoder.MAX_TOKEN_LENGTH) return;
        if (seen.contains(token)) return;
        String sourceName = source;
        if (sourceName.startsWith("cookie:")) {
            sourceName = "cookie";
        }
        JwtRecord record = JwtDecoder.decode(token, tld, sourceName);
        if (record != null) {
            record.addRequestContext(method, uri);
            seen.add(token);
            results.add(new ExtractedJwt(record, sourceName, tld));
        }
    }

    private static String stripQuotes(String s) {
        if (s == null) return null;
        if (s.length() >= 2
                && ((s.startsWith("\"") && s.endsWith("\""))
                        || (s.startsWith("'") && s.endsWith("'")))) {
            return s.substring(1, s.length() - 1);
        }
        return s;
    }

    private static String urlDecodeSafe(String value) {
        try {
            return URLDecoder.decode(value, StandardCharsets.UTF_8);
        } catch (Exception e) {
            return null;
        }
    }

    public static final class ExtractedJwt {
        public final JwtRecord record;
        public final String source;
        public final String tld;

        public ExtractedJwt(JwtRecord record, String source, String tld) {
            this.record = record;
            this.source = source;
            this.tld = tld;
        }
    }
}
