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

import com.crimsonwall.crimsonjwt.analysis.Finding;
import com.crimsonwall.crimsonjwt.analysis.JwtAnalyzer;
import com.crimsonwall.crimsonjwt.analysis.Severity;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

public final class JwtRecord {

    private static final int MAX_REQUEST_CONTEXTS = 20;

    private final String tokenHash;
    private final String rawToken;
    private final Map<String, Object> headerFields;
    private final Map<String, Object> payloadFields;
    private final String signature;
    private final long firstSeenEpochMs;
    private volatile long lastSeenEpochMs;
    private final Set<String> tlds;
    private final Set<String> sources;
    private final Set<String> requestContexts;
    private final boolean jwe;
    private final int encryptedKeyLength;
    private final int ciphertextLength;
    private volatile List<Finding> cachedFindings;
    private volatile String searchText;
    private volatile RequestTemplate requestTemplate;

    /** Lightweight captured request used for "copy as curl" and tamper/replay dialogs. */
    public static final class RequestTemplate {
        public final String method;
        public final String uri;
        public final List<Header> headers;
        public final String body;

        public RequestTemplate(String method, String uri, List<Header> headers, String body) {
            this.method = method == null ? "GET" : method;
            this.uri = uri == null ? "" : uri;
            this.headers = headers == null ? List.of() : List.copyOf(headers);
            this.body = body == null ? "" : body;
        }
    }

    public record Header(String name, String value) {}

    public void setRequestTemplateIfAbsent(
            String method, String uri, List<MessageSnapshot.Header> headers, String body) {
        RequestTemplate existing = requestTemplate;
        if (existing != null && !(existing.body.isEmpty() && body != null && !body.isEmpty())) {
            addRequestContext(method, uri);
            return;
        }
        addRequestContext(method, uri);
        if (uri == null || uri.isEmpty()) return;
        List<Header> converted = new ArrayList<>();
        for (MessageSnapshot.Header h : headers) {
            if (h.name().equalsIgnoreCase("Host")
                    || h.name().equalsIgnoreCase("Content-Length")) {
                continue;
            }
            converted.add(new Header(h.name(), h.value()));
        }
        String cappedBody = body == null ? "" : (body.length() > 128 * 1024 ? body.substring(0, 128 * 1024) : body);
        requestTemplate = new RequestTemplate(method, uri, converted, cappedBody);
    }

    public RequestTemplate getRequestTemplate() {
        return requestTemplate;
    }

    public JwtRecord(
            String tokenHash,
            String rawToken,
            Map<String, Object> headerFields,
            Map<String, Object> payloadFields,
            String signature,
            long firstSeenEpochMs,
            String tld,
            String source) {
        this(
                tokenHash,
                rawToken,
                headerFields,
                payloadFields,
                signature,
                firstSeenEpochMs,
                tld,
                source,
                false,
                0,
                0);
    }

    public JwtRecord(
            String tokenHash,
            String rawToken,
            Map<String, Object> headerFields,
            Map<String, Object> payloadFields,
            String signature,
            long firstSeenEpochMs,
            String tld,
            String source,
            boolean jwe,
            int encryptedKeyLength,
            int ciphertextLength) {
        this.tokenHash = tokenHash;
        this.rawToken = rawToken == null ? "" : rawToken;
        this.headerFields = Collections.unmodifiableMap(new LinkedHashMap<>(headerFields));
        this.payloadFields = Collections.unmodifiableMap(new LinkedHashMap<>(payloadFields));
        this.signature = signature == null ? "" : signature;
        this.firstSeenEpochMs = firstSeenEpochMs;
        this.lastSeenEpochMs = firstSeenEpochMs;
        this.tlds = ConcurrentHashMap.newKeySet();
        if (tld != null && !tld.isEmpty()) {
            this.tlds.add(tld);
        }
        this.sources = ConcurrentHashMap.newKeySet();
        if (source != null && !source.isEmpty()) {
            this.sources.add(source);
        }
        this.requestContexts = ConcurrentHashMap.newKeySet();
        this.jwe = jwe;
        this.encryptedKeyLength = encryptedKeyLength;
        this.ciphertextLength = ciphertextLength;
    }

    public String getTokenHash() {
        return tokenHash;
    }

    public String getShortHash() {
        return tokenHash.length() >= 8 ? tokenHash.substring(0, 8) : tokenHash;
    }

    public String getRawToken() {
        return rawToken;
    }

    public Map<String, Object> getHeaderFields() {
        return headerFields;
    }

    public Map<String, Object> getPayloadFields() {
        return payloadFields;
    }

    public String getSignature() {
        return signature;
    }

    public boolean isJwe() {
        return jwe;
    }

    public int getEncryptedKeyLength() {
        return encryptedKeyLength;
    }

    public int getCiphertextLength() {
        return ciphertextLength;
    }

    public long getFirstSeenEpochMs() {
        return firstSeenEpochMs;
    }

    public long getLastSeenEpochMs() {
        return lastSeenEpochMs;
    }

    /**
     * Updates last-seen metadata and returns {@code true} if structural data changed (a new domain
     * or source was added), in which case cached findings are invalidated.
     */
    public boolean updateLastSeen(long epochMs, String tld, String source) {
        if (epochMs > lastSeenEpochMs) {
            lastSeenEpochMs = epochMs;
        }
        boolean changed = false;
        if (tld != null && !tld.isEmpty() && tlds.add(tld)) {
            changed = true;
        }
        if (source != null && !source.isEmpty() && sources.add(source)) {
            changed = true;
        }
        if (changed) {
            invalidateDerivedState();
        }
        return changed;
    }

    public boolean addRequestContext(String method, String uri) {
        if (uri == null || uri.isEmpty()) return false;
        String context = (method == null || method.isBlank() ? "GET" : method.toUpperCase(Locale.ROOT))
                + " " + uri;
        if (requestContexts.size() >= MAX_REQUEST_CONTEXTS) {
            return false;
        }
        return requestContexts.add(context);
    }

    public Set<String> getRequestContexts() {
        return Collections.unmodifiableSet(new LinkedHashSet<>(requestContexts));
    }

    public String getFirstRequestUri() {
        for (String context : requestContexts) {
            int space = context.indexOf(' ');
            if (space > 0 && space < context.length() - 1) {
                return context.substring(space + 1);
            }
        }
        return null;
    }

    public String getFirstRequestMethod() {
        for (String context : requestContexts) {
            int space = context.indexOf(' ');
            if (space > 0) {
                return context.substring(0, space);
            }
        }
        return "GET";
    }

    public Set<String> getTlds() {
        return Collections.unmodifiableSet(new LinkedHashSet<>(tlds));
    }

    public Set<String> getSources() {
        return Collections.unmodifiableSet(new LinkedHashSet<>(sources));
    }

    /** Returns the value at a dotted/bracketed path, searching payload then header. */
    public String getField(String fieldPath) {
        Object value = findField(fieldPath);
        return value != null ? stringify(value) : null;
    }

    public Object getFieldObject(String fieldPath) {
        return findField(fieldPath);
    }

    /** Returns a payload claim value as a string, or null. */
    public String getPayloadField(String fieldPath) {
        Object value = resolvePath(payloadFields, fieldPath);
        return value != null ? stringify(value) : null;
    }

    public Object getPayloadFieldObject(String fieldPath) {
        return resolvePath(payloadFields, fieldPath);
    }

    /** Returns a header parameter value as a string, or null. */
    public String getHeaderField(String fieldPath) {
        Object value = resolvePath(headerFields, fieldPath);
        return value != null ? stringify(value) : null;
    }

    public Object getHeaderFieldObject(String fieldPath) {
        return resolvePath(headerFields, fieldPath);
    }

    private Object findField(String fieldPath) {
        if (fieldPath == null) return null;
        if ("TLD".equalsIgnoreCase(fieldPath)
                || "DOMAIN".equalsIgnoreCase(fieldPath)
                || "DOMAINS".equalsIgnoreCase(fieldPath)
                || "REGISTRABLEDOMAIN".equalsIgnoreCase(fieldPath)) {
            return String.join(", ", tlds);
        }
        Object current = resolvePath(payloadFields, fieldPath);
        if (current == null) {
            current = resolvePath(headerFields, fieldPath);
        }
        return current;
    }

    private static Object resolvePath(Map<String, Object> root, String path) {
        if (path == null || path.isEmpty()) return null;
        List<Object> tokens = tokenizePath(path);
        if (tokens.isEmpty()) return null;
        Object current = root;
        for (Object token : tokens) {
            if (current instanceof Map<?, ?> map) {
                if (!(token instanceof String key)) return null;
                current = map.get(key);
            } else if (current instanceof List<?> list) {
                Integer index = null;
                if (token instanceof Integer i) {
                    index = i;
                } else if (token instanceof String s && s.matches("\\d+")) {
                    index = Integer.parseInt(s);
                }
                if (index == null || index < 0 || index >= list.size()) return null;
                current = list.get(index);
            } else {
                return null;
            }
            if (current == null) return null;
        }
        return current;
    }

    /** Tokenises "roles[0].name" into ["roles", 0, "name"]. */
    private static List<Object> tokenizePath(String path) {
        List<Object> tokens = new ArrayList<>();
        StringBuilder key = new StringBuilder();
        int i = 0;
        while (i < path.length()) {
            char c = path.charAt(i);
            if (c == '.') {
                if (key.length() > 0) {
                    tokens.add(key.toString());
                    key.setLength(0);
                }
            } else if (c == '[') {
                if (key.length() > 0) {
                    tokens.add(key.toString());
                    key.setLength(0);
                }
                int close = path.indexOf(']', i + 1);
                if (close < 0) return List.of();
                String inside = path.substring(i + 1, close).trim();
                if ((inside.startsWith("'") && inside.endsWith("'"))
                        || (inside.startsWith("\"") && inside.endsWith("\""))) {
                    inside = inside.substring(1, inside.length() - 1);
                }
                if (inside.matches("\\d+")) {
                    tokens.add(Integer.parseInt(inside));
                } else if (!inside.isEmpty()) {
                    tokens.add(inside);
                }
                i = close + 1;
                continue;
            } else {
                key.append(c);
            }
            i++;
        }
        if (key.length() > 0) {
            tokens.add(key.toString());
        }
        return tokens;
    }

    public String getIssuer() {
        return getPayloadField("iss");
    }

    public String getSubject() {
        return getPayloadField("sub");
    }

    /** Algorithm is a JOSE header parameter. */
    public String getAlgorithm() {
        return getHeaderField("alg");
    }

    public Long getIssuedAt() {
        return getNumericDate("iat");
    }

    public Long getExpires() {
        return getNumericDate("exp");
    }

    public Long getNotBefore() {
        return getNumericDate("nbf");
    }

    public boolean isExpired() {
        return isExpiredAt(System.currentTimeMillis());
    }

    public boolean isExpiredAt(long epochMs) {
        Long exp = getExpires();
        if (exp == null) return false;
        return epochMs > exp * 1000;
    }

    public String getValidityStatus() {
        return getValidityStatus(System.currentTimeMillis());
    }

    public String getValidityStatus(long epochMs) {
        Long exp = getExpires();
        Long nbf = getNotBefore();
        long now = epochMs / 1000;
        if (exp != null && now > exp) return "expired";
        if (nbf != null && now < nbf) return "not yet valid";
        if (exp != null) return "valid";
        return "unknown";
    }

    public long getValiditySeconds() {
        Long iat = getIssuedAt();
        Long exp = getExpires();
        if (iat != null && exp != null) return exp - iat;
        return -1;
    }

    public String getLabel() {
        String sub = getSubject();
        if (sub != null) return getShortHash() + " (" + truncate(sub, 20) + ")";
        String iss = getIssuer();
        if (iss != null) return getShortHash() + " (" + truncate(iss, 20) + ")";
        return getShortHash();
    }

    private Long getNumericDate(String field) {
        Object val = payloadFields.get(field);
        if (val instanceof Number n) return n.longValue();
        if (val instanceof String s) {
            try {
                double d = Double.parseDouble(s.trim());
                return (long) d;
            } catch (NumberFormatException e) {
                return null;
            }
        }
        return null;
    }

    private static String stringify(Object value) {
        if (value == null) return null;
        if (value instanceof String s) return s;
        if (value instanceof Number || value instanceof Boolean) return value.toString();
        if (value instanceof Iterable<?> iter) {
            StringBuilder sb = new StringBuilder();
            boolean first = true;
            for (Object o : iter) {
                if (!first) sb.append(", ");
                first = false;
                sb.append(o);
            }
            return sb.toString();
        }
        return value.toString();
    }

    private static String truncate(String s, int maxLen) {
        return s.length() <= maxLen ? s : s.substring(0, maxLen - 2) + "..";
    }

    /**
     * Returns cached findings. If findings have not been computed yet this performs the fast checks
     * without dictionary cracking; callers can trigger {@link #recomputeFindings(boolean)} on a
     * worker thread for full analysis.
     */
    public List<Finding> getFindings() {
        List<Finding> local = cachedFindings;
        if (local == null) {
            synchronized (this) {
                local = cachedFindings;
                if (local == null) {
                    local = Collections.unmodifiableList(JwtAnalyzer.analyze(this, false));
                    cachedFindings = local;
                }
            }
        }
        return local;
    }

    /**
     * Recomputes findings, optionally including HMAC dictionary cracking. Call off the EDT.
     *
     * @return the new immutable findings list
     */
    public List<Finding> recomputeFindings(boolean crackSecrets) {
        synchronized (this) {
            List<Finding> computed =
                    Collections.unmodifiableList(JwtAnalyzer.analyze(this, crackSecrets));
            cachedFindings = computed;
            searchText = null;
            return computed;
        }
    }

    public void invalidateFindings() {
        cachedFindings = null;
        searchText = null;
    }

    private void invalidateDerivedState() {
        cachedFindings = null;
        searchText = null;
    }

    public int getFindingCount() {
        return getFindings().size();
    }

    public boolean hasFindings() {
        return !getFindings().isEmpty();
    }

    /**
     * Returns the worst severity, or {@code null} if the token has no findings. Use this instead of
     * treating INFO as "no findings".
     */
    public Severity getWorstSeverityOrNull() {
        return getFindings().stream()
                .map(Finding::getSeverity)
                .max(Comparator.comparing(Severity::getWeight))
                .orElse(null);
    }

    /**
     * Backwards-compatible accessor. Returns INFO when there are no findings; UI code should prefer
     * {@link #getWorstSeverityOrNull()} so clean tokens can be distinguished from INFO findings.
     */
    public Severity getWorstSeverity() {
        Severity worst = getWorstSeverityOrNull();
        return worst != null ? worst : Severity.INFO;
    }

    public boolean hasFindingAtOrWorse(Severity severity) {
        for (Finding f : getFindings()) {
            if (f.getSeverity().getWeight() >= severity.getWeight()) return true;
        }
        return false;
    }

    /** Cached lowercase search text covering token, claims, domains and sources. */
    public String getSearchText() {
        String local = searchText;
        if (local == null) {
            StringBuilder sb = new StringBuilder();
            sb.append(rawToken).append(' ');
            sb.append(String.join(" ", tlds)).append(' ');
            sb.append(String.join(" ", sources)).append(' ');
            appendSearchValues(sb, payloadFields);
            sb.append(' ');
            appendSearchValues(sb, headerFields);
            sb.append(' ');
            for (Finding finding : getFindings()) {
                sb.append(finding.getTitle())
                        .append(' ')
                        .append(finding.getDescription())
                        .append(' ')
                        .append(finding.getField() == null ? "" : finding.getField())
                        .append(' ')
                        .append(finding.getValueString())
                        .append(' ');
            }
            local = sb.toString().toLowerCase(Locale.ROOT);
            searchText = local;
        }
        return local;
    }

    private static void appendSearchValues(StringBuilder sb, Object value) {
        if (value == null) return;
        if (value instanceof Map<?, ?> map) {
            for (Map.Entry<?, ?> e : map.entrySet()) {
                sb.append(e.getKey()).append('=');
                appendSearchValues(sb, e.getValue());
                sb.append(' ');
            }
        } else if (value instanceof Iterable<?> iter) {
            for (Object o : iter) {
                appendSearchValues(sb, o);
            }
        } else {
            sb.append(value).append(' ');
        }
    }

    @Override
    public String toString() {
        return getLabel();
    }
}
