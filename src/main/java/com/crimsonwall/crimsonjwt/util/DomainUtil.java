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
package com.crimsonwall.crimsonjwt.util;

import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.IDN;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Extracts registrable domains (eTLD+1) from hostnames using the bundled Public Suffix List
 * (publicsuffix.org, Mozilla Public License 2.0).
 *
 * <p>Handles multi-part public suffixes such as {@code co.uk} and wildcard/exception rules
 * ({@code *.ck}, {@code !www.ck}). IP addresses and single-label hosts (for example
 * {@code localhost}) are returned unchanged.
 */
public final class DomainUtil {

    private static final String PSL_RESOURCE =
            "/com/crimsonwall/crimsonjwt/resources/public_suffix_list.dat";

    private static final int DEFAULT_SUFFIX_LABELS = 1;

    private static final Map<String, Boolean> EXACT_RULES = new HashMap<>();
    private static final List<String[]> WILDCARD_RULES = new ArrayList<>();
    private static final Map<String, Boolean> EXCEPTION_RULES = new HashMap<>();

    static {
        loadPublicSuffixList();
    }

    private DomainUtil() {}

    private static void loadPublicSuffixList() {
        InputStream in = DomainUtil.class.getResourceAsStream(PSL_RESOURCE);
        if (in == null) {
            return;
        }
        try (BufferedReader reader =
                new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                line = line.trim();
                if (line.isEmpty() || line.startsWith("//")) {
                    continue;
                }
                // Rules are the first whitespace-delimited token on a line.
                int space = line.indexOf(' ');
                if (space > 0) {
                    line = line.substring(0, space);
                }
                boolean exception = line.startsWith("!");
                if (exception) {
                    line = line.substring(1);
                }
                boolean wildcard = line.startsWith("*.");
                if (wildcard) {
                    line = line.substring(2);
                }
                line = line.toLowerCase(Locale.ROOT);
                if (line.isEmpty()) {
                    continue;
                }
                if (exception) {
                    EXCEPTION_RULES.put(line, Boolean.TRUE);
                } else if (wildcard) {
                    WILDCARD_RULES.add(line.split("\\."));
                } else {
                    EXACT_RULES.put(line, Boolean.TRUE);
                }
            }
        } catch (Exception ignored) {
            // Keep the default one-label suffix behaviour if the resource cannot be read.
        }
    }

    /**
     * Returns the registrable domain (eTLD+1), or the normalised host for IPs/localhost/public
     * suffixes.
     *
     * @param host the hostname (may be null)
     * @return the registrable domain, never null
     */
    public static String extractRegistrableDomain(String host) {
        if (host == null) return "";
        String h = host.trim().toLowerCase(Locale.ROOT);
        if (h.isEmpty()) return "";
        if (h.startsWith("[") && h.endsWith("]")) {
            return h; // IPv6 literal
        }
        // Strip port if a caller passed host:port.
        int colon = h.lastIndexOf(':');
        if (colon > 0 && h.indexOf(':') == colon && h.indexOf('.') > 0) {
            h = h.substring(0, colon);
        }
        if (h.endsWith(".")) {
            h = h.substring(0, h.length() - 1);
        }
        if (h.isEmpty() || isIpAddress(h) || !h.contains(".")) {
            return h;
        }
        try {
            h = IDN.toASCII(h, IDN.ALLOW_UNASSIGNED).toLowerCase(Locale.ROOT);
        } catch (Exception ignored) {
            // Keep the original host if IDN conversion fails.
        }

        String[] labels = h.split("\\.");
        if (labels.length <= 1) return h;

        int suffixLen = DEFAULT_SUFFIX_LABELS;
        int exceptionLen = 0;

        for (int i = 1; i <= labels.length; i++) {
            String candidate = join(labels, labels.length - i, labels.length);
            if (EXCEPTION_RULES.containsKey(candidate)) {
                exceptionLen = Math.max(exceptionLen, i - 1);
            }
            if (EXACT_RULES.containsKey(candidate)) {
                suffixLen = Math.max(suffixLen, i);
            }
        }
        for (String[] wildcard : WILDCARD_RULES) {
            int ruleLen = wildcard.length + 1;
            if (labels.length < ruleLen) continue;
            boolean matches = true;
            for (int j = 0; j < wildcard.length; j++) {
                if (!wildcard[j].equals(labels[labels.length - 1 - j])) {
                    matches = false;
                    break;
                }
            }
            if (matches) {
                suffixLen = Math.max(suffixLen, ruleLen);
            }
        }
        if (exceptionLen > 0) {
            suffixLen = exceptionLen;
        }
        if (labels.length <= suffixLen) {
            return h;
        }
        return join(labels, labels.length - suffixLen - 1, labels.length);
    }

    /**
     * Backwards-compatible alias. The value returned is the registrable domain (eTLD+1), not the
     * public suffix alone.
     *
     * @param host the hostname (may be null)
     * @return the registrable domain or empty string
     */
    public static String extractTld(String host) {
        return extractRegistrableDomain(host);
    }

    private static String join(String[] labels, int from, int to) {
        StringBuilder sb = new StringBuilder();
        for (int i = from; i < to; i++) {
            if (i > from) sb.append('.');
            sb.append(labels[i]);
        }
        return sb.toString();
    }

    private static boolean isIpAddress(String host) {
        if (host.indexOf(':') >= 0) return true;
        String[] parts = host.split("\\.");
        if (parts.length != 4) return false;
        for (String part : parts) {
            if (part.isEmpty() || part.length() > 3) return false;
            for (int i = 0; i < part.length(); i++) {
                if (!Character.isDigit(part.charAt(i))) return false;
            }
            if (Integer.parseInt(part) > 255) return false;
        }
        return true;
    }
}
