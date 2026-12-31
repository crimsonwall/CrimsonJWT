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

import java.io.IOException;
import java.io.InputStream;
import java.net.InetAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Locale;
import java.util.function.Predicate;
import java.util.zip.GZIPInputStream;
import java.util.zip.InflaterInputStream;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpSender;
import org.zaproxy.zap.network.HttpRequestConfig;

/**
 * Fetches JWKS and OIDC documents. The URL can come from a captured token, so an attacker can
 * choose it. The request goes through ZAP. Internal addresses are refused unless they are in scope.
 *
 * <p>The request carries no ZAP cookies and no user authentication header. No HTTP sender listener
 * sees it, so Replacer rules and forced user mode do not change it.
 *
 * <p>Known limit: the address check resolves the host name, and ZAP resolves it again for the
 * connection. A name that changes its address between the two can pass the check. ZAP's sender
 * gives no way to connect to the checked address.
 */
final class JwksFetcher {

    private static final int MAX_DOCUMENT_BYTES = 1024 * 1024;

    private static final int TIMEOUT_MS = 10_000;

    private JwksFetcher() {}

    static String get(String url) throws Exception {
        Control control = Control.getSingleton();
        checkTarget(
                url,
                control == null ? null : control.getMode(),
                JwksFetcher::isInScope);
        HttpMessage msg = new HttpMessage(new org.apache.commons.httpclient.URI(url, true));
        msg.getRequestHeader().setHeader("Accept", "application/json");
        msg.getRequestHeader().setHeader("Accept-Encoding", "identity");
        HttpSender sender = new HttpSender(HttpSender.MANUAL_REQUEST_INITIATOR);
        // The token selects the host. Do not send ZAP credentials to it.
        sender.setUseGlobalState(false);
        sender.setUseCookies(false);
        sender.setRemoveUserDefinedAuthHeaders(true);
        HttpRequestConfig config =
                HttpRequestConfig.builder()
                        // A redirect can point to an internal host.
                        .setFollowRedirects(false)
                        // Listeners such as Replacer can add credentials.
                        .setNotifyListeners(false)
                        .setSoTimeout(TIMEOUT_MS)
                        .build();
        // ZAP writes the body to a file. A very large body then does not fill the memory.
        Path file = Files.createTempFile("crimsonjwt-", ".tmp");
        try {
            sender.sendAndReceive(msg, config, file);
            int status = msg.getResponseHeader().getStatusCode();
            if (status / 100 != 2) {
                throw new IOException("HTTP " + status + " fetching " + url);
            }
            return readLimited(file, msg.getResponseHeader().getHeader("Content-Encoding"));
        } finally {
            Files.deleteIfExists(file);
        }
    }

    // Reads the file and removes the content encoding. Stops at the size limit.
    static String readLimited(Path file, String encoding) throws IOException {
        String name = encoding == null ? "" : encoding.trim().toLowerCase(Locale.ROOT);
        try (InputStream raw = Files.newInputStream(file);
                InputStream in =
                        switch (name) {
                            case "", "identity" -> raw;
                            case "gzip" -> new GZIPInputStream(raw);
                            case "deflate" -> new InflaterInputStream(raw);
                            default -> throw new IOException("Unsupported encoding: " + name);
                        }) {
            byte[] body = in.readNBytes(MAX_DOCUMENT_BYTES + 1);
            if (body.length > MAX_DOCUMENT_BYTES) {
                throw new IOException("The document is too large");
            }
            return new String(body, StandardCharsets.UTF_8);
        }
    }

    /**
     * Refuses a URL that must not be requested.
     *
     * @throws IOException if the URL, the ZAP mode or the address does not allow the request
     */
    static void checkTarget(String url, Control.Mode mode, Predicate<String> inScope)
            throws IOException {
        URI uri;
        try {
            uri = URI.create(url);
        } catch (IllegalArgumentException e) {
            throw new IOException("Not a valid URL: " + url);
        }
        String scheme = uri.getScheme();
        if (uri.getHost() == null || uri.getUserInfo() != null
                || !("http".equalsIgnoreCase(scheme) || "https".equalsIgnoreCase(scheme))) {
            throw new IOException("Only a plain http or https URL is allowed: " + url);
        }
        if (mode == Control.Mode.safe) {
            throw new IOException("ZAP is in Safe mode. No request is sent.");
        }
        boolean scoped = inScope.test(url);
        if (mode == Control.Mode.protect && !scoped) {
            throw new IOException("ZAP is in Protected mode. The URL is not in scope.");
        }
        if (scoped) {
            return;
        }
        String host = uri.getHost().replace("[", "").replace("]", "");
        for (InetAddress address : InetAddress.getAllByName(host)) {
            if (isInternal(address)) {
                throw new IOException(
                        "Refused: " + host + " is an internal address. Add the URL to the ZAP"
                                + " scope to allow it.");
            }
        }
    }

    private static boolean isInternal(InetAddress address) {
        if (address.isLoopbackAddress() || address.isAnyLocalAddress()
                || address.isLinkLocalAddress() || address.isSiteLocalAddress()
                || address.isMulticastAddress()) {
            return true;
        }
        byte[] raw = address.getAddress();
        if (raw.length == 4) {
            // Shared address space 100.64.0.0/10.
            return (raw[0] & 0xFF) == 100 && (raw[1] & 0xC0) == 64;
        }
        // IPv6 unique local addresses fc00::/7.
        return (raw[0] & 0xFE) == 0xFC;
    }

    private static boolean isInScope(String url) {
        try {
            return Model.getSingleton().getSession().isInScope(url);
        } catch (RuntimeException e) {
            return false;
        }
    }
}
