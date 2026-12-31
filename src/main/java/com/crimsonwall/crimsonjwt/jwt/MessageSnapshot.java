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

import java.util.ArrayList;
import java.util.List;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.network.HttpHeader;
import org.parosproxy.paros.network.HttpHeaderField;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.network.HttpRequestBody;
import org.zaproxy.zap.network.HttpResponseBody;

/**
 * Small immutable snapshot of an HTTP message, captured on the proxy thread without cloning full
 * bodies that will never be scanned. Bodies are copied only when their content type and size pass
 * the extraction limits.
 */
public final class MessageSnapshot {

    private static final Logger LOGGER = LogManager.getLogger(MessageSnapshot.class);

    public record Header(String name, String value) {}

    private final String method;
    private final String uri;
    private final String host;
    private final String query;
    private final String requestPrimeHeader;
    private final String responsePrimeHeader;
    private final List<Header> requestHeaders;
    private final List<Header> responseHeaders;
    private final String requestBody;
    private final String responseBody;
    private final HistoryReference historyRef;

    private MessageSnapshot(
            String method,
            String uri,
            String host,
            String query,
            String requestPrimeHeader,
            String responsePrimeHeader,
            List<Header> requestHeaders,
            List<Header> responseHeaders,
            String requestBody,
            String responseBody,
            HistoryReference historyRef) {
        this.method = method;
        this.uri = uri;
        this.host = host;
        this.query = query;
        this.requestPrimeHeader = requestPrimeHeader;
        this.responsePrimeHeader = responsePrimeHeader;
        this.requestHeaders = List.copyOf(requestHeaders);
        this.responseHeaders = List.copyOf(responseHeaders);
        this.requestBody = requestBody;
        this.responseBody = responseBody;
        this.historyRef = historyRef;
    }

    public static MessageSnapshot capture(
            HttpMessage msg, int maxBodyBytes, JwtExtractor.CustomNames customNames) {
        HttpHeader reqHeader = msg.getRequestHeader();
        HttpHeader respHeader = msg.getResponseHeader();

        String method = safeMethod(reqHeader);
        String uri = "";
        String host = "";
        String query = "";
        try {
            var u = msg.getRequestHeader().getURI();
            if (u != null) {
                uri = u.toString();
                host = u.getHost() == null ? "" : u.getHost();
                query = u.getQuery() == null ? "" : u.getQuery();
            }
        } catch (Exception e) {
            LOGGER.debug("Could not parse URI: {}", e.getMessage());
        }

        String reqPrime = safePrime(reqHeader);
        // A request has no response yet. Its empty status line cannot be parsed later.
        String respPrime = respHeader.isEmpty() ? "" : safePrime(respHeader);
        List<Header> reqHeaders = copyHeaders(reqHeader);
        List<Header> respHeaders = copyHeaders(respHeader);

        String reqBody = null;
        try {
            HttpRequestBody body = msg.getRequestBody();
            if (body != null && body.length() > 0 && body.length() <= maxBodyBytes) {
                String contentType = contentType(reqHeader);
                if (JwtExtractor.isAllowedContentType(contentType)) {
                    reqBody = body.toString();
                }
            }
        } catch (Exception e) {
            LOGGER.debug("Could not snapshot request body: {}", e.getMessage());
        }

        String respBody = null;
        try {
            HttpResponseBody body = msg.getResponseBody();
            if (body != null && body.length() > 0 && body.length() <= maxBodyBytes) {
                String contentType = contentType(respHeader);
                if (JwtExtractor.isAllowedContentType(contentType)) {
                    respBody = body.toString();
                }
            }
        } catch (Exception e) {
            LOGGER.debug("Could not snapshot response body: {}", e.getMessage());
        }

        return new MessageSnapshot(
                method,
                uri,
                host,
                query,
                reqPrime,
                respPrime,
                reqHeaders,
                respHeaders,
                reqBody,
                respBody,
                msg.getHistoryRef());
    }

    private static String safeMethod(HttpHeader reqHeader) {
        try {
            if (reqHeader instanceof org.parosproxy.paros.network.HttpRequestHeader rh) {
                return rh.getMethod();
            }
        } catch (Exception ignored) {
        }
        return "GET";
    }

    private static String safePrime(HttpHeader header) {
        try {
            return header.getPrimeHeader() == null ? "" : header.getPrimeHeader();
        } catch (Exception e) {
            return "";
        }
    }

    private static String contentType(HttpHeader header) {
        String ct = header.getHeader("Content-Type");
        if (ct == null) return "";
        int semi = ct.indexOf(';');
        if (semi >= 0) ct = ct.substring(0, semi);
        return ct.trim().toLowerCase(java.util.Locale.ROOT);
    }

    private static List<Header> copyHeaders(HttpHeader header) {
        List<Header> result = new ArrayList<>();
        try {
            for (HttpHeaderField field : header.getHeaders()) {
                result.add(new Header(field.getName(), field.getValue()));
            }
        } catch (Exception e) {
            LOGGER.debug("Could not copy headers: {}", e.getMessage());
        }
        return result;
    }

    public String getMethod() {
        return method;
    }

    public String getUri() {
        return uri;
    }

    public String getHost() {
        return host;
    }

    public String getQuery() {
        return query;
    }

    public List<Header> getRequestHeaders() {
        return requestHeaders;
    }

    public List<Header> getResponseHeaders() {
        return responseHeaders;
    }

    public String getRequestBody() {
        return requestBody;
    }

    public String getResponseBody() {
        return responseBody;
    }

    public HistoryReference getHistoryRef() {
        return historyRef;
    }

    /**
     * Rebuilds a lightweight HttpMessage for alert evidence (used only when a finding is raised).
     */
    public HttpMessage toAlertMessage() {
        try {
            HttpMessage message = new HttpMessage();
            StringBuilder req = new StringBuilder();
            req.append(requestPrimeHeader.isEmpty() ? method + " / HTTP/1.1" : requestPrimeHeader)
                    .append("\r\n");
            for (Header h : requestHeaders) {
                if (h.name().equalsIgnoreCase("Content-Length")
                        || h.name().equalsIgnoreCase("Transfer-Encoding")) {
                    continue;
                }
                req.append(h.name()).append(": ").append(h.value()).append("\r\n");
            }
            req.append("\r\n");
            message.setRequestHeader(req.toString());
            // A relative request line gives no host. Use the full URI that was captured.
            if (uri.contains("://") && message.getRequestHeader().getURI().getHost() == null) {
                message.getRequestHeader()
                        .setURI(new org.apache.commons.httpclient.URI(uri, true));
            }
            message.setRequestBody(requestBody == null ? "" : requestBody);

            // Set the response only when the snapshot has one.
            if (!responsePrimeHeader.isEmpty()) {
                StringBuilder resp = new StringBuilder();
                resp.append(responsePrimeHeader).append("\r\n");
                for (Header h : responseHeaders) {
                    if (h.name().equalsIgnoreCase("Content-Length")
                            || h.name().equalsIgnoreCase("Transfer-Encoding")) {
                        continue;
                    }
                    resp.append(h.name()).append(": ").append(h.value()).append("\r\n");
                }
                resp.append("\r\n");
                message.setResponseHeader(resp.toString());
                message.setResponseBody(responseBody == null ? "" : responseBody);
            }
            if (historyRef != null) {
                message.setHistoryRef(historyRef);
            }
            return message;
        } catch (Exception e) {
            LOGGER.debug("Could not build alert message: {}", e.getMessage());
            return null;
        }
    }
}
