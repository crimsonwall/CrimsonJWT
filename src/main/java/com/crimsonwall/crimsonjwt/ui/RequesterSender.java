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
package com.crimsonwall.crimsonjwt.ui;

import com.crimsonwall.crimsonjwt.jwt.JwtRecord;
import java.net.URI;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.extension.manualrequest.ManualRequestEditorDialog;
import org.parosproxy.paros.extension.manualrequest.ExtensionManualRequestEditor;

/** Builds an HttpMessage from a captured request template and opens it in ZAP Requester. */
public final class RequesterSender {

    private RequesterSender() {}

    public static HttpMessage buildMessage(JwtRecord record, String replacementToken) {
        JwtRecord.RequestTemplate template = record.getRequestTemplate();
        String method = template != null ? template.method : record.getFirstRequestMethod();
        String uri = template != null ? template.uri : record.getFirstRequestUri();
        if (uri == null || uri.isBlank()) {
            String issuer = record.getIssuer();
            uri =
                    issuer != null && (issuer.startsWith("http://") || issuer.startsWith("https://"))
                            ? issuer
                            : "https://" + (issuer != null && !issuer.isBlank() ? issuer : "example.com");
        }
        String oldToken = record.getRawToken();
        uri = replaceToken(uri, oldToken, replacementToken);
        String path = "/";
        String host = "example.com";
        try {
            URI u = URI.create(uri);
            host = u.getHost() != null ? u.getHost() : host;
            String rawPath = u.getRawPath() == null || u.getRawPath().isEmpty() ? "/" : u.getRawPath();
            String rawQuery = u.getRawQuery();
            path = rawQuery == null ? rawPath : rawPath + "?" + rawQuery;
        } catch (Exception ignored) {
        }

        StringBuilder raw = new StringBuilder();
        raw.append(method).append(' ').append(path).append(" HTTP/1.1\r\n");
        raw.append("Host: ").append(host).append("\r\n");
        boolean hasContentType = false;
        String body = "";
        if (template != null) {
            for (JwtRecord.Header h : template.headers) {
                if (h.name().equalsIgnoreCase("Host")
                        || h.name().equalsIgnoreCase("Content-Length")
                        || h.name().equalsIgnoreCase("Transfer-Encoding")) {
                    continue;
                }
                if (h.name().equalsIgnoreCase("Content-Type")) hasContentType = true;
                String value = replaceToken(h.value(), oldToken, replacementToken);
                raw.append(h.name()).append(": ").append(value).append("\r\n");
            }
            body = replaceToken(template.body, oldToken, replacementToken);
        }
        if (template == null) {
            raw.append("Authorization: Bearer ").append(replacementToken).append("\r\n");
        }
        if (!body.isEmpty() && !hasContentType) {
            raw.append("Content-Type: application/json\r\n");
        }
        raw.append("\r\n");

        try {
            HttpMessage msg = new HttpMessage();
            msg.setRequestHeader(raw.toString());
            msg.setRequestBody(body);
            return msg;
        } catch (Exception e) {
            return null;
        }
    }

    private static String replaceToken(String value, String oldToken, String newToken) {
        if (value == null) return "";
        if (oldToken == null || oldToken.isEmpty()) return value;
        return value.replace(oldToken, newToken);
    }

    /** Opens the request in ZAP's Requester; returns false if Requester is unavailable. */
    @SuppressWarnings("deprecation")
    public static boolean sendToRequester(HttpMessage msg) {
        if (msg == null) return false;
        try {
            Object ext =
                    Control.getSingleton()
                            .getExtensionLoader()
                            .getExtension("ExtensionManualRequestEditor");
            if (!(ext instanceof ExtensionManualRequestEditor manual)) return false;
            ManualRequestEditorDialog dialog = manual.getManualSendEditor(HttpMessage.class);
            if (dialog == null) return false;
            dialog.setMessage(msg);
            dialog.setVisible(true);
            return true;
        } catch (Exception e) {
            return false;
        }
    }
}
