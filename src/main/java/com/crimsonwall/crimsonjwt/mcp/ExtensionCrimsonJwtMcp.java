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
package com.crimsonwall.crimsonjwt.mcp;

import com.crimsonwall.crimsonjwt.ExtensionCrimsonJwt;
import com.crimsonwall.crimsonjwt.analysis.Finding;
import com.crimsonwall.crimsonjwt.jwt.JwtRecord;
import com.crimsonwall.crimsonjwt.proxy.ProxyListener;
import com.crimsonwall.crimsonjwt.store.JwtStorage;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.extension.Extension;
import org.parosproxy.paros.extension.ExtensionAdaptor;
import org.parosproxy.paros.extension.ExtensionHook;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.addon.mcp.ExtensionMcp;

/** Loads only with the MCP add-on. It registers the tools of this add-on. */
public class ExtensionCrimsonJwtMcp extends ExtensionAdaptor {

    public static final String NAME = "ExtensionCrimsonJwtMcp";

    private McpBridge bridge;

    public ExtensionCrimsonJwtMcp() {
        super(NAME);
    }

    @Override
    public List<Class<? extends Extension>> getDependencies() {
        return List.of(ExtensionCrimsonJwt.class, ExtensionMcp.class);
    }

    private static <T extends Extension> T extension(Class<T> c) {
        return Control.getSingleton().getExtensionLoader().getExtension(c);
    }

    @Override
    public void hook(ExtensionHook extensionHook) {
        super.hook(extensionHook);
        bridge = new McpBridge(extension(ExtensionMcp.class).getToolRegistry(), "jwt");
        bridge.add(
                "analyse",
                "Analyses the JSON Web Tokens of one history record. No token value is returned.",
                "jwt",
                "read-only",
                Map.of("history_id", "History record with a token"),
                List.of("history_id"),
                args -> analyse(McpBridge.history(args.get("history_id"))));
        bridge.add(
                "findings",
                "Lists the findings for all tokens seen.",
                "jwt",
                "read-only",
                Map.of(),
                List.of(),
                args -> describe(storage().getAllSnapshot()));
    }

    private static ExtensionCrimsonJwt jwt() {
        return extension(ExtensionCrimsonJwt.class);
    }

    private static JwtStorage storage() {
        return jwt().getStorage();
    }

    /** Analyses a message and describes the tokens that it holds. */
    private static String analyse(HttpMessage msg) throws InterruptedException {
        jwt().analyzeMessage(msg);
        String text =
                msg.getRequestHeader().toString()
                        + msg.getRequestBody()
                        + msg.getResponseHeader()
                        + msg.getResponseBody();
        List<JwtRecord> found = new ArrayList<>();
        // The analysis runs on another thread. Wait a short time for it.
        for (int i = 0; i < 20 && found.isEmpty(); i++) {
            Thread.sleep(100);
            found =
                    storage().getAllSnapshot().stream()
                            .filter(r -> text.contains(r.getRawToken()))
                            .toList();
        }
        // The listener is null after an unload. Then no event goes out.
        ProxyListener listener = jwt().getProxyListener();
        if (listener != null) {
            listener.publishResult(
                    msg.getRequestHeader().getMethod(),
                    msg.getRequestHeader().getURI().toString(),
                    !found.isEmpty());
        }
        return found.isEmpty() ? "No token found in this record" : describe(found);
    }

    /** Gives algorithm, claim names and findings. It never gives a token or a claim value. */
    private static String describe(List<JwtRecord> records) {
        StringBuilder out = new StringBuilder();
        for (JwtRecord r : records) {
            out.append("token ").append(r.getShortHash());
            out.append(" alg=").append(r.getAlgorithm());
            out.append(" claims=").append(r.getPayloadFields().keySet());
            out.append(" status=").append(r.getValidityStatus()).append('\n');
            for (Finding f : r.getFindings()) {
                out.append("  ").append(f.getSeverity()).append(' ').append(f.getTitle()).append('\n');
            }
        }
        return out.isEmpty() ? "No tokens seen" : out.toString();
    }

    @Override
    public boolean canUnload() {
        return true;
    }

    @Override
    public void unload() {
        if (bridge != null) {
            bridge.removeAll();
        }
    }

    @Override
    public String getUIName() {
        return "CrimsonJwt MCP support";
    }

    @Override
    public String getDescription() {
        return "Gives AI clients the tools of CrimsonJwt.";
    }
}
