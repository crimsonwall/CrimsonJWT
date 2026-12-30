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

import com.crimsonwall.crimsonjwt.ExtensionCrimsonJwt;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.view.popup.PopupMenuItemHistoryReferenceContainer;

/** Context-menu item to analyse JWTs in a selected History/Sites message. */
@SuppressWarnings("serial")
public class PopupMenuAnalyzeJwts extends PopupMenuItemHistoryReferenceContainer {

    private static final long serialVersionUID = 1L;
    private final transient ExtensionCrimsonJwt extension;

    public PopupMenuAnalyzeJwts(ExtensionCrimsonJwt extension) {
        super("Analyze JWTs in this message");
        this.extension = extension;
    }

    @Override
    protected void performAction(HistoryReference href) {
        try {
            HttpMessage msg = href.getHttpMessage();
            if (msg != null) extension.analyzeMessage(msg);
        } catch (Exception ignored) {
        }
    }

    @Override
    public boolean isSafe() {
        return true;
    }
}
