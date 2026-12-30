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
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.alert.ExtensionAlert;

/**
 * Raises ZAP-native alerts from JWT findings using the correct ZAP 2.17
 * {@code ExtensionAlert.alertFound(Alert, HistoryReference)} API and per-finding alert references.
 */
public final class JwtAlertManager {

    private static final Logger LOGGER = LogManager.getLogger(JwtAlertManager.class);

    /** Plugin ID for Crimson JWT alerts. Individual findings use stable alertRef values. */
    private static final int PLUGIN_ID = 60001;

    private static final Set<String> RAISED_KEYS = ConcurrentHashMap.newKeySet();

    private JwtAlertManager() {}

    /** Clears deduplication state when the token store is cleared. */
    public static void clear() {
        RAISED_KEYS.clear();
    }

    public static void raiseAlerts(HttpMessage msg, JwtRecord record) {
        if (msg == null || record == null) return;
        try {
            Object extAlert = getExtensionAlert();
            if (!(extAlert instanceof ExtensionAlert extensionAlert)) {
                LOGGER.debug("ExtensionAlert not available — skipping alert registration");
                return;
            }
            for (Finding finding : record.getFindings()) {
                try {
                    String uri = safeUri(msg);
                    String key =
                            record.getTokenHash()
                                    + "|"
                                    + finding.getAlertRef()
                                    + "|"
                                    + uri;
                    if (!RAISED_KEYS.add(key)) {
                        continue;
                    }
                    Alert alert = buildAlert(msg, record, finding, uri);
                    HistoryReference href = msg.getHistoryRef();
                    extensionAlert.alertFound(alert, href);
                } catch (Exception e) {
                    LOGGER.debug(
                            "Could not raise alert for '{}': {}",
                            finding.getTitle(),
                            e.getMessage());
                }
            }
        } catch (Throwable t) {
            LOGGER.debug("Could not access ZAP alert system: {}", t.getMessage());
        }
    }

    /**
     * ZAP accepts only a reference that starts with the plugin id. The number follows the order of
     * {@link FindingType}, so add new types at the end.
     */
    static String zapAlertRef(FindingType type) {
        return PLUGIN_ID + "-" + (type.ordinal() + 1);
    }

    static Alert buildAlert(
            HttpMessage msg, JwtRecord record, Finding finding, String uri) {
        Alert alert =
                new Alert(
                        PLUGIN_ID,
                        severityToRisk(finding.getSeverity()),
                        confidenceToZap(finding.getConfidence()),
                        finding.getTitle());
        alert.setAlertRef(zapAlertRef(finding.getType()));
        String value = finding.getValueString();
        // A cracked secret stays in the evidence only. Other fields go into reports.
        boolean secret = "WEAK_HMAC_SECRET".equals(finding.getType().name());
        String description = finding.getDescription();
        if (secret && value != null && !value.isEmpty()) {
            description = description.replace("'" + value + "'", "'(see evidence)'");
        }
        alert.setDescription(description);
        alert.setSolution(finding.getSolution());
        alert.setCweId(finding.getCweId());
        alert.setWascId(finding.getWascId());
        if (finding.getCweId() > 0) {
            alert.setReference(
                    "https://cwe.mitre.org/data/definitions/" + finding.getCweId() + ".html");
        }
        alert.setUri(uri);
        alert.setMessage(msg);
        alert.setParam(finding.getField() != null ? finding.getField() : "");
        if (value != null && !"null".equals(value)) {
            alert.setEvidence(value);
            if (!secret && !"<password detected>".equals(value) && !"<key data>".equals(value)) {
                alert.setAttack(value);
            }
        }
        alert.setOtherInfo(
                "Token hash: "
                        + record.getShortHash()
                        + "\nFinding: "
                        + finding.getAlertRef()
                        + "\nField: "
                        + finding.getField()
                        + "\nValue: "
                        + (secret ? "(see evidence)" : value));
        alert.setTags(
                Map.of(
                        "OWASP_2021_A07",
                        "Identification and Authentication Failures",
                        "CWE-" + finding.getCweId(),
                        finding.getTitle()));
        return alert;
    }

    private static String safeUri(HttpMessage msg) {
        try {
            return msg.getRequestHeader().getURI().toString();
        } catch (Exception e) {
            return "unknown";
        }
    }

    private static Object getExtensionAlert() {
        try {
            var loader = Control.getSingleton().getExtensionLoader();
            return loader.getExtension("ExtensionAlert");
        } catch (Exception e) {
            return null;
        }
    }

    private static int severityToRisk(Severity severity) {
        return switch (severity) {
            case CRITICAL, HIGH -> Alert.RISK_HIGH;
            case MEDIUM -> Alert.RISK_MEDIUM;
            case LOW -> Alert.RISK_LOW;
            case INFO -> Alert.RISK_INFO;
        };
    }

    private static int confidenceToZap(FindingType.AlertConfidence confidence) {
        return switch (confidence) {
            case HIGH -> Alert.CONFIDENCE_HIGH;
            case MEDIUM -> Alert.CONFIDENCE_MEDIUM;
            case LOW -> Alert.CONFIDENCE_LOW;
        };
    }
}
