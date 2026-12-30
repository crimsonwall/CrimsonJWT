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
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.ActionEvent;
import java.util.function.Consumer;
import javax.swing.JMenuItem;
import javax.swing.JPopupMenu;
import javax.swing.JTable;

@SuppressWarnings("serial")
public final class JwtPopupMenu extends JPopupMenu {

    private static final long serialVersionUID = 1L;

    private final JTable table;
    private final JwtTableModel model;
    private final Consumer<JwtRecord> onNavigate;
    private final Consumer<JwtRecord> onTamper;
    private final Consumer<JwtRecord> onVerify;
    private final Consumer<JwtRecord> onCompare;

    public JwtPopupMenu(
            JTable table,
            JwtTableModel model,
            Consumer<JwtRecord> onNavigate,
            Consumer<JwtRecord> onTamper,
            Consumer<JwtRecord> onVerify,
            Consumer<JwtRecord> onCompare) {
        this.table = table;
        this.model = model;
        this.onNavigate = onNavigate;
        this.onTamper = onTamper;
        this.onVerify = onVerify;
        this.onCompare = onCompare;

        addItem("Copy Token", this::onCopyToken);
        addItem("Copy as Bearer", this::onCopyBearer);
        addItem("Copy as Cookie", this::onCopyCookie);
        addSeparator();
        addItem("Copy Header JSON", this::onCopyHeader);
        addItem("Copy Payload JSON", this::onCopyPayload);
        addItem("Copy as curl", this::onCopyCurl);
        addSeparator();
        addItem("Decode / Show", this::onDecode);
        addItem("Tamper / Edit token…", e -> withSelected(onTamper));
        addItem("Verify signature…", e -> withSelected(onVerify));
        addItem("Compare with…", e -> withSelected(onCompare));
    }

    private void addItem(String text, java.awt.event.ActionListener listener) {
        JMenuItem item = new JMenuItem(text);
        item.addActionListener(listener);
        add(item);
    }

    private void withSelected(Consumer<JwtRecord> consumer) {
        JwtRecord record = getSelectedRecord();
        if (record != null && consumer != null) consumer.accept(record);
    }

    private JwtRecord getSelectedRecord() {
        int row = table.getSelectedRow();
        if (row < 0) return null;
        int modelRow = table.convertRowIndexToModel(row);
        return model.getRecord(modelRow);
    }

    private void onCopyToken(ActionEvent e) {
        JwtRecord record = getSelectedRecord();
        if (record != null) copy(record.getRawToken());
    }

    private void onCopyBearer(ActionEvent e) {
        JwtRecord record = getSelectedRecord();
        if (record != null) copy("Authorization: Bearer " + record.getRawToken());
    }

    private void onCopyCookie(ActionEvent e) {
        JwtRecord record = getSelectedRecord();
        if (record != null) copy("Cookie: token=" + record.getRawToken());
    }

    private void onCopyHeader(ActionEvent e) {
        JwtRecord record = getSelectedRecord();
        if (record != null) copy(JsonUtil.toJson(record.getHeaderFields()));
    }

    private void onCopyPayload(ActionEvent e) {
        JwtRecord record = getSelectedRecord();
        if (record != null) copy(JsonUtil.toJson(record.getPayloadFields()));
    }

    private void onCopyCurl(ActionEvent e) {
        JwtRecord record = getSelectedRecord();
        if (record == null) return;
        String uri = record.getFirstRequestUri();
        String method = record.getFirstRequestMethod();
        if (uri == null || uri.isBlank()) {
            String issuer = record.getIssuer();
            if (issuer != null && (issuer.startsWith("http://") || issuer.startsWith("https://"))) {
                uri = issuer;
            } else {
                uri = "https://" + (issuer != null && !issuer.isBlank() ? issuer : "example.com");
            }
            method = "GET";
        }
        String curl =
                "curl -s -X "
                        + method
                        + " -H 'Authorization: Bearer "
                        + record.getRawToken()
                        + "' '"
                        + uri.replace("'", "'\\''")
                        + "'";
        copy(curl);
    }

    private void onDecode(ActionEvent e) {
        withSelected(onNavigate);
    }

    private static void copy(String text) {
        Toolkit.getDefaultToolkit()
                .getSystemClipboard()
                .setContents(new StringSelection(text), null);
    }
}
