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

import com.crimsonwall.crimsonjwt.jwt.JwtDecoder;
import com.crimsonwall.crimsonjwt.jwt.JwtRecord;
import com.crimsonwall.crimsonjwt.store.JwtStorage;
import java.awt.BorderLayout;
import java.awt.Dialog;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Window;
import java.awt.event.KeyEvent;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.KeyStroke;
import javax.swing.SwingWorker;

/** Non-modal paste-and-decode dialog reusing the standard JWT detail panel. */
@SuppressWarnings("serial")
public final class ManualDecodeDialog extends JDialog {

    private static final long serialVersionUID = 1L;

    private final JwtStorage storage;
    private final JTextArea inputArea = new JTextArea(3, 60);
    private final JwtDetailPanel detailPanel;
    private final JButton addToStoreBtn = new JButton("Add to Store");
    private final JButton decodeBtn = new JButton("Decode");
    private final JLabel statusLabel = new JLabel(" ");
    private JwtRecord decodedRecord;

    public ManualDecodeDialog(Window owner, JwtStorage storage) {
        super(owner, "Crimson JWT — Manual Decode", Dialog.ModalityType.MODELESS);
        this.storage = storage;
        this.detailPanel = new JwtDetailPanel(storage);
        detailPanel.setNavigateHandler(detailPanel::displayJwt);
        detailPanel.setTamperHandler(rec -> new JwtTamperDialog(getOwner(), rec).setVisible(true));
        detailPanel.setVerifyHandler(rec -> new JwtVerifyDialog(getOwner(), rec).setVisible(true));
        detailPanel.setCompareHandler(rec -> new JwtCompareDialog(getOwner(), rec, storage).setVisible(true));

        setLayout(new BorderLayout(8, 8));
        setDefaultCloseOperation(DISPOSE_ON_CLOSE);
        setSize(920, 640);
        setLocationRelativeTo(owner);
        addWindowListener(
                new java.awt.event.WindowAdapter() {
                    @Override
                    public void windowClosed(java.awt.event.WindowEvent e) {
                        detailPanel.cleanup();
                    }
                });

        JPanel inputPanel = new JPanel(new BorderLayout(4, 4));
        inputPanel.setBorder(BorderFactory.createTitledBorder("Paste JWT Token (Bearer prefix and line breaks are removed automatically)"));
        inputArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        inputArea.setLineWrap(true);
        inputArea.setWrapStyleWord(true);
        inputArea.setToolTipText("Paste a JWT token (e.g., eyJhbGciOi...)");
        inputArea.getInputMap(JComponent.WHEN_FOCUSED)
                .put(
                        KeyStroke.getKeyStroke(
                                KeyEvent.VK_ENTER, java.awt.event.InputEvent.CTRL_DOWN_MASK),
                        "crimsonjwtDecode");
        inputArea
                .getActionMap()
                .put(
                        "crimsonjwtDecode",
                        new javax.swing.AbstractAction() {
                            @Override
                            public void actionPerformed(java.awt.event.ActionEvent e) {
                                decode();
                            }
                        });
        inputPanel.add(new JScrollPane(inputArea), BorderLayout.CENTER);

        JPanel buttonPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));
        decodeBtn.setToolTipText("Decode and analyse the pasted token (Enter)");
        decodeBtn.addActionListener(e -> decode());
        JButton pasteBtn = new JButton(I18n.t("crimsonjwt.manualDecode.paste", "Paste"));
        pasteBtn.setToolTipText("Paste the clipboard contents into the input area");
        pasteBtn.addActionListener(e -> pasteFromClipboard());
        JButton clearBtn = new JButton(I18n.t("crimsonjwt.button.clear", "Clear"));
        clearBtn.addActionListener(
                e -> {
                    inputArea.setText("");
                    detailPanel.showNoSelection();
                    statusLabel.setText(" ");
                    decodedRecord = null;
                    addToStoreBtn.setEnabled(false);
                });
        addToStoreBtn.setEnabled(false);
        addToStoreBtn.addActionListener(e -> addToStore());
        addToStoreBtn.setToolTipText("Add the decoded token to the captured-token store");
        JButton closeBtn = new JButton(I18n.t("crimsonjwt.button.close", "Close"));
        closeBtn.addActionListener(e -> dispose());
        buttonPanel.add(decodeBtn);
        buttonPanel.add(pasteBtn);
        buttonPanel.add(clearBtn);
        buttonPanel.add(addToStoreBtn);
        buttonPanel.add(closeBtn);
        buttonPanel.add(statusLabel);
        inputPanel.add(buttonPanel, BorderLayout.SOUTH);

        add(inputPanel, BorderLayout.NORTH);
        add(detailPanel, BorderLayout.CENTER);

        getRootPane().setDefaultButton(decodeBtn);
        getRootPane()
                .registerKeyboardAction(
                        e -> dispose(),
                        KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0),
                        JComponent.WHEN_IN_FOCUSED_WINDOW);
    }

    private void decode() {
        String raw = normalize(inputArea.getText());
        if (raw.isEmpty()) {
            statusLabel.setText("Paste a token first");
            return;
        }
        decodeBtn.setEnabled(false);
        statusLabel.setText("Decoding...");
        new SwingWorker<JwtRecord, Void>() {
            @Override
            protected JwtRecord doInBackground() {
                JwtRecord record = JwtDecoder.decode(raw, "manual", "manual-decode");
                if (record != null) {
                    record.recomputeFindings(true);
                }
                return record;
            }

            @Override
            protected void done() {
                decodeBtn.setEnabled(true);
                try {
                    JwtRecord record = get();
                    if (record == null) {
                        statusLabel.setText("Invalid or unsupported token");
                        detailPanel.showNoSelection();
                        decodedRecord = null;
                        addToStoreBtn.setEnabled(false);
                        return;
                    }
                    decodedRecord = record;
                    detailPanel.displayJwt(record);
                    statusLabel.setText(
                            record.isJwe() ? "Decoded JWE header" : "Decoded token");
                    addToStoreBtn.setEnabled(true);
                } catch (Exception e) {
                    statusLabel.setText("Decode failed: " + e.getMessage());
                }
            }
        }.execute();
    }

    private void pasteFromClipboard() {
        try {
            var clipboard = java.awt.Toolkit.getDefaultToolkit().getSystemClipboard();
            if (clipboard.isDataFlavorAvailable(java.awt.datatransfer.DataFlavor.stringFlavor)) {
                Object data = clipboard.getData(java.awt.datatransfer.DataFlavor.stringFlavor);
                if (data != null) {
                    inputArea.setText(data.toString());
                    inputArea.setCaretPosition(0);
                    statusLabel.setText("Clipboard pasted — click Decode");
                }
            }
        } catch (Exception e) {
            statusLabel.setText("Could not read clipboard");
        }
    }

    private static String normalize(String text) {
        if (text == null) return "";
        String s = text.trim();
        if (s.toLowerCase(java.util.Locale.ROOT).startsWith("bearer ")) {
            s = s.substring(7).trim();
        }
        // Remove all whitespace/newlines pasted with the token.
        return s.replaceAll("\\s+", "");
    }

    private void addToStore() {
        if (decodedRecord == null) return;
        storage.addOrUpdate(decodedRecord);
        statusLabel.setText("Added to store");
        addToStoreBtn.setEnabled(false);
    }
}
