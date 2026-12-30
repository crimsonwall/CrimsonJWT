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

import com.crimsonwall.crimsonjwt.analysis.JwtVerifier;
import com.crimsonwall.crimsonjwt.analysis.Severity;
import com.crimsonwall.crimsonjwt.jwt.JwtRecord;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dialog;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Window;
import java.awt.event.KeyEvent;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.KeyStroke;
import javax.swing.SwingWorker;

/** Dialog for verifying a JWS against an HMAC secret, PEM public key, JWKS URL or OIDC issuer. */
@SuppressWarnings("serial")
public final class JwtVerifyDialog extends JDialog {

    private static final long serialVersionUID = 1L;
    private static final String[] MODES = {
        "Auto", "HMAC secret", "PEM public key", "JWKS URL", "OIDC discovery"
    };

    private final JwtRecord record;
    private final JComboBox<String> modeCombo = new JComboBox<>(MODES);
    private final JTextArea keyArea = new JTextArea(4, 50);
    private final JTextArea resultArea = new JTextArea(2, 50);
    private final JButton verifyBtn = new JButton("Verify");

    public JwtVerifyDialog(Window owner, JwtRecord record) {
        super(owner, "Crimson JWT — Verify Signature", Dialog.ModalityType.MODELESS);
        this.record = record;
        setLayout(new BorderLayout(8, 8));
        setSize(700, 420);
        setLocationRelativeTo(owner);

        resultArea.setEditable(false);
        resultArea.setOpaque(false);
        resultArea.setLineWrap(true);
        resultArea.setWrapStyleWord(true);
        resultArea.setBorder(BorderFactory.createEmptyBorder(4, 4, 4, 4));
        resultArea.setFont(resultArea.getFont().deriveFont(Font.BOLD, 12f));

        JPanel top = new JPanel(new BorderLayout(4, 4));
        JPanel modePanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));
        modePanel.add(new JLabel("Algorithm: " + (record.getAlgorithm() == null ? "unknown" : record.getAlgorithm())));
        modePanel.add(new JLabel("  Key source:"));
        modeCombo.setToolTipText(
                "Auto tries HMAC/PEM/JWKS/OIDC; choose a specific mode to force it");
        modePanel.add(modeCombo);
        top.add(modePanel, BorderLayout.NORTH);

        keyArea.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        keyArea.setLineWrap(true);
        keyArea.setWrapStyleWord(true);
        keyArea.setToolTipText("HMAC secret, PEM public key, JWKS URL, or OIDC issuer URL");
        JPanel keyPanel = new JPanel(new BorderLayout());
        keyPanel.setBorder(
                BorderFactory.createTitledBorder(
                        "Secret / PEM public key / JWKS URL / OIDC issuer (leave empty to try issuer discovery)"));
        keyPanel.add(new JScrollPane(keyArea), BorderLayout.CENTER);
        top.add(keyPanel, BorderLayout.CENTER);
        add(top, BorderLayout.NORTH);

        JPanel bottom = new JPanel(new BorderLayout(4, 4));
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));
        verifyBtn.setToolTipText("Verify the token signature against the supplied key or URL");
        verifyBtn.addActionListener(e -> verify());
        JButton closeBtn = new JButton(I18n.t("crimsonjwt.button.close", "Close"));
        closeBtn.addActionListener(e -> dispose());
        buttons.add(verifyBtn);
        buttons.add(closeBtn);
        bottom.add(buttons, BorderLayout.NORTH);
        bottom.add(resultArea, BorderLayout.CENTER);
        add(bottom, BorderLayout.CENTER);
        getRootPane().setDefaultButton(verifyBtn);
        getRootPane()
                .registerKeyboardAction(
                        e -> dispose(),
                        KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0),
                        JComponent.WHEN_IN_FOCUSED_WINDOW);
    }

    private void verify() {
        verifyBtn.setEnabled(false);
        resultArea.setForeground(ThemeColors.getLabelForeground());
        resultArea.setText("Verifying...");
        String key = keyArea.getText().trim();
        String mode = (String) modeCombo.getSelectedItem();
        new SwingWorker<JwtVerifier.Result, Void>() {
            @Override
            protected JwtVerifier.Result doInBackground() {
                return JwtVerifier.verify(record, key, mode);
            }

            @Override
            protected void done() {
                verifyBtn.setEnabled(true);
                try {
                    JwtVerifier.Result result = get();
                    resultArea.setForeground(
                            result.valid()
                                    ? new Color(0x2E, 0x7D, 0x32)
                                    : ThemeColors.getSeverityColor(Severity.CRITICAL));
                    resultArea.setText((result.valid() ? "✓ " : "✗ ") + result.message());
                } catch (Exception e) {
                    resultArea.setForeground(ThemeColors.getSeverityColor(Severity.CRITICAL));
                    resultArea.setText("Verification error: " + e.getMessage());
                }
            }
        }.execute();
    }
}
