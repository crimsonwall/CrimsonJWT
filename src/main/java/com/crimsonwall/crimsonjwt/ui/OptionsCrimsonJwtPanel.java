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

import com.crimsonwall.crimsonjwt.config.CrimsonJwtParam;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.io.File;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JTextField;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.view.AbstractParamPanel;

/** Options panel under Tools -> Options -> Crimson JWT. */
@SuppressWarnings("serial")
public final class OptionsCrimsonJwtPanel extends AbstractParamPanel {

    private static final long serialVersionUID = 1L;

    private final CrimsonJwtParam param;
    private final JCheckBox autoCrack = new JCheckBox("Automatically test HS* tokens against common secrets and wordlist");
    private final JCheckBox alertsEnabled = new JCheckBox("Raise ZAP alerts for findings");
    private final JCheckBox processOther = new JCheckBox("Also process scanner/spider/fuzzer traffic");
    private final JCheckBox persist = new JCheckBox("Persist captured tokens to disk");
    private final JCheckBox clearOnSession = new JCheckBox("Clear captured tokens when the ZAP session changes");
    private final JCheckBox onlyInScope =
            new JCheckBox(I18n.t("crimsonjwt.options.onlyInScope", "Only analyze URLs in ZAP scope"));
    private final JTextField maxBodyField = new JTextField(12);
    private final JTextField maxStoredField = new JTextField(10);
    private final JTextField customNamesField = new JTextField(32);
    private final JTextField wordlistField = new JTextField(32);

    public OptionsCrimsonJwtPanel(CrimsonJwtParam param) {
        this.param = param;
        setName("Crimson JWT");
        setLayout(new GridBagLayout());
        GridBagConstraints gbc = new GridBagConstraints();
        gbc.insets = new Insets(3, 4, 3, 4);
        gbc.anchor = GridBagConstraints.WEST;
        gbc.fill = GridBagConstraints.HORIZONTAL;
        int row = 0;

        gbc.gridx = 0;
        gbc.gridy = row++;
        gbc.gridwidth = 2;
        add(autoCrack, gbc);
        gbc.gridy = row++;
        add(alertsEnabled, gbc);
        gbc.gridy = row++;
        add(processOther, gbc);
        gbc.gridy = row++;
        add(persist, gbc);
        gbc.gridy = row++;
        add(clearOnSession, gbc);
        gbc.gridy = row++;
        add(onlyInScope, gbc);

        autoCrack.setToolTipText("Run the bundled common-secret list (and wordlist) against HS* tokens");
        alertsEnabled.setToolTipText("Register findings as ZAP alerts");
        processOther.setToolTipText("Also scan spider, active scanner and fuzzer traffic (off by default for speed)");
        persist.setToolTipText(
                I18n.t("crimsonjwt.options.persist.tooltip",
                        "Save captured tokens to ZAP_HOME/crimsonjwt/jwt-store.xml. They are stored"
                                + " as clear text."));
        clearOnSession.setToolTipText("Clear captured tokens when switching to a different ZAP session");

        gbc.gridwidth = 1;
        gbc.gridy = row;
        add(new JLabel("Maximum body size to scan (KB):"), gbc);
        gbc.gridx = 1;
        maxBodyField.setToolTipText("Bodies larger than this are not scanned; minimum 1 KB");
        add(maxBodyField, gbc);
        row++;
        gbc.gridx = 0;
        gbc.gridy = row;
        add(new JLabel("Maximum stored tokens:"), gbc);
        gbc.gridx = 1;
        maxStoredField.setToolTipText("Oldest tokens are evicted when this limit is reached");
        add(maxStoredField, gbc);
        row++;
        gbc.gridx = 0;
        gbc.gridy = row;
        add(new JLabel("Extra token parameter/field names (comma separated):"), gbc);
        gbc.gridx = 1;
        customNamesField.setToolTipText("Additional query parameter/JSON field names that always hold a JWT");
        add(customNamesField, gbc);
        row++;
        gbc.gridx = 0;
        gbc.gridy = row;
        add(new JLabel("Additional wordlist file:"), gbc);
        gbc.gridx = 1;
        JButton browse = new JButton("Browse…");
        browse.setToolTipText("Choose a newline-delimited wordlist to add to the common-secret list");
        browse.addActionListener(e -> browseWordlist());
        add(wordlistField, gbc);
        gbc.gridx = 2;
        gbc.weightx = 0;
        add(browse, gbc);
        row++;

        gbc.gridx = 0;
        gbc.gridy = row;
        gbc.gridwidth = 3;
        JButton reset = new JButton("Reset to defaults");
        reset.addActionListener(e -> reset());
        add(reset, gbc);

        initParam(param);
    }

    private void browseWordlist() {
        JFileChooser chooser = new JFileChooser();
        if (wordlistField.getText() != null && !wordlistField.getText().isBlank()) {
            chooser.setSelectedFile(new File(wordlistField.getText()));
        }
        if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            wordlistField.setText(chooser.getSelectedFile().getAbsolutePath());
        }
    }

    @Override
    public void initParam(Object obj) {
        autoCrack.setSelected(param.isAutoCrack());
        alertsEnabled.setSelected(param.isAlertsEnabled());
        processOther.setSelected(param.isProcessOtherInitiators());
        persist.setSelected(param.isPersist());
        clearOnSession.setSelected(param.isClearOnSessionChange());
        onlyInScope.setSelected(param.isOnlyInScope());
        maxBodyField.setText(String.valueOf(Math.max(1, param.getMaxBodyBytes() / 1024)));
        maxStoredField.setText(String.valueOf(param.getMaxStoredTokens()));
        customNamesField.setText(param.getCustomTokenNames());
        wordlistField.setText(param.getWordlistPath());
    }

    @Override
    public void validateParam(Object obj) throws Exception {
        try {
            int maxBodyKb = Integer.parseInt(maxBodyField.getText().trim());
            if (maxBodyKb < 1) throw new IllegalArgumentException("Max body size must be at least 1 KB");
            int maxStored = Integer.parseInt(maxStoredField.getText().trim());
            if (maxStored < 100) throw new IllegalArgumentException("Max stored tokens must be at least 100");
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Enter valid whole numbers for limits");
        }
    }

    @Override
    public void saveParam(Object obj) throws Exception {
        validateParam(obj);
        param.setAutoCrack(autoCrack.isSelected());
        param.setAlertsEnabled(alertsEnabled.isSelected());
        param.setProcessOtherInitiators(processOther.isSelected());
        param.setPersist(persist.isSelected());
        param.setClearOnSessionChange(clearOnSession.isSelected());
        param.setOnlyInScope(onlyInScope.isSelected());
        param.setMaxBodyBytes(Integer.parseInt(maxBodyField.getText().trim()) * 1024);
        param.setMaxStoredTokens(Integer.parseInt(maxStoredField.getText().trim()));
        param.setCustomTokenNames(customNamesField.getText().trim());
        param.setWordlistPath(wordlistField.getText().trim());
        if (param.getConfig() != null) {
            param.getConfig().save();
        }
    }

    @Override
    public void reset() {
        param.setAutoCrack(true);
        param.setAlertsEnabled(true);
        param.setProcessOtherInitiators(false);
        param.setPersist(true);
        param.setClearOnSessionChange(false);
        param.setOnlyInScope(false);
        param.setMaxBodyBytes(2 * 1024 * 1024);
        param.setMaxStoredTokens(10_000);
        param.setCustomTokenNames("");
        param.setWordlistPath("");
        initParam(param);
    }
}
