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

import com.crimsonwall.crimsonjwt.analysis.Finding;
import com.crimsonwall.crimsonjwt.jwt.JwtRecord;
import com.crimsonwall.crimsonjwt.store.JwtStorage;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTabbedPane;
import javax.swing.JTextArea;
import javax.swing.JTextPane;
import javax.swing.SwingUtilities;
import javax.swing.text.BadLocationException;
import javax.swing.text.Style;
import javax.swing.text.StyleConstants;
import javax.swing.text.StyleContext;
import javax.swing.text.StyledDocument;

/** Interactive JWT detail view: decoded JSON, raw token, findings and metadata tabs. */
@SuppressWarnings("serial")
public final class JwtDetailPanel extends JPanel {

    private static final long serialVersionUID = 1L;

    private static final DateTimeFormatter FMT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss z").withZone(ZoneId.systemDefault());

    private static final Map<String, String> CLAIM_ANNOTATIONS =
            Map.ofEntries(
                    Map.entry("iss", "Issuer — who issued the token"),
                    Map.entry("sub", "Subject — who the token is about"),
                    Map.entry("aud", "Audience — intended recipients"),
                    Map.entry("exp", "Expiration — token must not be accepted after this time"),
                    Map.entry("iat", "Issued At — when the token was issued"),
                    Map.entry("nbf", "Not Before — token must not be accepted before this time"),
                    Map.entry("jti", "JWT ID — unique token identifier"),
                    Map.entry("alg", "Algorithm — signing/encryption algorithm"),
                    Map.entry("kid", "Key ID — hint identifying the key"),
                    Map.entry("typ", "Type — media type of the token"),
                    Map.entry("cty", "Content Type"),
                    Map.entry("jku", "JWK Set URL — URL pointing to a JWK set"),
                    Map.entry("x5u", "X.509 URL — URL pointing to a certificate"),
                    Map.entry("x5t", "X.509 SHA-1 thumbprint"),
                    Map.entry("x5t#S256", "X.509 SHA-256 thumbprint"),
                    Map.entry("jwk", "Embedded JSON Web Key"),
                    Map.entry("crit", "Critical header extensions"),
                    Map.entry("scope", "Granted OAuth scopes"),
                    Map.entry("scp", "Granted scopes (array/string)"),
                    Map.entry("roles", "Assigned roles"),
                    Map.entry("azp", "Authorized party (client)"),
                    Map.entry("nonce", "OIDC nonce"),
                    Map.entry("auth_time", "Authentication time"),
                    Map.entry("at_hash", "Access token hash"),
                    Map.entry("c_hash", "Authorization code hash"),
                    Map.entry("upn", "User Principal Name"),
                    Map.entry("groups", "Group memberships"),
                    Map.entry("preferred_username", "Preferred username"),
                    Map.entry("email", "Email address"),
                    Map.entry("email_verified", "Whether the email is verified"),
                    Map.entry("name", "Display name"),
                    Map.entry("given_name", "First name"),
                    Map.entry("family_name", "Last name"),
                    Map.entry("locale", "Locale"),
                    Map.entry("zoneinfo", "Time zone"),
                    Map.entry("acr", "Authentication context class"),
                    Map.entry("amr", "Authentication methods"),
                    Map.entry("sid", "Session ID"));

    private JwtStorage storage;
    private final JLabel titleLabel;
    private final JLabel statusBadge = new UiComponents.PillLabel();
    private final JTabbedPane tabs;
    private final JTextPane decodedPane;
    private final JTextPane rawPane;
    private final JPanel findingsPanel;
    private final JPanel metadataPanel;
    private final JButton copyBtn;
    private final JButton tamperBtn;
    private final JButton verifyBtn;
    private final JButton compareBtn;
    private JwtRecord currentRecord;
    private Consumer<JwtRecord> navigateHandler;
    private Consumer<JwtRecord> tamperHandler;
    private Consumer<JwtRecord> verifyHandler;
    private Consumer<JwtRecord> compareHandler;

    public JwtDetailPanel(JwtStorage storage) {
        this.storage = storage;
        setLayout(new BorderLayout());
        setBorder(BorderFactory.createTitledBorder("JWT Detail"));
        setMinimumSize(new Dimension(280, 200));

        titleLabel = new JLabel("No JWT selected");
        titleLabel.setFont(titleLabel.getFont().deriveFont(Font.BOLD, 13f));
        JPanel header = new JPanel(new BorderLayout(6, 4));
        header.setBorder(BorderFactory.createEmptyBorder(4, 6, 4, 6));
        header.add(titleLabel, BorderLayout.CENTER);
        header.add(statusBadge, BorderLayout.EAST);

        JPanel actions = new JPanel(new FlowLayout(FlowLayout.LEFT, 4, 2));
        copyBtn = btn("Copy ▾", this::showCopyMenu);
        copyBtn.setToolTipText("Copy token, header, payload, signature or request format");
        tamperBtn = btn("Tamper", () -> { if (tamperHandler != null && currentRecord != null) tamperHandler.accept(currentRecord); });
        tamperBtn.setToolTipText("Edit claims, apply JWT attack presets and send to Requester");
        verifyBtn = btn("Verify", () -> { if (verifyHandler != null && currentRecord != null) verifyHandler.accept(currentRecord); });
        verifyBtn.setToolTipText("Verify the token signature with a secret, PEM key or JWKS URL");
        compareBtn = btn("Compare", () -> { if (compareHandler != null && currentRecord != null) compareHandler.accept(currentRecord); });
        compareBtn.setToolTipText("Compare this token's claims with another captured token");
        actions.add(copyBtn);
        actions.add(tamperBtn);
        actions.add(verifyBtn);
        actions.add(compareBtn);
        tamperBtn.setEnabled(false);
        verifyBtn.setEnabled(false);
        compareBtn.setEnabled(false);

        JPanel top = new JPanel(new BorderLayout());
        top.add(header, BorderLayout.NORTH);
        top.add(actions, BorderLayout.SOUTH);

        decodedPane = createTextPane();
        rawPane = createTextPane();
        findingsPanel = new JPanel();
        findingsPanel.setLayout(new BoxLayout(findingsPanel, BoxLayout.Y_AXIS));
        findingsPanel.setBorder(BorderFactory.createEmptyBorder(6, 6, 6, 6));
        metadataPanel = new JPanel();
        metadataPanel.setLayout(new BoxLayout(metadataPanel, BoxLayout.Y_AXIS));
        metadataPanel.setBorder(BorderFactory.createEmptyBorder(6, 6, 6, 6));

        tabs = new JTabbedPane();
        tabs.addTab("Decoded", new JScrollPane(decodedPane));
        tabs.addTab("Raw", new JScrollPane(rawPane));
        tabs.addTab("Findings", new JScrollPane(findingsPanel));
        tabs.addTab("Metadata", new JScrollPane(metadataPanel));
        tabs.setToolTipTextAt(0, "Pretty-printed header and payload with claim annotations");
        tabs.setToolTipTextAt(1, "Raw token colour-coded by segment");
        tabs.setToolTipTextAt(2, "Security findings for this token");
        tabs.setToolTipTextAt(3, "Capture metadata and related tokens");

        add(top, BorderLayout.NORTH);
        add(tabs, BorderLayout.CENTER);
        setButtonsEnabled(false);
        showNoSelection();
    }

    public void setNavigateHandler(Consumer<JwtRecord> handler) {
        this.navigateHandler = handler;
    }

    public void setTamperHandler(Consumer<JwtRecord> handler) {
        this.tamperHandler = handler;
    }

    public void setVerifyHandler(Consumer<JwtRecord> handler) {
        this.verifyHandler = handler;
    }

    public void setCompareHandler(Consumer<JwtRecord> handler) {
        this.compareHandler = handler;
    }

    private void showCopyMenu() {
        JwtRecord record = currentRecord;
        if (record == null) return;
        javax.swing.JPopupMenu menu = new javax.swing.JPopupMenu();
        menu.add(menuItem("Copy Token", () -> copy(record.getRawToken())));
        menu.add(menuItem("Copy Header JSON", () -> copy(JsonUtil.toJson(record.getHeaderFields()))));
        menu.add(menuItem("Copy Payload JSON", () -> copy(JsonUtil.toJson(record.getPayloadFields()))));
        menu.add(menuItem("Copy Signature", () -> copy(record.getSignature())));
        menu.addSeparator();
        menu.add(menuItem("Copy as Bearer", () -> copy("Authorization: Bearer " + record.getRawToken())));
        menu.add(menuItem("Copy as Cookie", () -> copy("Cookie: token=" + record.getRawToken())));
        menu.add(menuItem("Copy as curl", () -> copy(buildCurl(record))));
        menu.show(copyBtn, 0, copyBtn.getHeight());
    }

    private static javax.swing.JMenuItem menuItem(String text, Runnable action) {
        javax.swing.JMenuItem item = new javax.swing.JMenuItem(text);
        item.addActionListener(e -> action.run());
        return item;
    }

    private static String buildCurl(JwtRecord record) {
        String uri = record.getFirstRequestUri();
        String method = record.getFirstRequestMethod();
        if (uri == null || uri.isBlank()) {
            String issuer = record.getIssuer();
            uri =
                    issuer != null && (issuer.startsWith("http://") || issuer.startsWith("https://"))
                            ? issuer
                            : "https://" + (issuer != null && !issuer.isBlank() ? issuer : "example.com");
            method = "GET";
        }
        return "curl -s -X "
                + method
                + " -H 'Authorization: Bearer "
                + record.getRawToken()
                + "' '"
                + uri.replace("'", "'\\''")
                + "'";
    }

    public JwtRecord getCurrentRecord() {
        return currentRecord;
    }

    private JButton btn(String text, Runnable action) {
        JButton b = new JButton(text);
        b.setMargin(new java.awt.Insets(2, 7, 2, 7));
        b.setFocusable(false);
        b.addActionListener(e -> action.run());
        return b;
    }

    private JTextPane createTextPane() {
        JTextPane pane = new JTextPane();
        pane.setEditable(false);
        pane.setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        return pane;
    }

    private void setButtonsEnabled(boolean enabled) {
        copyBtn.setEnabled(enabled);
        tamperBtn.setEnabled(enabled && tamperHandler != null);
        verifyBtn.setEnabled(enabled && verifyHandler != null);
        compareBtn.setEnabled(enabled && compareHandler != null);
    }

    public void displayJwt(JwtRecord record) {
        Runnable r =
                () -> {
                    currentRecord = record;
                    if (record == null) {
                        showNoSelection();
                        return;
                    }
                    titleLabel.setText(record.getLabel());
                    titleLabel.setToolTipText(
                            record.getLabel() + "\nSHA-256: " + record.getTokenHash());
                    UiComponents.PillLabel pill = (UiComponents.PillLabel) statusBadge;
                    String status = record.getValidityStatus();
                    if (record.isJwe()) {
                        pill.setBadge(new Color(0x6B, 0x36, 0xBF), Color.WHITE, "JWE encrypted");
                    } else {
                        Color bg;
                        Color fg = Color.WHITE;
                        String text;
                        switch (status) {
                            case "valid" -> { bg = new Color(0x2E, 0x7D, 0x32); text = "Valid"; }
                            case "expired" -> { bg = new Color(0xC6, 0x28, 0x28); text = "Expired"; }
                            case "not yet valid" -> { bg = new Color(0xF2, 0xB7, 0x05); fg = Color.BLACK; text = "Not yet valid"; }
                            default -> { bg = new Color(0x75, 0x75, 0x75); text = "Unknown"; }
                        }
                        pill.setBadge(bg, fg, text);
                    }
                    setButtonsEnabled(true);
                    renderDecoded(record);
                    renderRaw(record);
                    renderFindings(record);
                    renderMetadata(record);
                    int count = record.getFindings().size();
                    tabs.setTitleAt(2, count == 0 ? "Findings" : "Findings (" + count + ")");
                };
        runOnEdt(r);
    }

    public void refreshCurrent() {
        if (currentRecord != null) displayJwt(currentRecord);
    }

    public void showNoSelection() {
        Runnable r =
                () -> {
                    currentRecord = null;
                    titleLabel.setText("No JWT selected");
                    titleLabel.setToolTipText(null);
                    ((UiComponents.PillLabel) statusBadge).setBadge(ThemeColors.getMutedForeground(), Color.WHITE, "—");
                    tabs.setTitleAt(2, "Findings");
                    setButtonsEnabled(false);
                    renderWelcome(decodedPane);
                    clearPane(rawPane);
                    findingsPanel.removeAll();
                    findingsPanel.add(mutedLabel("Select a token to see findings."));
                    metadataPanel.removeAll();
                    metadataPanel.add(mutedLabel("Select a token to see metadata."));
                    findingsPanel.revalidate();
                    findingsPanel.repaint();
                    metadataPanel.revalidate();
                    metadataPanel.repaint();
                };
        runOnEdt(r);
    }

    private void renderWelcome(JTextPane pane) {
        clearPane(pane);
        StyledDocument doc = pane.getStyledDocument();
        try {
            Style title = addStyle(doc, "title", ThemeColors.getTextForeground(), true, 15, false);
            Style body = addStyle(doc, "body", ThemeColors.getMutedForeground(), false, 12, false);
            doc.insertString(doc.getLength(), " No JWT selected\n\n", title);
            doc.insertString(
                    doc.getLength(),
                    " Browse through the ZAP proxy to capture JWTs, or paste a token\n"
                            + " with the 'Decode JWT' button.\n\n"
                            + " JWTs are extracted from headers, cookies, query parameters,\n"
                            + " request/response bodies and JSON arrays.\n",
                    body);
        } catch (BadLocationException ignored) {
        }
    }

    private void renderDecoded(JwtRecord record) {
        clearPane(decodedPane);
        StyledDocument doc = decodedPane.getStyledDocument();
        Style keyStyle = addStyle(doc, "key", ThemeColors.getKeyColor(), false, 12, false);
        Style sectionStyle = addStyle(doc, "section", ThemeColors.getSectionColor(), true, 13, false);
        Style headerTitle = addStyle(doc, "hdr", ThemeColors.getHeaderAccent(), true, 13, false);
        Style payloadTitle = addStyle(doc, "pld", ThemeColors.getPayloadAccent(), true, 13, false);
        Style sigTitle = addStyle(doc, "sig", ThemeColors.getSignatureAccent(), true, 13, false);
        Style muted = addStyle(doc, "muted", ThemeColors.getMutedForeground(), false, 11, true);
        Style normal = addStyle(doc, "normal", ThemeColors.getTextForeground(), false, 12, false);
        Style stringStyle = addStyle(doc, "str", jsonStringColor(), false, 12, false);
        Style numberStyle = addStyle(doc, "num", jsonNumberColor(), false, 12, false);
        Style boolStyle = addStyle(doc, "bool", jsonBoolColor(), false, 12, false);
        try {
            doc.insertString(doc.getLength(), "HEADER\n", headerTitle);
            appendJson(doc, record.getHeaderFields(), 0, keyStyle, stringStyle, numberStyle, boolStyle, muted, normal, null);
            doc.insertString(doc.getLength(), "\nPAYLOAD\n", payloadTitle);
            appendJson(doc, record.getPayloadFields(), 0, keyStyle, stringStyle, numberStyle, boolStyle, muted, normal, record);
            doc.insertString(doc.getLength(), "\nSIGNATURE\n", sigTitle);
            if (record.isJwe()) {
                doc.insertString(doc.getLength(), "  (JWE encrypted payload; encrypted key "
                        + record.getEncryptedKeyLength() + " chars, ciphertext "
                        + record.getCiphertextLength() + " chars)\n", muted);
            } else {
                doc.insertString(doc.getLength(), "  " + record.getSignature() + "\n", normal);
            }
            doc.insertString(doc.getLength(), "\nVALIDITY\n", sectionStyle);
            Long iat = record.getIssuedAt();
            Long nbf = record.getNotBefore();
            Long exp = record.getExpires();
            if (iat != null) doc.insertString(doc.getLength(), "  Issued at: " + FMT.format(Instant.ofEpochSecond(iat)) + "\n", normal);
            if (nbf != null) doc.insertString(doc.getLength(), "  Not before: " + FMT.format(Instant.ofEpochSecond(nbf)) + "\n", normal);
            if (exp != null) {
                doc.insertString(doc.getLength(), "  Expires: " + FMT.format(Instant.ofEpochSecond(exp)) + " (" + relative(exp) + ")\n", normal);
            }
            if (record.isJwe()) {
                doc.insertString(doc.getLength(), "  Encrypted JWE token — payload not readable\n", muted);
            }
        } catch (BadLocationException ignored) {
        }
        decodedPane.setCaretPosition(0);
    }

    @SuppressWarnings("unchecked")
    private void appendJson(
            StyledDocument doc,
            Object value,
            int indent,
            Style keyStyle,
            Style stringStyle,
            Style numberStyle,
            Style boolStyle,
            Style muted,
            Style normal,
            JwtRecord record)
            throws BadLocationException {
        if (value instanceof Map<?, ?> map) {
            doc.insertString(doc.getLength(), "{\n", normal);
            int i = 0;
            for (Map.Entry<?, ?> e : map.entrySet()) {
                indent(doc, indent + 1);
                String key = String.valueOf(e.getKey());
                doc.insertString(doc.getLength(), "\"" + key + "\"", keyStyle);
                doc.insertString(doc.getLength(), ": ", normal);
                appendScalarOrContainer(
                        doc, e.getValue(), indent + 1, keyStyle, stringStyle, numberStyle, boolStyle, muted, normal, record, key);
                if (++i < map.size()) doc.insertString(doc.getLength(), ",", normal);
                doc.insertString(doc.getLength(), "\n", normal);
            }
            indent(doc, indent);
            doc.insertString(doc.getLength(), "}", normal);
        } else if (value instanceof List<?> list) {
            doc.insertString(doc.getLength(), "[\n", normal);
            for (int i = 0; i < list.size(); i++) {
                indent(doc, indent + 1);
                appendScalarOrContainer(doc, list.get(i), indent + 1, keyStyle, stringStyle, numberStyle, boolStyle, muted, normal, record, null);
                if (i + 1 < list.size()) doc.insertString(doc.getLength(), ",", normal);
                doc.insertString(doc.getLength(), "\n", normal);
            }
            indent(doc, indent);
            doc.insertString(doc.getLength(), "]", normal);
        } else {
            appendScalar(doc, value, stringStyle, numberStyle, boolStyle, normal);
        }
    }

    private void appendScalarOrContainer(
            StyledDocument doc,
            Object value,
            int indent,
            Style keyStyle,
            Style stringStyle,
            Style numberStyle,
            Style boolStyle,
            Style muted,
            Style normal,
            JwtRecord record,
            String key)
            throws BadLocationException {
        if (value instanceof Map<?, ?> || value instanceof List<?>) {
            appendJson(doc, value, indent, keyStyle, stringStyle, numberStyle, boolStyle, muted, normal, record);
        } else {
            appendScalar(doc, value, stringStyle, numberStyle, boolStyle, normal);
            if (record != null && key != null) {
                appendClaimAnnotation(doc, key, value, muted);
            }
        }
    }

    private void appendClaimAnnotation(
            StyledDocument doc, String key, Object value, Style muted) throws BadLocationException {
        if (("exp".equals(key) || "iat".equals(key) || "nbf".equals(key)) && value instanceof Number n) {
            long epoch = n.longValue();
            String extra = "  // " + FMT.format(Instant.ofEpochSecond(epoch));
            if ("exp".equals(key)) extra += " (" + relative(epoch) + ")";
            doc.insertString(doc.getLength(), extra, muted);
            return;
        }
        String note = CLAIM_ANNOTATIONS.get(key);
        if (note != null) {
            doc.insertString(doc.getLength(), "  // " + note, muted);
        }
    }

    private void appendScalar(
            StyledDocument doc, Object value, Style stringStyle, Style numberStyle, Style boolStyle, Style normal)
            throws BadLocationException {
        if (value == null) {
            doc.insertString(doc.getLength(), "null", normal);
        } else if (value instanceof String s) {
            doc.insertString(doc.getLength(), "\"" + escapeJson(s) + "\"", stringStyle);
        } else if (value instanceof Number) {
            doc.insertString(doc.getLength(), value.toString(), numberStyle);
        } else if (value instanceof Boolean) {
            doc.insertString(doc.getLength(), value.toString(), boolStyle);
        } else {
            doc.insertString(doc.getLength(), "\"" + escapeJson(String.valueOf(value)) + "\"", stringStyle);
        }
    }

    private void indent(StyledDocument doc, int level) throws BadLocationException {
        doc.insertString(doc.getLength(), "  ".repeat(level), doc.getStyle("normal"));
    }

    private void renderRaw(JwtRecord record) {
        clearPane(rawPane);
        StyledDocument doc = rawPane.getStyledDocument();
        Style normal = addStyle(doc, "normal", ThemeColors.getTextForeground(), false, 12, false);
        Style header = addStyle(doc, "hdr", ThemeColors.getHeaderAccent(), true, 12, false);
        Style payload = addStyle(doc, "pld", ThemeColors.getPayloadAccent(), true, 12, false);
        Style sig = addStyle(doc, "sig", ThemeColors.getSignatureAccent(), true, 12, false);
        String raw = record.getRawToken();
        String[] parts = raw.split("\\.", -1);
        try {
            if (parts.length >= 3) {
                doc.insertString(doc.getLength(), parts[0], header);
                doc.insertString(doc.getLength(), ".", normal);
                doc.insertString(doc.getLength(), parts[1], payload);
                doc.insertString(doc.getLength(), ".", normal);
                doc.insertString(doc.getLength(), parts[2], sig);
                if (parts.length > 3) {
                    for (int i = 3; i < parts.length; i++) {
                        doc.insertString(doc.getLength(), "." + parts[i], normal);
                    }
                }
            } else {
                doc.insertString(doc.getLength(), raw, normal);
            }
            doc.insertString(doc.getLength(), "\n\n", normal);
            doc.insertString(doc.getLength(), "Header", header);
            doc.insertString(doc.getLength(), "  ·  ", normal);
            doc.insertString(doc.getLength(), "Payload", payload);
            doc.insertString(doc.getLength(), "  ·  ", normal);
            doc.insertString(doc.getLength(), "Signature", sig);
            doc.insertString(doc.getLength(), "\n", normal);
        } catch (BadLocationException ignored) {
        }
        rawPane.setCaretPosition(0);
    }

    private void renderFindings(JwtRecord record) {
        findingsPanel.removeAll();
        List<Finding> findings = record.getFindings();
        if (findings.isEmpty()) {
            findingsPanel.add(mutedLabel("✓ No security issues found."));
        } else {
            for (Finding f : findings) {
                JPanel row = new JPanel(new BorderLayout(6, 2));
                row.setBorder(BorderFactory.createEmptyBorder(5, 2, 8, 2));
                row.setAlignmentX(LEFT_ALIGNMENT);
                JPanel top = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
                top.add(UiComponents.severityBadge(f.getSeverity()));
                JLabel title = new JLabel(f.getTitle());
                title.setFont(title.getFont().deriveFont(Font.BOLD, 12f));
                top.add(title);
                row.add(top, BorderLayout.NORTH);
                JPanel body = new JPanel();
                body.setLayout(new BoxLayout(body, BoxLayout.Y_AXIS));
                body.add(wrappedText(f.getDescription(), ThemeColors.getMutedForeground(), false, false));
                JTextArea solution =
                        wrappedText("Fix: " + f.getSolution(), ThemeColors.getTextForeground(), false, true);
                solution.setBorder(BorderFactory.createEmptyBorder(3, 0, 0, 0));
                body.add(solution);
                row.add(body, BorderLayout.CENTER);
                findingsPanel.add(row);
            }
        }
        findingsPanel.revalidate();
        findingsPanel.repaint();
    }

    private void renderMetadata(JwtRecord record) {
        metadataPanel.removeAll();
        addMetaRow("Hash", record.getTokenHash());
        addMetaRow("First seen", FMT.format(Instant.ofEpochMilli(record.getFirstSeenEpochMs())));
        addMetaRow("Last seen", FMT.format(Instant.ofEpochMilli(record.getLastSeenEpochMs())));
        addMetaRow("Domains", String.join(", ", record.getTlds()));
        addMetaRow("Sources", String.join(", ", record.getSources()));
        addMetaRow("Requests", String.join("\n", record.getRequestContexts()));
        if (record.isJwe()) {
            addMetaRow("Type", "JWE (encrypted)");
            addMetaRow("Encrypted key", record.getEncryptedKeyLength() + " chars");
            addMetaRow("Ciphertext", record.getCiphertextLength() + " chars");
        }
        if (storage != null) {
            List<JwtRecord> related = storage.findRelated(record);
            JLabel relTitle = new JLabel("Related tokens (" + related.size() + ")");
            relTitle.setFont(relTitle.getFont().deriveFont(Font.BOLD, 12f));
            relTitle.setBorder(BorderFactory.createEmptyBorder(10, 0, 4, 0));
            relTitle.setAlignmentX(LEFT_ALIGNMENT);
            metadataPanel.add(relTitle);
            if (related.isEmpty()) {
                metadataPanel.add(mutedLabel("None"));
            } else {
                for (JwtRecord rel : related) {
                    JButton link = new JButton(rel.getLabel());
                    link.setBorder(BorderFactory.createEmptyBorder(2, 0, 2, 0));
                    link.setContentAreaFilled(false);
                    link.setForeground(ThemeColors.getPayloadAccent());
                    link.setCursor(Cursor.getPredefinedCursor(Cursor.HAND_CURSOR));
                    link.setAlignmentX(LEFT_ALIGNMENT);
                    link.addActionListener(e -> {
                        if (navigateHandler != null) navigateHandler.accept(rel);
                    });
                    metadataPanel.add(link);
                }
            }
        }
        metadataPanel.add(Box.createVerticalGlue());
        metadataPanel.revalidate();
        metadataPanel.repaint();
    }

    private void addMetaRow(String label, String value) {
        JLabel l = new JLabel(label + ":");
        l.setFont(l.getFont().deriveFont(Font.BOLD, 12f));
        l.setAlignmentX(LEFT_ALIGNMENT);
        metadataPanel.add(l);
        JTextArea v = wrappedText(value == null ? "" : value, ThemeColors.getMutedForeground(), false, false);
        v.setBorder(BorderFactory.createEmptyBorder(0, 8, 0, 0));
        metadataPanel.add(v);
        metadataPanel.add(Box.createVerticalStrut(5));
    }

    private JTextArea wrappedText(String text, Color color, boolean bold, boolean italic) {
        JTextArea area = new JTextArea(text == null ? "" : text);
        area.setEditable(false);
        area.setOpaque(false);
        area.setLineWrap(true);
        area.setWrapStyleWord(true);
        area.setFocusable(false);
        area.setBorder(null);
        int style = (bold ? Font.BOLD : Font.PLAIN) | (italic ? Font.ITALIC : 0);
        area.setFont(getFont().deriveFont(style, 12f));
        area.setForeground(color);
        area.setAlignmentX(LEFT_ALIGNMENT);
        return area;
    }

    private JLabel mutedLabel(String text) {
        JLabel l = new JLabel(text);
        l.setForeground(ThemeColors.getMutedForeground());
        l.setAlignmentX(LEFT_ALIGNMENT);
        return l;
    }

    private Color jsonStringColor() {
        return ThemeColors.isDarkTheme() ? new Color(0xCE, 0x91, 0x78) : new Color(0xA3, 0x15, 0x15);
    }

    private Color jsonNumberColor() {
        return ThemeColors.isDarkTheme() ? new Color(0xB5, 0xCE, 0xA8) : new Color(0x09, 0x86, 0x58);
    }

    private Color jsonBoolColor() {
        return ThemeColors.isDarkTheme() ? new Color(0x56, 0x9C, 0xD6) : new Color(0x00, 0x00, 0xC0);
    }

    private void clearPane(JTextPane pane) {
        try {
            pane.getStyledDocument().remove(0, pane.getStyledDocument().getLength());
        } catch (BadLocationException ignored) {
        }
    }

    private Style addStyle(StyledDocument doc, String name, Color color, boolean bold, int size, boolean italic) {
        Style style = doc.addStyle(name, doc.getStyle(StyleContext.DEFAULT_STYLE));
        StyleConstants.setForeground(style, color);
        StyleConstants.setBold(style, bold);
        StyleConstants.setItalic(style, italic);
        StyleConstants.setFontSize(style, size);
        return style;
    }

    private static String relative(long epochSeconds) {
        Duration d = Duration.between(Instant.now(), Instant.ofEpochSecond(epochSeconds));
        if (d.isNegative()) return "expired " + formatDuration(d.abs()) + " ago";
        return "expires in " + formatDuration(d);
    }

    private static String formatDuration(Duration d) {
        long s = Math.abs(d.getSeconds());
        if (s < 60) return s + "s";
        if (s < 3600) return (s / 60) + "m " + (s % 60) + "s";
        if (s < 86400) return (s / 3600) + "h " + ((s % 3600) / 60) + "m";
        return (s / 86400) + "d " + ((s % 86400) / 3600) + "h";
    }

    private static String escapeJson(String s) {
        return s.replace("\\", "\\\\").replace("\"", "\\\"");
    }

    private static String escapeHtml(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;");
    }

    private void copy(String text) {
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(text), null);
        copyBtn.setText("Copied ✓");
        javax.swing.Timer timer =
                new javax.swing.Timer(
                        1200,
                        e -> {
                            copyBtn.setText("Copy ▾");
                        });
        timer.setRepeats(false);
        timer.start();
    }

    private static void runOnEdt(Runnable r) {
        if (SwingUtilities.isEventDispatchThread()) r.run();
        else SwingUtilities.invokeLater(r);
    }

    public void cleanup() {
        storage = null;
        navigateHandler = null;
        tamperHandler = null;
        verifyHandler = null;
        compareHandler = null;
    }
}
