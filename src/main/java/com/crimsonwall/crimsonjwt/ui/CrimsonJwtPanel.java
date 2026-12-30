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
import com.crimsonwall.crimsonjwt.analysis.Finding;
import com.crimsonwall.crimsonjwt.analysis.Severity;
import com.crimsonwall.crimsonjwt.jwt.JwtRecord;
import com.crimsonwall.crimsonjwt.store.JwtStorage;
import com.crimsonwall.crimsonjwt.store.JwtStorageListener;
import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.event.ActionEvent;
import java.awt.event.KeyEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.io.File;
import java.io.FileWriter;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import javax.swing.AbstractAction;
import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextField;
import javax.swing.KeyStroke;
import javax.swing.ListSelectionModel;
import javax.swing.RowFilter;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.event.DocumentEvent;
import javax.swing.event.DocumentListener;
import javax.swing.table.TableRowSorter;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.json.JSONArray;
import org.json.JSONObject;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.extension.AbstractPanel;

@SuppressWarnings("serial")
public final class CrimsonJwtPanel extends AbstractPanel implements JwtStorageListener {

    private static final long serialVersionUID = 1L;
    private static final Logger LOGGER = LogManager.getLogger(CrimsonJwtPanel.class);

    private static final DateTimeFormatter DATE_FMT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault());
    private static final Object COORD_TABLE = new Object();
    private static final Object COORD_FILTER = new Object();

    private final ExtensionCrimsonJwt extension;
    private final JwtStorage storage;
    private final JwtFilter filter = new JwtFilter();
    private final UiUpdateCoordinator coordinator = new UiUpdateCoordinator();
    private final JwtTableModel tableModel = new JwtTableModel();
    private final JTable table;
    private final TableRowSorter<JwtTableModel> sorter;
    private final JTextField searchField = new JTextField(18);
    private final JComboBox<JwtFilter.RiskFilter> riskFilter =
            new JComboBox<>(JwtFilter.RiskFilter.values());
    private final JComboBox<JwtFilter.StatusFilter> statusFilter =
            new JComboBox<>(JwtFilter.StatusFilter.values());
    private final JwtDetailPanel detailPanel;
    private final JLabel statusLabel = new JLabel(" ");
    private final Timer statusTimer;
    private final CardLayout tableCards = new CardLayout();
    private final JPanel tableCard = new JPanel(tableCards);
    private final JLabel tableEmptyLabel = UiComponents.emptyState("");
    private JTabbedPane tabs;
    private JSplitPane split;
    private int findingsTabIndex = -1;

    private DashboardPanel dashboardPanel;
    private FindingsPanel findingsPanel;
    private TreeViewPanel treeViewPanel;
    private TimelinePanel timelinePanel;
    private RelationshipPanel relationshipPanel;
    private boolean selectingRow = false;

    public CrimsonJwtPanel(ExtensionCrimsonJwt extension) {
        this.extension = extension;
        this.storage = extension.getStorage();

        setName(I18n.t("crimsonjwt.panel.title", "Crimson JWT"));
        setIcon(ExtensionCrimsonJwt.getIcon());
        setLayout(new BorderLayout());
        setPreferredSize(new Dimension(1050, 650));

        detailPanel = new JwtDetailPanel(storage);
        detailPanel.setNavigateHandler(this::navigateTo);
        detailPanel.setTamperHandler(this::openTamper);
        detailPanel.setVerifyHandler(this::openVerify);
        detailPanel.setCompareHandler(this::openCompare);

        // Two-row toolbar: filters first, actions second, to avoid a crowded wrapping row.
        JPanel top = new JPanel();
        top.setLayout(new BoxLayout(top, BoxLayout.Y_AXIS));

        JPanel filterBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 5, 3));
        searchField.setToolTipText(I18n.t("crimsonjwt.button.search.tooltip", "Search all claims, values, domains, sources and findings"));
        searchField.putClientProperty("JTextField.placeholderText", I18n.t("crimsonjwt.search.placeholder", "Search JWTs..."));
        searchField
                .getDocument()
                .addDocumentListener(
                        new DocumentListener() {
                            @Override
                            public void insertUpdate(DocumentEvent e) {
                                scheduleFilter();
                            }

                            @Override
                            public void removeUpdate(DocumentEvent e) {
                                scheduleFilter();
                            }

                            @Override
                            public void changedUpdate(DocumentEvent e) {
                                scheduleFilter();
                            }
                        });
        searchField
                .getInputMap(JComponent.WHEN_FOCUSED)
                .put(KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0), "crimsonjwtClearSearch");
        searchField
                .getActionMap()
                .put(
                        "crimsonjwtClearSearch",
                        new AbstractAction() {
                            @Override
                            public void actionPerformed(ActionEvent e) {
                                searchField.setText("");
                            }
                        });
        riskFilter.setToolTipText(
                "Filter tokens by worst finding severity (applies to all views)");
        riskFilter.addActionListener(e -> applyFilters());
        statusFilter.setToolTipText(
                "Filter tokens by validity at the current time (applies to all views)");
        statusFilter.addActionListener(e -> applyFilters());

        JButton clearBtn = new JButton(I18n.t("crimsonjwt.button.resetFilters", "Reset filters"));
        clearBtn.setToolTipText(I18n.t("crimsonjwt.button.clear.tooltip", "Clear search and filters"));
        clearBtn.addActionListener(e -> clearFilters());

        filterBar.add(new JLabel(I18n.t("crimsonjwt.button.search", "Search") + ":"));
        filterBar.add(searchField);
        filterBar.add(new JLabel(I18n.t("crimsonjwt.filter.risk", "Risk") + ":"));
        filterBar.add(riskFilter);
        filterBar.add(new JLabel(I18n.t("crimsonjwt.filter.status", "Status") + ":"));
        filterBar.add(statusFilter);
        filterBar.add(clearBtn);

        JPanel actionBar = new JPanel(new FlowLayout(FlowLayout.LEFT, 5, 2));
        JButton decodeBtn = new JButton(I18n.t("crimsonjwt.button.manualDecode", "Decode JWT"));
        decodeBtn.setToolTipText(I18n.t("crimsonjwt.button.manualDecode.tooltip", "Manually paste and decode any JWT token"));
        decodeBtn.addActionListener(e -> openManualDecode());

        JButton exportBtn = new JButton(I18n.t("crimsonjwt.button.export", "Export ▾"));
        exportBtn.setToolTipText(I18n.t("crimsonjwt.button.export.tooltip", "Export filtered tokens/findings"));
        exportBtn.addActionListener(this::showExportMenu);

        JButton compareBtn = new JButton(I18n.t("crimsonjwt.button.compare", "Compare"));
        compareBtn.setToolTipText(I18n.t("crimsonjwt.button.compare.tooltip", "Compare two captured tokens"));
        compareBtn.addActionListener(e -> openCompare(selectedOrCurrentRecord()));

        JButton clearAllBtn = new JButton(I18n.t("crimsonjwt.button.clearAll", "Clear All"));
        clearAllBtn.setToolTipText(I18n.t("crimsonjwt.button.clearAll.tooltip", "Remove all stored JWTs"));
        clearAllBtn.setForeground(new Color(0xB7, 0x1C, 0x1C));
        clearAllBtn.addActionListener(e -> clearAll());

        actionBar.add(decodeBtn);
        actionBar.add(compareBtn);
        actionBar.add(exportBtn);
        actionBar.add(clearAllBtn);

        top.add(filterBar);
        top.add(actionBar);

        // Table
        table =
                new JTable(tableModel) {
                    @Override
                    public String getToolTipText(MouseEvent e) {
                        int row = rowAtPoint(e.getPoint());
                        int col = columnAtPoint(e.getPoint());
                        if (row < 0 || col < 0) return super.getToolTipText(e);
                        int modelRow = convertRowIndexToModel(row);
                        int modelCol = convertColumnIndexToModel(col);
                        JwtRecord record = tableModel.getRecord(modelRow);
                        Object value = tableModel.getValueAt(modelRow, modelCol);
                        if (record != null) {
                            return switch (modelCol) {
                                case 0 -> "SHA-256: " + record.getTokenHash();
                                case 1 -> record.getSubject();
                                case 2 -> record.getIssuer();
                                case 3 -> record.getAlgorithm();
                                case 4 -> String.join(", ", record.getTlds());
                                default -> value == null ? null : String.valueOf(value);
                            };
                        }
                        return value == null ? null : String.valueOf(value);
                    }
                };
        sorter = new TableRowSorter<>(tableModel);
        sorter.setRowFilter(
                new RowFilter<>() {
                    @Override
                    public boolean include(Entry<? extends JwtTableModel, ? extends Integer> entry) {
                        return filter.matches(tableModel.getRecord(entry.getIdentifier()));
                    }
                });
        sorter.setComparator(
                7,
                Comparator.comparingInt(
                        o ->
                                switch (String.valueOf(o).toLowerCase(Locale.ROOT)) {
                                    case "valid" -> 0;
                                    case "not yet valid" -> 1;
                                    case "expired" -> 2;
                                    default -> 3;
                                }));
        table.setRowSorter(sorter);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setFillsViewportHeight(true);
        table.getColumnModel().getColumn(7).setCellRenderer(new UiComponents.StatusBadgeRenderer());
        table.setDefaultRenderer(Severity.class, new UiComponents.SeverityBadgeRenderer());
        table.getColumnModel().getColumn(0).setPreferredWidth(75);
        table.getColumnModel().getColumn(1).setPreferredWidth(150);
        table.getColumnModel().getColumn(2).setPreferredWidth(140);
        table.getColumnModel().getColumn(4).setPreferredWidth(120);
        table.getColumnModel().getColumn(7).setPreferredWidth(95);
        table.getColumnModel().getColumn(8).setPreferredWidth(75);
        table.setComponentPopupMenu(
                new JwtPopupMenu(
                        table,
                        tableModel,
                        this::navigateTo,
                        this::openTamper,
                        this::openVerify,
                        this::openCompare));
        table.addMouseListener(
                new MouseAdapter() {
                    @Override
                    public void mousePressed(MouseEvent e) {
                        selectRowAt(e.getPoint());
                        maybePopup(e);
                    }

                    @Override
                    public void mouseReleased(MouseEvent e) {
                        maybePopup(e);
                    }

                    private void maybePopup(MouseEvent e) {
                        if (e.isPopupTrigger()) {
                            int row = table.rowAtPoint(e.getPoint());
                            if (row >= 0) table.setRowSelectionInterval(row, row);
                        }
                    }
                });
        table.getSelectionModel()
                .addListSelectionListener(
                        e -> {
                            if (!e.getValueIsAdjusting() && !selectingRow) {
                                JwtRecord record = selectedOrCurrentRecord();
                                if (record != null) detailPanel.displayJwt(record);
                            }
                        });
        table.getInputMap(JComponent.WHEN_FOCUSED)
                .put(
                        KeyStroke.getKeyStroke(
                                KeyEvent.VK_C,
                                java.awt.Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx()),
                        "crimsonjwtCopyToken");
        table.getActionMap()
                .put(
                        "crimsonjwtCopyToken",
                        new AbstractAction() {
                            @Override
                            public void actionPerformed(ActionEvent e) {
                                JwtRecord record = selectedOrCurrentRecord();
                                if (record == null) return;
                                java.awt.Toolkit.getDefaultToolkit()
                                        .getSystemClipboard()
                                        .setContents(
                                                new java.awt.datatransfer.StringSelection(
                                                        record.getRawToken()),
                                                null);
                                statusLabel.setText(
                                        "Copied token " + record.getShortHash() + " to clipboard");
                            }
                        });

        tableCard.add(new JScrollPane(table), "table");
        tableCard.add(tableEmptyLabel, "empty");
        JPanel tableTab = new JPanel(new BorderLayout());
        tableTab.add(tableCard, BorderLayout.CENTER);

        // Tabs
        tabs = new JTabbedPane();
        dashboardPanel =
                new DashboardPanel(
                        storage,
                        coordinator,
                        filter,
                        this::navigateTo,
                        this::showFindingsTab,
                        this::clearFilters,
                        () -> tabs.setSelectedIndex(1));
        findingsPanel = new FindingsPanel(storage, coordinator, filter, this::navigateTo);
        treeViewPanel = new TreeViewPanel(storage, coordinator, filter, this::navigateTo);
        timelinePanel = new TimelinePanel(storage, coordinator, filter, this::navigateTo);
        relationshipPanel = new RelationshipPanel(storage, coordinator, filter, this::navigateTo);

        tabs.addTab(I18n.t("crimsonjwt.tab.overview", "Overview"), dashboardPanel);
        tabs.addTab(I18n.t("crimsonjwt.tab.tokens", "Tokens"), tableTab);
        findingsTabIndex = tabs.getTabCount();
        tabs.addTab(I18n.t("crimsonjwt.tab.findings", "Findings"), findingsPanel);
        tabs.addTab(I18n.t("crimsonjwt.tab.tree", "Tree"), treeViewPanel);
        tabs.addTab(I18n.t("crimsonjwt.tab.graph", "Graph"), relationshipPanel);
        tabs.addTab(I18n.t("crimsonjwt.tab.timeline", "Timeline"), timelinePanel);
        tabs.setToolTipTextAt(0, "At-a-glance JWT posture");
        tabs.setToolTipTextAt(1, "All captured JWTs as a sortable table");
        tabs.setToolTipTextAt(findingsTabIndex, "All security findings across tokens");
        tabs.setToolTipTextAt(findingsTabIndex + 1, "Group tokens by any claim or domain");
        tabs.setToolTipTextAt(findingsTabIndex + 2, "Relationships between tokens, users, issuers and domains");
        tabs.setToolTipTextAt(findingsTabIndex + 3, "Issued-to-expiry timeline of captured tokens");

        split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, tabs, detailPanel);
        split.setDividerLocation(680);
        split.setResizeWeight(0.62);
        split.setOneTouchExpandable(true);
        split.setContinuousLayout(true);

        JPanel statusBar = new JPanel(new BorderLayout());
        statusBar.setBorder(BorderFactory.createEtchedBorder());
        statusBar.add(statusLabel, BorderLayout.WEST);
        JLabel hint =
                new JLabel(I18n.t("crimsonjwt.status.hint", "Click a row to inspect · double-click a finding to open its token"));
        hint.setForeground(ThemeColors.getMutedForeground());
        statusBar.add(hint, BorderLayout.EAST);

        add(top, BorderLayout.NORTH);
        add(split, BorderLayout.CENTER);
        add(statusBar, BorderLayout.SOUTH);

        // Keyboard shortcuts: Ctrl+F focuses search; Esc clears it when focused.
        getInputMap(JComponent.WHEN_IN_FOCUSED_WINDOW)
                .put(KeyStroke.getKeyStroke(KeyEvent.VK_F, java.awt.Toolkit.getDefaultToolkit().getMenuShortcutKeyMaskEx()), "crimsonjwtFocusSearch");
        getActionMap()
                .put(
                        "crimsonjwtFocusSearch",
                        new AbstractAction() {
                            @Override
                            public void actionPerformed(ActionEvent e) {
                                searchField.requestFocusInWindow();
                                searchField.selectAll();
                            }
                        });

        storage.addListener(this);
        tableModel.setRecords(storage.getAllSnapshot());
        detailPanel.showNoSelection();

        statusTimer =
                new Timer(
                        1000,
                        e -> updateStatus());
        statusTimer.setRepeats(true);
        statusTimer.start();
        updateStatus();
    }

    private void selectRowAt(java.awt.Point p) {
        int row = table.rowAtPoint(p);
        if (row >= 0) table.setRowSelectionInterval(row, row);
    }

    private void scheduleFilter() {
        coordinator.scheduleUpdate(COORD_FILTER, this::applyFilters);
    }

    private void clearFilters() {
        searchField.setText("");
        riskFilter.setSelectedItem(JwtFilter.RiskFilter.ALL);
        statusFilter.setSelectedItem(JwtFilter.StatusFilter.ALL);
        if (findingsPanel != null) findingsPanel.resetLocalFilters();
        applyFilters();
    }

    private void showFindingsTab() {
        if (tabs != null && findingsTabIndex >= 0) {
            tabs.setSelectedIndex(findingsTabIndex);
        }
    }

    private void applyFilters() {
        if (!SwingUtilities.isEventDispatchThread()) {
            SwingUtilities.invokeLater(this::applyFilters);
            return;
        }
        filter.setQuery(searchField.getText());
        filter.setRiskFilter((JwtFilter.RiskFilter) riskFilter.getSelectedItem());
        filter.setStatusFilter((JwtFilter.StatusFilter) statusFilter.getSelectedItem());
        sorter.setRowFilter(
                new RowFilter<>() {
                    @Override
                    public boolean include(Entry<? extends JwtTableModel, ? extends Integer> entry) {
                        return filter.matches(tableModel.getRecord(entry.getIdentifier()));
                    }
                });
        if (dashboardPanel != null) dashboardPanel.onFilterChanged();
        if (findingsPanel != null) findingsPanel.onFilterChanged();
        if (treeViewPanel != null) treeViewPanel.onFilterChanged();
        if (timelinePanel != null) timelinePanel.onFilterChanged();
        if (relationshipPanel != null) relationshipPanel.onFilterChanged();
        updateStatus();
    }

    public void refreshAllViews() {
        applyFilters();
        coordinator.scheduleUpdate(
                COORD_TABLE,
                () -> {
                    tableModel.setRecords(storage.getAllSnapshot());
                    updateStatus();
                });
    }

    private void updateStatus() {
        if (!SwingUtilities.isEventDispatchThread()) {
            SwingUtilities.invokeLater(this::updateStatus);
            return;
        }
        int shown = table.getRowCount();
        int total = storage.size();
        int findings = 0;
        for (JwtRecord r : storage.getAllSnapshot()) {
            findings += r.getFindings().size();
        }
        String text =
                shown
                        + " shown / "
                        + total
                        + " token"
                        + (total == 1 ? "" : "s")
                        + "  ·  "
                        + findings
                        + " finding"
                        + (findings == 1 ? "" : "s")
                        + "  ·  "
                        + storage.getProcessedMessages()
                        + " messages scanned";
        if (storage.getDroppedMessages() > 0) {
            text += "  ·  dropped " + storage.getDroppedMessages();
        }
        if (storage.getFailedMessages() > 0) {
            text += "  ·  failed " + storage.getFailedMessages();
        }
        if (filter.hasActiveFilters()) {
            text += "  ·  filters active";
        }
        statusLabel.setText(text);
        if (tabs != null && findingsTabIndex >= 0) {
            String title =
                    I18n.t("crimsonjwt.tab.findings", "Findings")
                            + (findings > 0 ? " (" + findings + ")" : "");
            if (!title.equals(tabs.getTitleAt(findingsTabIndex))) {
                tabs.setTitleAt(findingsTabIndex, title);
            }
        }
        updateTableEmptyState();
    }

    private void updateTableEmptyState() {
        boolean empty = table.getRowCount() == 0;
        if (empty) {
            tableEmptyLabel.setText(
                    "<html><center>"
                            + (storage.size() == 0
                                    ? "<b>No JWTs captured yet</b><br>Browse through the ZAP proxy or use 'Decode JWT' to inspect a token."
                                    : "<b>No tokens match the current filters.</b><br>Use 'Reset filters' to show all tokens.")
                            + "</center></html>");
        }
        tableCards.show(tableCard, empty ? "empty" : "table");
    }

    private JwtRecord selectedOrCurrentRecord() {
        int row = table.getSelectedRow();
        if (row >= 0) {
            int modelRow = table.convertRowIndexToModel(row);
            JwtRecord r = tableModel.getRecord(modelRow);
            if (r != null) return r;
        }
        return detailPanel.getCurrentRecord();
    }

    private void navigateTo(JwtRecord record) {
        if (record == null) return;
        ensureDetailVisible();
        detailPanel.displayJwt(record);
        int modelRow = -1;
        List<JwtRecord> rows = tableModel.getRecords();
        for (int i = 0; i < rows.size(); i++) {
            if (rows.get(i).getTokenHash().equals(record.getTokenHash())) {
                modelRow = i;
                break;
            }
        }
        if (modelRow >= 0) {
            int viewRow = sorter.convertRowIndexToView(modelRow);
            if (viewRow >= 0 && viewRow != table.getSelectedRow()) {
                selectingRow = true;
                try {
                    table.setRowSelectionInterval(viewRow, viewRow);
                } finally {
                    selectingRow = false;
                }
            }
        }
    }

    private void ensureDetailVisible() {
        if (split == null) return;
        if (split.getDividerLocation() <= 10 || detailPanel.getWidth() < 80) {
            int width = getWidth() > 0 ? getWidth() : 1050;
            split.setDividerLocation(Math.max(300, width - Math.max(340, width * 38 / 100)));
        }
    }

    private void openManualDecode() {
        java.awt.Window owner = SwingUtilities.getWindowAncestor(this);
        new ManualDecodeDialog(owner, storage).setVisible(true);
    }

    private void openTamper(JwtRecord record) {
        if (record == null) return;
        java.awt.Window owner = SwingUtilities.getWindowAncestor(this);
        new JwtTamperDialog(owner, record).setVisible(true);
    }

    private void openVerify(JwtRecord record) {
        if (record == null) return;
        java.awt.Window owner = SwingUtilities.getWindowAncestor(this);
        new JwtVerifyDialog(owner, record).setVisible(true);
    }

    private void openCompare(JwtRecord record) {
        if (record == null) {
            JOptionPane.showMessageDialog(
                    this,
                    I18n.t("crimsonjwt.msg.selectToken", "Select a token first."),
                    I18n.t("crimsonjwt.panel.title", "Crimson JWT"),
                    JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        java.awt.Window owner = SwingUtilities.getWindowAncestor(this);
        new JwtCompareDialog(owner, record, storage).setVisible(true);
    }

    private void clearAll() {
        int confirm =
                JOptionPane.showConfirmDialog(
                        this,
                        I18n.t("crimsonjwt.msg.confirmClear", "Remove all stored JWTs?"),
                        I18n.t("crimsonjwt.msg.confirmClear.title", "Confirm Clear"),
                        JOptionPane.YES_NO_OPTION);
        if (confirm == JOptionPane.YES_OPTION) {
            storage.clear();
        }
    }

    private void showExportMenu(ActionEvent event) {
        JPopupMenu menu = new JPopupMenu();
        menu.add(menuItem(I18n.t("crimsonjwt.export.menu.csv", "Export filtered tokens as CSV…"), () -> exportCsv()));
        menu.add(menuItem(I18n.t("crimsonjwt.export.menu.json", "Export filtered tokens as JSON…"), () -> exportJson()));
        menu.add(menuItem(I18n.t("crimsonjwt.export.menu.md", "Export analysis report as Markdown…"), () -> exportReport(false)));
        menu.add(menuItem(I18n.t("crimsonjwt.export.menu.html", "Export analysis report as HTML…"), () -> exportReport(true)));
        menu.show((java.awt.Component) event.getSource(), 0, ((java.awt.Component) event.getSource()).getHeight());
    }

    private JMenuItem menuItem(String text, Runnable action) {
        JMenuItem item = new JMenuItem(text);
        item.addActionListener(e -> action.run());
        return item;
    }

    private List<JwtRecord> filteredRecords() {
        List<JwtRecord> records = new ArrayList<>();
        for (JwtRecord r : storage.getAllSnapshot()) {
            if (filter.matches(r)) records.add(r);
        }
        records.sort(
                Comparator.comparing(
                                (JwtRecord r) -> r.getWorstSeverityOrNull() == null
                                        ? -1
                                        : r.getWorstSeverityOrNull().getWeight(),
                                Comparator.reverseOrder())
                        .thenComparing(JwtRecord::getShortHash));
        return records;
    }

    private Boolean askIncludeRawTokens() {
        int option =
                JOptionPane.showConfirmDialog(
                        this,
                        I18n.t("crimsonjwt.export.askRaw", "Include raw JWT tokens in the export?\nChoose No to redact them."),
                        I18n.t("crimsonjwt.export.title", "Export"),
                        JOptionPane.YES_NO_CANCEL_OPTION,
                        JOptionPane.QUESTION_MESSAGE);
        if (option == JOptionPane.CANCEL_OPTION || option == JOptionPane.CLOSED_OPTION) {
            return null;
        }
        return option == JOptionPane.YES_OPTION;
    }

    private File chooseSaveFile(String title, String defaultName) {
        JFileChooser chooser = new JFileChooser();
        chooser.setDialogTitle(title);
        chooser.setSelectedFile(new File(defaultName));
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) return null;
        File file = chooser.getSelectedFile();
        if (file.exists()) {
            int overwrite =
                    JOptionPane.showConfirmDialog(
                            this,
                            "File exists. Overwrite?",
                            "Confirm",
                            JOptionPane.YES_NO_OPTION);
            if (overwrite != JOptionPane.YES_OPTION) return null;
        }
        return file;
    }

    private void exportCsv() {
        List<JwtRecord> records = filteredRecords();
        if (records.isEmpty()) {
            JOptionPane.showMessageDialog(
                    this, I18n.t("crimsonjwt.export.noData", "No JWTs to export"));
            return;
        }
        Boolean includeRaw = askIncludeRawTokens();
        if (includeRaw == null) return;
        File file = chooseSaveFile(I18n.t("crimsonjwt.export.csv.title", "Export JWTs as CSV"), "crimsonjwt-export.csv");
        if (file == null) return;
        runExport(
                file,
                () -> {
                    try (FileWriter writer = new FileWriter(file, StandardCharsets.UTF_8)) {
                        writer.write(
                                "hash,issuer,subject,algorithm,domains,sources,first_seen,last_seen,issued_at,expires_at,status,worst_severity,findings,raw_token\n");
                        for (JwtRecord r : records) {
                            List<String> cols = new ArrayList<>();
                            cols.add(r.getTokenHash());
                            cols.add(r.getIssuer());
                            cols.add(r.getSubject());
                            cols.add(r.getAlgorithm());
                            cols.add(String.join(";", r.getTlds()));
                            cols.add(String.join(";", r.getSources()));
                            cols.add(CSV_DATE.format(Instant.ofEpochMilli(r.getFirstSeenEpochMs())));
                            cols.add(CSV_DATE.format(Instant.ofEpochMilli(r.getLastSeenEpochMs())));
                            Long iat = r.getIssuedAt();
                            Long exp = r.getExpires();
                            cols.add(iat != null ? CSV_DATE.format(Instant.ofEpochSecond(iat)) : "");
                            cols.add(exp != null ? CSV_DATE.format(Instant.ofEpochSecond(exp)) : "");
                            cols.add(r.getValidityStatus());
                            Severity worst = r.getWorstSeverityOrNull();
                            cols.add(worst != null ? worst.getDisplayName() : "None");
                            cols.add(
                                    String.join(
                                            " | ",
                                            r.getFindings().stream()
                                                    .map(f -> f.getSeverity() + ": " + f.getTitle())
                                                    .toList()));
                            cols.add(includeRaw ? r.getRawToken() : "[redacted]");
                            for (int i = 0; i < cols.size(); i++) {
                                if (i > 0) writer.write(",");
                                writer.write(csvEscape(cols.get(i)));
                            }
                            writer.write("\n");
                        }
                    }
                    return records.size();
                });
    }

    private void exportJson() {
        List<JwtRecord> records = filteredRecords();
        if (records.isEmpty()) {
            JOptionPane.showMessageDialog(
                    this, I18n.t("crimsonjwt.export.noData", "No JWTs to export"));
            return;
        }
        Boolean includeRaw = askIncludeRawTokens();
        if (includeRaw == null) return;
        File file = chooseSaveFile(I18n.t("crimsonjwt.export.json.title", "Export JWTs as JSON"), "crimsonjwt-export.json");
        if (file == null) return;
        runExport(
                file,
                () -> {
                    JSONArray array = new JSONArray();
                    for (JwtRecord r : records) {
                        array.put(recordToJson(r, includeRaw));
                    }
                    try (FileWriter writer = new FileWriter(file, StandardCharsets.UTF_8)) {
                        writer.write(array.toString(2));
                    }
                    return records.size();
                });
    }

    private JSONObject recordToJson(JwtRecord r, boolean includeRaw) {
        JSONObject obj = new JSONObject();
        obj.put("hash", r.getTokenHash());
        obj.put("issuer", r.getIssuer());
        obj.put("subject", r.getSubject());
        obj.put("algorithm", r.getAlgorithm());
        obj.put("jwe", r.isJwe());
        obj.put("domains", new JSONArray(r.getTlds()));
        obj.put("sources", new JSONArray(r.getSources()));
        obj.put("firstSeen", r.getFirstSeenEpochMs());
        obj.put("lastSeen", r.getLastSeenEpochMs());
        Long iat = r.getIssuedAt();
        Long exp = r.getExpires();
        if (iat != null) obj.put("issuedAt", iat);
        if (exp != null) obj.put("expiresAt", exp);
        obj.put("validityStatus", r.getValidityStatus());
        Severity worst = r.getWorstSeverityOrNull();
        obj.put("worstSeverity", worst != null ? worst.getDisplayName() : JSONObject.NULL);
        JSONArray findings = new JSONArray();
        for (Finding f : r.getFindings()) {
            JSONObject fo = new JSONObject();
            fo.put("severity", f.getSeverity().getDisplayName());
            fo.put("type", f.getAlertRef());
            fo.put("title", f.getTitle());
            fo.put("description", f.getDescription());
            fo.put("field", f.getField() == null ? JSONObject.NULL : f.getField());
            fo.put("value", f.getValueString());
            fo.put("solution", f.getSolution());
            fo.put("cweId", f.getCweId());
            fo.put("wascId", f.getWascId());
            findings.put(fo);
        }
        obj.put("findings", findings);
        obj.put("header", new JSONObject(r.getHeaderFields()));
        obj.put("payload", new JSONObject(r.getPayloadFields()));
        obj.put("signature", r.getSignature());
        obj.put("requestContexts", new JSONArray(r.getRequestContexts()));
        obj.put("rawToken", includeRaw ? r.getRawToken() : "[redacted]");
        return obj;
    }

    private void exportReport(boolean html) {
        List<JwtRecord> records = filteredRecords();
        if (records.isEmpty()) {
            JOptionPane.showMessageDialog(
                    this, I18n.t("crimsonjwt.export.noData", "No JWTs to export"));
            return;
        }
        Boolean includeRaw = askIncludeRawTokens();
        if (includeRaw == null) return;
        File file =
                chooseSaveFile(
                        html
                                ? I18n.t("crimsonjwt.export.html.title", "Export HTML report")
                                : I18n.t("crimsonjwt.export.md.title", "Export Markdown report"),
                        html ? "crimsonjwt-report.html" : "crimsonjwt-report.md");
        if (file == null) return;
        runExport(
                file,
                () -> {
                    String report = html ? buildHtmlReport(records, includeRaw) : buildMarkdownReport(records, includeRaw);
                    try (FileWriter writer = new FileWriter(file, StandardCharsets.UTF_8)) {
                        writer.write(report);
                    }
                    return records.size();
                });
    }

    private String buildMarkdownReport(List<JwtRecord> records, boolean includeRaw) {
        StringBuilder sb = new StringBuilder();
        sb.append("# Crimson JWT Analysis Report\n\n");
        sb.append("Generated: ").append(CSV_DATE.format(Instant.now().atZone(ZoneId.systemDefault()).toInstant())).append("\n\n");
        sb.append("Tokens exported: ").append(records.size()).append("\n\n");
        int totalFindings = 0;
        int highCritical = 0;
        for (JwtRecord r : records) {
            totalFindings += r.getFindings().size();
            for (Finding f : r.getFindings()) {
                if (f.getSeverity() == Severity.CRITICAL || f.getSeverity() == Severity.HIGH) highCritical++;
            }
        }
        sb.append("Findings: ").append(totalFindings).append(" (High/Critical: ").append(highCritical).append(")\n\n");
        sb.append("## Findings\n\n");
        for (Severity sev : new Severity[] {Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW, Severity.INFO}) {
            List<String> lines = new ArrayList<>();
            for (JwtRecord r : records) {
                for (Finding f : r.getFindings()) {
                    if (f.getSeverity() != sev) continue;
                    lines.add("- **" + f.getTitle() + "** (`" + r.getShortHash() + "`, field `" + f.getField() + "`): " + f.getDescription() + " _Fix:_ " + f.getSolution());
                }
            }
            if (!lines.isEmpty()) {
                sb.append("### ").append(sev.getDisplayName()).append("\n\n");
                for (String l : lines) sb.append(l).append("\n");
                sb.append("\n");
            }
        }
        sb.append("## Tokens\n\n");
        sb.append("| Hash | Subject | Issuer | Algorithm | Domains | Status | Worst risk | Findings |\n");
        sb.append("|---|---|---|---|---|---|---|---|\n");
        for (JwtRecord r : records) {
            Severity worst = r.getWorstSeverityOrNull();
            sb.append("| ")
                    .append(md(r.getShortHash()))
                    .append(" | ")
                    .append(md(r.getSubject()))
                    .append(" | ")
                    .append(md(r.getIssuer()))
                    .append(" | ")
                    .append(md(r.getAlgorithm()))
                    .append(" | ")
                    .append(md(String.join(", ", r.getTlds())))
                    .append(" | ")
                    .append(md(r.getValidityStatus()))
                    .append(" | ")
                    .append(worst != null ? worst.getDisplayName() : "None")
                    .append(" | ")
                    .append(r.getFindings().size())
                    .append(" |\n");
        }
        if (includeRaw) {
            sb.append("\n## Raw Tokens\n\n");
            for (JwtRecord r : records) {
                sb.append("### ").append(r.getLabel()).append("\n\n```\n").append(r.getRawToken()).append("\n```\n\n");
            }
        }
        return sb.toString();
    }

    private String buildHtmlReport(List<JwtRecord> records, boolean includeRaw) {
        StringBuilder sb = new StringBuilder();
        sb.append("<!doctype html><html><head><meta charset=\"utf-8\"><title>Crimson JWT Report</title>");
        sb.append("<style>body{font-family:sans-serif;margin:24px}table{border-collapse:collapse;width:100%}th,td{border:1px solid #999;padding:6px;text-align:left;vertical-align:top}.CRITICAL{color:#b71c1c;font-weight:bold}.HIGH{color:#e65100;font-weight:bold}.MEDIUM{color:#8d6e00;font-weight:bold}.LOW{color:#1565c0;font-weight:bold}.INFO{color:#616161}</style></head><body>");
        sb.append("<h1>Crimson JWT Analysis Report</h1>");
        sb.append("<p>Generated: ").append(htmlEscape(CSV_DATE.format(Instant.now()))).append("</p>");
        sb.append("<p>Tokens: ").append(records.size()).append("</p>");
        sb.append("<h2>Findings</h2><ul>");
        for (JwtRecord r : records) {
            for (Finding f : r.getFindings()) {
                sb.append("<li class=\"").append(f.getSeverity()).append("\"><b>").append(htmlEscape(f.getTitle())).append("</b> (")
                        .append(htmlEscape(r.getShortHash())).append(", field ").append(htmlEscape(f.getField() == null ? "" : f.getField())).append("): ")
                        .append(htmlEscape(f.getDescription())).append(" <i>Fix:</i> ").append(htmlEscape(f.getSolution())).append("</li>");
            }
        }
        sb.append("</ul><h2>Tokens</h2><table><tr><th>Hash</th><th>Subject</th><th>Issuer</th><th>Algorithm</th><th>Domains</th><th>Status</th><th>Worst risk</th><th>Findings</th></tr>");
        for (JwtRecord r : records) {
            Severity worst = r.getWorstSeverityOrNull();
            sb.append("<tr><td>").append(htmlEscape(r.getShortHash())).append("</td><td>")
                    .append(htmlEscape(r.getSubject())).append("</td><td>")
                    .append(htmlEscape(r.getIssuer())).append("</td><td>")
                    .append(htmlEscape(r.getAlgorithm())).append("</td><td>")
                    .append(htmlEscape(String.join(", ", r.getTlds()))).append("</td><td>")
                    .append(htmlEscape(r.getValidityStatus())).append("</td><td>")
                    .append(worst != null ? worst.getDisplayName() : "None").append("</td><td>")
                    .append(r.getFindings().size()).append("</td></tr>");
        }
        sb.append("</table>");
        if (includeRaw) {
            sb.append("<h2>Raw Tokens</h2>");
            for (JwtRecord r : records) {
                sb.append("<h3>").append(htmlEscape(r.getLabel())).append("</h3><pre>").append(htmlEscape(r.getRawToken())).append("</pre>");
            }
        }
        sb.append("</body></html>");
        return sb.toString();
    }

    private interface ExportTask {
        int write() throws Exception;
    }

    private void runExport(File file, ExportTask task) {
        new javax.swing.SwingWorker<Integer, Void>() {
            @Override
            protected Integer doInBackground() throws Exception {
                return task.write();
            }

            @Override
            protected void done() {
                try {
                    int count = get();
                    statusLabel.setText(
                            String.format(
                                    I18n.t("crimsonjwt.export.saved", "Exported %d JWTs to %s"),
                                    count,
                                    file.getName()));
                } catch (Exception e) {
                    JOptionPane.showMessageDialog(
                            CrimsonJwtPanel.this,
                            String.format(
                                    I18n.t("crimsonjwt.export.failed", "Export failed: %s"),
                                    e.getMessage()),
                            "Export",
                            JOptionPane.ERROR_MESSAGE);
                }
            }
        }.execute();
    }

    private static final DateTimeFormatter CSV_DATE =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault());

    private static String csvEscape(String s) {
        if (s == null) return "";
        String value = s;
        if (!value.isEmpty()) {
            char c = value.charAt(0);
            if (c == '=' || c == '+' || c == '-' || c == '@' || c == '\t' || c == '\r') {
                value = "'" + value;
            }
        }
        if (value.contains(",") || value.contains("\"") || value.contains("\n") || value.contains("\r")) {
            return "\"" + value.replace("\"", "\"\"") + "\"";
        }
        return value;
    }

    private static String md(String s) {
        return s == null ? "" : s.replace("|", "\\|").replace("\n", " ");
    }

    private static String htmlEscape(String s) {
        if (s == null) return "";
        return s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("\"", "&quot;");
    }

    @Override
    public void onJwtAdded(JwtRecord record) {
        coordinator.scheduleUpdate(
                COORD_TABLE,
                () -> {
                    tableModel.addRecord(record);
                    updateStatus();
                });
    }

    @Override
    public void onJwtUpdated(JwtRecord record) {
        coordinator.scheduleUpdate(
                COORD_TABLE,
                () -> {
                    tableModel.updateRecord(record);
                    if (detailPanel.getCurrentRecord() != null
                            && detailPanel.getCurrentRecord().getTokenHash().equals(record.getTokenHash())) {
                        detailPanel.refreshCurrent();
                    }
                    updateStatus();
                });
    }

    @Override
    public void onJwtRemoved(JwtRecord record) {
        coordinator.scheduleUpdate(
                COORD_TABLE,
                () -> {
                    tableModel.removeRecord(record.getTokenHash());
                    if (detailPanel.getCurrentRecord() != null
                            && detailPanel.getCurrentRecord().getTokenHash().equals(record.getTokenHash())) {
                        detailPanel.showNoSelection();
                    }
                    updateStatus();
                });
    }

    @Override
    public void onStorageCleared() {
        SwingUtilities.invokeLater(
                () -> {
                    tableModel.clear();
                    detailPanel.showNoSelection();
                    updateStatus();
                });
    }

    @Override
    public void onStoreRefreshed() {
        coordinator.scheduleUpdate(
                COORD_TABLE,
                () -> {
                    tableModel.setRecords(storage.getAllSnapshot());
                    JwtRecord current = detailPanel.getCurrentRecord();
                    if (current != null) {
                        JwtRecord refreshed = storage.get(current.getTokenHash());
                        if (refreshed != null) detailPanel.displayJwt(refreshed);
                    }
                    updateStatus();
                });
    }

    public void cleanup() {
        storage.removeListener(this);
        coordinator.stop();
        if (statusTimer != null) statusTimer.stop();
        if (dashboardPanel != null) dashboardPanel.cleanup();
        if (findingsPanel != null) findingsPanel.cleanup();
        if (treeViewPanel != null) treeViewPanel.cleanup();
        if (timelinePanel != null) timelinePanel.cleanup();
        if (relationshipPanel != null) relationshipPanel.cleanup();
        detailPanel.cleanup();
    }
}
