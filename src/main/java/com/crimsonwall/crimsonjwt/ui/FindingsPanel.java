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
import com.crimsonwall.crimsonjwt.analysis.Severity;
import com.crimsonwall.crimsonjwt.jwt.JwtRecord;
import com.crimsonwall.crimsonjwt.store.JwtStorage;
import com.crimsonwall.crimsonjwt.store.JwtStorageListener;
import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.FlowLayout;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.ListSelectionModel;
import javax.swing.SwingUtilities;

/** Panel listing all findings with non-destructive filters, badges and token navigation. */
@SuppressWarnings("serial")
public final class FindingsPanel extends JPanel implements JwtStorageListener {

    private static final long serialVersionUID = 1L;
    private static final Object COORD_KEY = new Object();

    private static final String[] FILTERS = {
        "All severities", "Critical+", "High+", "Medium+", "Low+", "Info+"
    };

    private final JwtStorage storage;
    private final UiUpdateCoordinator coordinator;
    private final JwtFilter filter;
    private final Consumer<JwtRecord> onNavigate;
    private final FindingsTableModel model = new FindingsTableModel();
    private final JTable table;
    private final JComboBox<String> severityFilter = new JComboBox<>(FILTERS);
    private final JLabel countLabel = new JLabel();
    private final JButton openButton = new JButton(I18n.t("crimsonjwt.findings.open", "Open token"));
    private final CardLayout cards = new CardLayout();
    private final JPanel tableCard = new JPanel(cards);
    private final JLabel emptyLabel = UiComponents.emptyState("");

    public FindingsPanel(
            JwtStorage storage,
            UiUpdateCoordinator coordinator,
            JwtFilter filter,
            Consumer<JwtRecord> onNavigate) {
        this.storage = storage;
        this.coordinator = coordinator;
        this.filter = filter;
        this.onNavigate = onNavigate;

        setLayout(new BorderLayout());

        JPanel controls = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4));
        controls.setBorder(BorderFactory.createEmptyBorder(2, 4, 2, 4));
        controls.add(
                new JLabel(I18n.t("crimsonjwt.findings.severity", "Finding severity") + ":"));
        severityFilter.setToolTipText(
                "Filter individual findings by severity (independent of the global token Risk filter)");
        controls.add(severityFilter);
        openButton.setEnabled(false);
        openButton.setToolTipText("Open the selected finding's token in the detail pane");
        openButton.addActionListener(e -> openSelected());
        controls.add(openButton);
        controls.add(countLabel);
        add(controls, BorderLayout.NORTH);

        table =
                new JTable(model) {
                    @Override
                    public String getToolTipText(MouseEvent e) {
                        int row = rowAtPoint(e.getPoint());
                        int col = columnAtPoint(e.getPoint());
                        if (row < 0 || col < 0) return super.getToolTipText(e);
                        FindingsTableModel.FindingRow fr =
                                model.getFindingRow(convertRowIndexToModel(row));
                        if (fr == null) return null;
                        int modelCol = convertColumnIndexToModel(col);
                        return switch (modelCol) {
                            case 1 -> fr.getFinding().getTitle();
                            case 4 -> fr.getFinding().getValueString();
                            case 5 -> fr.getFinding().getDescription();
                            default -> null;
                        };
                    }
                };
        table.setAutoCreateRowSorter(true);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.getColumnModel().getColumn(0).setCellRenderer(new UiComponents.SeverityBadgeRenderer());
        table.getColumnModel().getColumn(0).setPreferredWidth(90);
        table.getColumnModel().getColumn(1).setPreferredWidth(200);
        table.getColumnModel().getColumn(2).setPreferredWidth(80);
        table.getColumnModel().getColumn(3).setPreferredWidth(100);
        table.getColumnModel().getColumn(4).setPreferredWidth(150);
        table.getColumnModel().getColumn(5).setPreferredWidth(360);
        table.setFillsViewportHeight(true);
        table.addMouseListener(
                new MouseAdapter() {
                    @Override
                    public void mouseClicked(MouseEvent e) {
                        if (e.getClickCount() == 2) openSelected();
                    }
                });
        table.getSelectionModel()
                .addListSelectionListener(
                        e -> {
                            if (e.getValueIsAdjusting()) return;
                            boolean selected = table.getSelectedRow() >= 0;
                            openButton.setEnabled(selected);
                            if (selected) {
                                int row = table.getSelectedRow();
                                FindingsTableModel.FindingRow fr =
                                        model.getFindingRow(table.convertRowIndexToModel(row));
                                if (fr != null && onNavigate != null) onNavigate.accept(fr.getToken());
                            }
                        });
        tableCard.add(new JScrollPane(table), "table");
        tableCard.add(emptyLabel, "empty");
        add(tableCard, BorderLayout.CENTER);

        severityFilter.addActionListener(e -> refresh());
        storage.addListener(this);
        refresh();
    }

    public void onFilterChanged() {
        coordinator.scheduleUpdate(COORD_KEY, this::refresh);
    }

    /** Resets the findings-local severity filter (called by the global Reset filters action). */
    public void resetLocalFilters() {
        severityFilter.setSelectedIndex(0);
        coordinator.scheduleUpdate(COORD_KEY, this::refresh);
    }

    private void openSelected() {
        int row = table.getSelectedRow();
        if (row < 0) return;
        FindingsTableModel.FindingRow fr = model.getFindingRow(table.convertRowIndexToModel(row));
        if (fr != null && onNavigate != null) onNavigate.accept(fr.getToken());
    }

    private void refresh() {
        List<FindingsTableModel.FindingRow> rows = new ArrayList<>();
        Severity min = minSeverity();
        for (JwtRecord record : storage.getAllSnapshot()) {
            if (!filter.matches(record)) continue;
            for (Finding finding : record.getFindings()) {
                if (min != null && finding.getSeverity().getWeight() < min.getWeight()) continue;
                rows.add(new FindingsTableModel.FindingRow(finding, record));
            }
        }
        model.setFindings(FindingsTableModel.sorted(rows));
        if (rows.isEmpty()) {
            openButton.setEnabled(false);
        } else {
            openButton.setEnabled(table.getSelectedRow() >= 0);
        }
        countLabel.setText(rows.size() + " finding" + (rows.size() == 1 ? "" : "s"));
        if (rows.isEmpty()) {
            String message;
            if (storage.size() == 0) {
                message =
                        "<b>No JWTs captured yet.</b><br>Browse through the ZAP proxy or use 'Decode JWT' to inspect a token.";
            } else if (min != null || filter.hasActiveFilters()) {
                message =
                        "<b>No findings match the current filters.</b><br>Add a higher severity or reset the filters to see more.";
            } else {
                message = "<b>No security findings found yet.</b><br>Captured tokens look clean so far.";
            }
            emptyLabel.setText("<html><center>" + message + "</center></html>");
        }
        cards.show(tableCard, rows.isEmpty() ? "empty" : "table");
    }

    private Severity minSeverity() {
        int index = severityFilter.getSelectedIndex();
        return switch (index) {
            case 1 -> Severity.CRITICAL;
            case 2 -> Severity.HIGH;
            case 3 -> Severity.MEDIUM;
            case 4 -> Severity.LOW;
            case 5 -> Severity.INFO;
            default -> null;
        };
    }

    @Override
    public void onJwtAdded(JwtRecord record) {
        coordinator.scheduleUpdate(COORD_KEY, this::refresh);
    }

    @Override
    public void onJwtUpdated(JwtRecord record) {
        coordinator.scheduleUpdate(COORD_KEY, this::refresh);
    }

    @Override
    public void onJwtRemoved(JwtRecord record) {
        coordinator.scheduleUpdate(COORD_KEY, this::refresh);
    }

    @Override
    public void onStorageCleared() {
        SwingUtilities.invokeLater(this::refresh);
    }

    @Override
    public void onStoreRefreshed() {
        coordinator.scheduleUpdate(COORD_KEY, this::refresh);
    }

    public void cleanup() {
        storage.removeListener(this);
    }
}
