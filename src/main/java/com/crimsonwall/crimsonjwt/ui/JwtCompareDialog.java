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
import com.crimsonwall.crimsonjwt.store.JwtStorage;
import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Dialog;
import java.awt.FlowLayout;
import java.awt.Window;
import java.awt.event.KeyEvent;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JDialog;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.KeyStroke;
import javax.swing.table.AbstractTableModel;

/** Side-by-side claim diff between two captured tokens. */
@SuppressWarnings("serial")
public final class JwtCompareDialog extends JDialog {

    private static final long serialVersionUID = 1L;

    private final JwtRecord first;
    private final JComboBox<String> otherCombo = new JComboBox<>();
    private final List<JwtRecord> others = new ArrayList<>();
    private final DiffModel model = new DiffModel();
    private final JCheckBox showUnchanged =
            new JCheckBox(I18n.t("crimsonjwt.compare.showUnchanged", "Show unchanged claims"), false);
    private final JLabel summaryLabel = new JLabel(" ");
    private final CardLayout cards = new CardLayout();
    private final JPanel tableCard = new JPanel(cards);
    private final JLabel emptyLabel = UiComponents.emptyState("");
    private int changedCount;
    private int unchangedCount;

    public JwtCompareDialog(Window owner, JwtRecord first, JwtStorage storage) {
        super(owner, "Crimson JWT — Compare Tokens", Dialog.ModalityType.MODELESS);
        this.first = first;
        setLayout(new BorderLayout(8, 8));
        setSize(900, 560);
        setLocationRelativeTo(owner);

        JPanel top = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 4));
        top.add(new JLabel("Compare " + first.getLabel() + " with:"));
        for (JwtRecord r : storage.getAllSnapshot()) {
            if (r.getTokenHash().equals(first.getTokenHash())) continue;
            others.add(r);
            otherCombo.addItem(r.getLabel() + "  #" + r.getShortHash());
        }
        if (others.isEmpty()) {
            otherCombo.addItem("(no other tokens)");
            otherCombo.setEnabled(false);
        }
        otherCombo.addActionListener(e -> updateDiff());
        top.add(otherCombo);
        showUnchanged.setToolTipText("Also list claims that are identical in both tokens");
        showUnchanged.addActionListener(e -> updateDiff());
        top.add(showUnchanged);
        JButton closeBtn = new JButton(I18n.t("crimsonjwt.button.close", "Close"));
        closeBtn.addActionListener(e -> dispose());
        top.add(closeBtn);
        add(top, BorderLayout.NORTH);

        JTable table = new JTable(model);
        table.setAutoCreateRowSorter(true);
        table.getColumnModel().getColumn(0).setPreferredWidth(190);
        table.getColumnModel().getColumn(1).setPreferredWidth(240);
        table.getColumnModel().getColumn(2).setPreferredWidth(240);
        table.getColumnModel().getColumn(3).setPreferredWidth(70);
        tableCard.add(new JScrollPane(table), "table");
        tableCard.add(emptyLabel, "empty");
        add(tableCard, BorderLayout.CENTER);

        JPanel bottom = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 2));
        bottom.add(summaryLabel);
        add(bottom, BorderLayout.SOUTH);

        getRootPane()
                .registerKeyboardAction(
                        e -> dispose(),
                        KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0),
                        JComponent.WHEN_IN_FOCUSED_WINDOW);

        if (!others.isEmpty()) {
            updateDiff();
        } else {
            summaryLabel.setText("No other captured tokens to compare with");
            emptyLabel.setText(
                    "<html><center><b>Nothing to compare yet.</b><br>Capture at least one more token to see a claim diff.</center></html>");
            cards.show(tableCard, "empty");
        }
    }

    private void updateDiff() {
        int idx = otherCombo.getSelectedIndex();
        if (idx < 0 || idx >= others.size()) {
            changedCount = 0;
            unchangedCount = 0;
            model.setRows(List.of());
            summaryLabel.setText("No token selected");
            return;
        }
        JwtRecord second = others.get(idx);
        Map<String, String> a = flatten(first);
        Map<String, String> b = flatten(second);
        List<String> keys = new ArrayList<>(a.keySet());
        for (String k : b.keySet()) if (!keys.contains(k)) keys.add(k);
        List<Row> changed = new ArrayList<>();
        List<Row> unchanged = new ArrayList<>();
        for (String key : keys) {
            String va = a.getOrDefault(key, "");
            String vb = b.getOrDefault(key, "");
            if (!va.equals(vb)) {
                changed.add(new Row(key, va, vb, true));
            } else {
                unchanged.add(new Row(key, va, vb, false));
            }
        }
        changedCount = changed.size();
        unchangedCount = unchanged.size();
        List<Row> rows = new ArrayList<>(changed);
        if (showUnchanged.isSelected()) {
            rows.addAll(unchanged);
        }
        model.setRows(rows);
        summaryLabel.setText(
                changedCount
                        + " changed · "
                        + unchangedCount
                        + " unchanged claim"
                        + (unchangedCount == 1 ? "" : "s"));
        if (rows.isEmpty()) {
            emptyLabel.setText(
                    "<html><center><b>No claim differences.</b><br>The two tokens have identical header and payload claims.</center></html>");
            cards.show(tableCard, "empty");
        } else {
            cards.show(tableCard, "table");
        }
    }

    private static Map<String, String> flatten(JwtRecord record) {
        Map<String, String> map = new LinkedHashMap<>();
        flattenInto("header", record.getHeaderFields(), map);
        flattenInto("payload", record.getPayloadFields(), map);
        return map;
    }

    private static void flattenInto(String prefix, Object value, Map<String, String> out) {
        if (value instanceof Map<?, ?> m) {
            if (m.isEmpty()) out.put(prefix, "{}");
            for (Map.Entry<?, ?> e : m.entrySet()) {
                flattenInto(prefix + "." + e.getKey(), e.getValue(), out);
            }
        } else if (value instanceof List<?> l) {
            for (int i = 0; i < l.size(); i++) {
                flattenInto(prefix + "[" + i + "]", l.get(i), out);
            }
        } else {
            out.put(prefix, value == null ? "null" : value.toString());
        }
    }

    private record Row(String field, String a, String b, boolean changed) {}

    private static final class DiffModel extends AbstractTableModel {
        private List<Row> rows = List.of();
        private final String[] cols = {"Field", "This token", "Other token", "Changed"};

        void setRows(List<Row> rows) {
            this.rows = rows;
            fireTableDataChanged();
        }

        @Override
        public int getRowCount() {
            return rows.size();
        }

        @Override
        public int getColumnCount() {
            return cols.length;
        }

        @Override
        public String getColumnName(int column) {
            return cols[column];
        }

        @Override
        public Object getValueAt(int rowIndex, int columnIndex) {
            Row r = rows.get(rowIndex);
            return switch (columnIndex) {
                case 0 -> r.field();
                case 1 -> r.a();
                case 2 -> r.b();
                case 3 -> r.changed() ? "Yes" : "";
                default -> "";
            };
        }
    }
}
