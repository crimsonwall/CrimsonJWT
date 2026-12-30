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
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import javax.swing.table.AbstractTableModel;

@SuppressWarnings("serial")
public final class FindingsTableModel extends AbstractTableModel {

    private static final String[] COLUMNS = {
        "Severity", "Title", "Token", "Field", "Value", "Description"
    };

    private final List<FindingRow> findings = new ArrayList<>();

    public static final class FindingRow {
        private final Finding finding;
        private final JwtRecord token;

        public FindingRow(Finding finding, JwtRecord token) {
            this.finding = finding;
            this.token = token;
        }

        public Finding getFinding() {
            return finding;
        }

        public JwtRecord getToken() {
            return token;
        }
    }

    public void setFindings(List<FindingRow> newFindings) {
        findings.clear();
        findings.addAll(newFindings);
        fireTableDataChanged();
    }

    public void clear() {
        findings.clear();
        fireTableDataChanged();
    }

    public FindingRow getFindingRow(int row) {
        return row >= 0 && row < findings.size() ? findings.get(row) : null;
    }

    public List<FindingRow> getRows() {
        return List.copyOf(findings);
    }

    /** Static comparator used by the panel to build sorted filtered lists. */
    public static List<FindingRow> sorted(List<FindingRow> rows) {
        List<FindingRow> copy = new ArrayList<>(rows);
        copy.sort(
                Comparator.comparing(
                                (FindingRow fr) -> fr.getFinding().getSeverity().getWeight(),
                                Comparator.reverseOrder())
                        .thenComparing(fr -> fr.getFinding().getTitle()));
        return copy;
    }

    @Override
    public int getRowCount() {
        return findings.size();
    }

    @Override
    public int getColumnCount() {
        return COLUMNS.length;
    }

    @Override
    public String getColumnName(int col) {
        return COLUMNS[col];
    }

    @Override
    public Class<?> getColumnClass(int col) {
        return col == 0 ? Severity.class : String.class;
    }

    @Override
    public Object getValueAt(int row, int col) {
        FindingRow fr = findings.get(row);
        return switch (col) {
            case 0 -> fr.getFinding().getSeverity();
            case 1 -> fr.getFinding().getTitle();
            case 2 -> fr.getToken().getShortHash();
            case 3 -> fr.getFinding().getField() != null ? fr.getFinding().getField() : "";
            case 4 -> truncate(fr.getFinding().getValueString(), 60);
            case 5 -> fr.getFinding().getDescription();
            default -> "";
        };
    }

    private static String truncate(String s, int max) {
        if (s == null) return "";
        return s.length() <= max ? s : s.substring(0, max - 2) + "..";
    }
}
