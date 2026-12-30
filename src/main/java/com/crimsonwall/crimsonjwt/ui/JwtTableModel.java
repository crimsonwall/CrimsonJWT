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

import com.crimsonwall.crimsonjwt.analysis.Severity;
import com.crimsonwall.crimsonjwt.jwt.JwtRecord;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;
import javax.swing.table.AbstractTableModel;

@SuppressWarnings("serial")
public final class JwtTableModel extends AbstractTableModel {

    private static final long serialVersionUID = 1L;

    private static final String[] COLUMNS = {
        "Hash", "Subject", "Issuer", "Algorithm", "Domains", "Issued", "Expires", "Status", "Risk"
    };

    private static final DateTimeFormatter FMT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneId.systemDefault());

    private final List<JwtRecord> records = new ArrayList<>();

    public void setRecords(List<JwtRecord> records) {
        this.records.clear();
        this.records.addAll(records);
        fireTableDataChanged();
    }

    public void addRecord(JwtRecord record) {
        if (indexOf(record.getTokenHash()) >= 0) {
            updateRecord(record);
            return;
        }
        records.add(record);
        fireTableRowsInserted(records.size() - 1, records.size() - 1);
    }

    public void updateRecord(JwtRecord record) {
        int i = indexOf(record.getTokenHash());
        if (i >= 0) {
            records.set(i, record);
            fireTableRowsUpdated(i, i);
        } else {
            addRecord(record);
        }
    }

    public void removeRecord(String hash) {
        int i = indexOf(hash);
        if (i >= 0) {
            records.remove(i);
            fireTableRowsDeleted(i, i);
        }
    }

    private int indexOf(String hash) {
        for (int i = 0; i < records.size(); i++) {
            if (records.get(i).getTokenHash().equals(hash)) return i;
        }
        return -1;
    }

    public void clear() {
        records.clear();
        fireTableDataChanged();
    }

    public JwtRecord getRecord(int row) {
        return row >= 0 && row < records.size() ? records.get(row) : null;
    }

    public List<JwtRecord> getRecords() {
        return List.copyOf(records);
    }

    @Override
    public int getRowCount() {
        return records.size();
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
        return col == 8 ? Severity.class : String.class;
    }

    @Override
    public Object getValueAt(int row, int col) {
        JwtRecord r = records.get(row);
        return switch (col) {
            case 0 -> r.getShortHash();
            case 1 -> truncate(r.getSubject(), 40);
            case 2 -> truncate(r.getIssuer(), 40);
            case 3 -> r.getAlgorithm() != null ? r.getAlgorithm() : (r.isJwe() ? "JWE" : "—");
            case 4 -> String.join(", ", r.getTlds());
            case 5 -> formatTimestamp(r.getIssuedAt());
            case 6 -> formatTimestamp(r.getExpires());
            case 7 -> r.getValidityStatus();
            case 8 -> r.getWorstSeverityOrNull();
            default -> "";
        };
    }

    private static String truncate(String s, int max) {
        if (s == null || s.isBlank()) return "—";
        return s.length() <= max ? s : s.substring(0, max - 2) + "..";
    }

    private static String formatTimestamp(Long epochSeconds) {
        if (epochSeconds == null) return "—";
        return FMT.format(Instant.ofEpochSecond(epochSeconds));
    }
}
