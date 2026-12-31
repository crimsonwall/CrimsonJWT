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

import org.zaproxy.zap.utils.ZapHtmlLabel;
import com.crimsonwall.crimsonjwt.analysis.Severity;
import java.awt.Color;
import java.awt.Font;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.GridBagLayout;
import java.awt.RenderingHints;
import javax.swing.BorderFactory;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTable;
import javax.swing.table.TableCellRenderer;

/** Small reusable UI components: rounded pills and table renderers for severity/status. */
public final class UiComponents {

    private UiComponents() {}

    /** Rounded badge label with solid background and contrasting text. */
    public static class PillLabel extends JLabel {
        private static final long serialVersionUID = 1L;
        private Color badgeBackground = Color.GRAY;

        public PillLabel() {
            setOpaque(false);
            setBorder(BorderFactory.createEmptyBorder(2, 7, 2, 7));
            setFont(getFont().deriveFont(Font.BOLD, 11f));
            setHorizontalAlignment(CENTER);
        }

        public void setBadge(Color background, Color foreground, String text) {
            this.badgeBackground = background;
            setForeground(foreground);
            setText(text);
        }

        @Override
        protected void paintComponent(Graphics g) {
            Graphics2D g2 = (Graphics2D) g.create();
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setColor(badgeBackground);
            g2.fillRoundRect(0, 0, getWidth(), getHeight(), 8, 8);
            g2.dispose();
            super.paintComponent(g);
        }
    }

    public static PillLabel severityBadge(Severity severity) {
        PillLabel label = new PillLabel();
        if (severity == null) {
            label.setBadge(ThemeColors.getMutedForeground(), Color.WHITE, "None");
        } else {
            label.setBadge(
                    ThemeColors.getSeverityColor(severity),
                    ThemeColors.getSeverityForeground(severity),
                    severity.getDisplayName());
        }
        return label;
    }

    public static PillLabel statusBadge(String status) {
        PillLabel label = new PillLabel();
        updateStatusBadge(label, status);
        return label;
    }

    private static void updateStatusBadge(PillLabel label, String status) {
        String lower = status == null ? "unknown" : status.toLowerCase(java.util.Locale.ROOT);
        Color bg;
        Color fg = Color.WHITE;
        String text;
        switch (lower) {
            case "valid" -> {
                bg = new Color(0x2E, 0x7D, 0x32);
                text = "Valid";
            }
            case "expired" -> {
                bg = new Color(0xC6, 0x28, 0x28);
                text = "Expired";
            }
            case "not yet valid" -> {
                bg = new Color(0xF2, 0xB7, 0x05);
                fg = Color.BLACK;
                text = "Not yet valid";
            }
            default -> {
                bg = new Color(0x75, 0x75, 0x75);
                text = "Unknown";
            }
        }
        label.setBadge(bg, fg, text);
    }

    /** Base table renderer that paints a compact badge inset inside the cell. */
    private abstract static class BadgeCellRenderer extends JPanel implements TableCellRenderer {
        private static final long serialVersionUID = 1L;
        protected final PillLabel badge = new PillLabel();

        BadgeCellRenderer() {
            super(new GridBagLayout());
            setOpaque(true);
            setBorder(BorderFactory.createEmptyBorder(3, 4, 3, 4));
            add(badge);
        }

        protected void setCellBackground(JTable table, boolean isSelected) {
            setBackground(isSelected ? table.getSelectionBackground() : table.getBackground());
        }
    }

    public static final class SeverityBadgeRenderer extends BadgeCellRenderer {
        private static final long serialVersionUID = 1L;

        @Override
        public java.awt.Component getTableCellRendererComponent(
                JTable table,
                Object value,
                boolean isSelected,
                boolean hasFocus,
                int row,
                int column) {
            setCellBackground(table, isSelected);
            Severity severity = value instanceof Severity s ? s : null;
            if (severity == null) {
                badge.setBadge(ThemeColors.getMutedForeground(), Color.WHITE, "None");
            } else {
                badge.setBadge(
                        ThemeColors.getSeverityColor(severity),
                        ThemeColors.getSeverityForeground(severity),
                        severity.getDisplayName());
            }
            return this;
        }
    }

    public static final class StatusBadgeRenderer extends BadgeCellRenderer {
        private static final long serialVersionUID = 1L;

        @Override
        public java.awt.Component getTableCellRendererComponent(
                JTable table,
                Object value,
                boolean isSelected,
                boolean hasFocus,
                int row,
                int column) {
            setCellBackground(table, isSelected);
            updateStatusBadge(badge, value == null ? "unknown" : value.toString());
            return this;
        }
    }

    /** Small muted hint label used for empty states. */
    public static JLabel emptyState(String html) {
        // The text is fixed. ZAP shows HTML only in this label type.
        JLabel label = new ZapHtmlLabel("<html><center>" + html + "</center></html>");
        label.setHorizontalAlignment(JLabel.CENTER);
        label.setForeground(ThemeColors.getMutedForeground());
        label.setBorder(BorderFactory.createEmptyBorder(24, 24, 24, 24));
        return label;
    }
}
