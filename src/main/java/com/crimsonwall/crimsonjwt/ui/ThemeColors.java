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
import java.awt.Color;
import javax.swing.UIManager;
import org.jfree.chart.JFreeChart;
import org.jfree.chart.axis.Axis;
import org.jfree.chart.plot.CategoryPlot;
import org.jfree.chart.plot.PiePlot;
import org.jfree.chart.plot.Plot;
import org.jfree.chart.plot.XYPlot;
import org.jfree.chart.title.LegendTitle;

/** Theme-aware colours and chart styling for the Crimson JWT UI. */
public final class ThemeColors {

    private ThemeColors() {}

    public static Color getPanelBackground() {
        Color c = UIManager.getColor("Panel.background");
        return c != null ? c : Color.WHITE;
    }

    public static Color getLabelForeground() {
        Color c = UIManager.getColor("Label.foreground");
        return c != null ? c : Color.BLACK;
    }

    public static Color getMutedForeground() {
        return blend(getLabelForeground(), getPanelBackground(), 0.45);
    }

    public static Color getBorderColor() {
        Color c = UIManager.getColor("Component.borderColor");
        if (c != null) return c;
        c = UIManager.getColor("Separator.foreground");
        return c != null ? c : Color.LIGHT_GRAY;
    }

    public static Color getTableBackground() {
        Color c = UIManager.getColor("Table.background");
        return c != null ? c : Color.WHITE;
    }

    public static Color getTableSelectionBackground() {
        Color c = UIManager.getColor("Table.selectionBackground");
        return c != null ? c : new Color(0x00, 0x73, 0xCF);
    }

    public static Color getTableSelectionForeground() {
        Color c = UIManager.getColor("Table.selectionForeground");
        return c != null ? c : Color.WHITE;
    }

    public static Color getEditorBackground() {
        Color c = UIManager.getColor("TextPane.background");
        if (c != null) return c;
        c = UIManager.getColor("EditorPane.background");
        return c != null ? c : getPanelBackground();
    }

    public static Color getTextForeground() {
        Color c = UIManager.getColor("TextPane.foreground");
        if (c != null) return c;
        c = UIManager.getColor("EditorPane.foreground");
        return c != null ? c : getLabelForeground();
    }

    public static Color getHeaderAccent() {
        return isDarkTheme() ? new Color(0xEF, 0x6C, 0x6C) : new Color(0xBF, 0x36, 0x36);
    }

    public static Color getPayloadAccent() {
        return isDarkTheme() ? new Color(0xB3, 0x7D, 0xEF) : new Color(0x6B, 0x36, 0xBF);
    }

    public static Color getSignatureAccent() {
        return isDarkTheme() ? new Color(0x6B, 0xA8, 0xEF) : new Color(0x36, 0x6B, 0xBF);
    }

    public static Color getKeyColor() {
        return isDarkTheme() ? new Color(0x6B, 0xBF, 0x8A) : new Color(0x00, 0x6B, 0x3F);
    }

    public static Color getSectionColor() {
        return isDarkTheme() ? new Color(0xBB, 0xBB, 0xBB) : new Color(0x33, 0x33, 0x33);
    }

    public static Color getChartBackground() {
        return getPanelBackground();
    }

    public static Color getPlotBackground() {
        return getEditorBackground();
    }

    public static Color getSeverityColor(Severity severity) {
        return switch (severity) {
            case CRITICAL -> new Color(0xD3, 0x2F, 0x2F);
            case HIGH -> new Color(0xE6, 0x51, 0x00);
            case MEDIUM -> new Color(0xF2, 0xB7, 0x05);
            case LOW -> new Color(0x1E, 0x88, 0xE5);
            case INFO -> new Color(0x75, 0x75, 0x75);
        };
    }

    public static Color getSeverityForeground(Severity severity) {
        return switch (severity) {
            case MEDIUM -> Color.BLACK;
            default -> Color.WHITE;
        };
    }

    public static Color getSeverityColor(String hexColor) {
        try {
            return Color.decode(hexColor);
        } catch (NumberFormatException e) {
            return getMutedForeground();
        }
    }

    public static Color getSeverityCritical() {
        return getSeverityColor(Severity.CRITICAL);
    }

    public static Color getSeverityHigh() {
        return getSeverityColor(Severity.HIGH);
    }

    public static Color getSeverityMedium() {
        return getSeverityColor(Severity.MEDIUM);
    }

    public static Color getSeverityLow() {
        return getSeverityColor(Severity.LOW);
    }

    public static Color getSeverityInfo() {
        return getSeverityColor(Severity.INFO);
    }

    public static Color severityColor(String hexColor) {
        return getSeverityColor(hexColor);
    }

    public static Color[] getChartPalette() {
        if (isDarkTheme()) {
            return new Color[] {
                new Color(0x64, 0xB5, 0xF6),
                new Color(0xFF, 0xB7, 0x4D),
                new Color(0x81, 0xC7, 0x84),
                new Color(0xEF, 0x6C, 0x6C),
                new Color(0xBA, 0x68, 0xC8),
                new Color(0xBC, 0xAA, 0xA4),
                new Color(0xF0, 0x6C, 0xB3),
                new Color(0x9E, 0x9E, 0x9E),
            };
        }
        return new Color[] {
            new Color(0x1F, 0x77, 0xB4),
            new Color(0xFF, 0x7F, 0x0E),
            new Color(0x2C, 0xA0, 0x2C),
            new Color(0xD6, 0x27, 0x28),
            new Color(0x94, 0x67, 0xBD),
            new Color(0x8C, 0x56, 0x4B),
            new Color(0xE3, 0x77, 0xC2),
            new Color(0x7F, 0x7F, 0x7F),
        };
    }

    public static boolean isDarkTheme() {
        Color bg = UIManager.getColor("Panel.background");
        if (bg == null) return false;
        double luminance =
                (0.299 * bg.getRed() + 0.587 * bg.getGreen() + 0.114 * bg.getBlue()) / 255.0;
        return luminance < 0.5;
    }

    /** Applies the current ZAP theme to a JFreeChart, including title, legend, axes and labels. */
    public static void applyChartTheme(JFreeChart chart) {
        if (chart == null) return;
        Color bg = getChartBackground();
        Color fg = getLabelForeground();
        chart.setBackgroundPaint(bg);
        if (chart.getTitle() != null) {
            chart.getTitle().setPaint(fg);
            chart.getTitle().setBackgroundPaint(bg);
        }
        LegendTitle legend = chart.getLegend();
        if (legend != null) {
            legend.setBackgroundPaint(bg);
            legend.setItemPaint(fg);
        }
        Plot plot = chart.getPlot();
        if (plot != null) {
            plot.setBackgroundPaint(getPlotBackground());
            plot.setNoDataMessagePaint(getMutedForeground());
        }
        if (plot instanceof PiePlot<?> pie) {
            pie.setOutlineVisible(false);
            pie.setLabelPaint(getTextForeground());
            pie.setLabelBackgroundPaint(bg);
            pie.setLabelOutlinePaint(null);
            pie.setLabelShadowPaint(null);
            pie.setShadowPaint(null);
        } else if (plot instanceof CategoryPlot cp) {
            styleAxis(cp.getDomainAxis(), fg);
            styleAxis(cp.getRangeAxis(), fg);
            cp.setDomainGridlinePaint(getBorderColor());
            cp.setRangeGridlinePaint(getBorderColor());
            cp.setOutlineVisible(false);
        } else if (plot instanceof XYPlot xp) {
            styleAxis(xp.getDomainAxis(), fg);
            styleAxis(xp.getRangeAxis(), fg);
            xp.setDomainGridlinePaint(getBorderColor());
            xp.setRangeGridlinePaint(getBorderColor());
            xp.setOutlineVisible(false);
        }
    }

    private static void styleAxis(Axis axis, Color fg) {
        if (axis == null) return;
        axis.setLabelPaint(fg);
        axis.setTickLabelPaint(fg);
        axis.setAxisLinePaint(getBorderColor());
    }

    private static Color blend(Color a, Color b, double ratio) {
        int r = (int) (a.getRed() + ratio * (b.getRed() - a.getRed()));
        int g = (int) (a.getGreen() + ratio * (b.getGreen() - a.getGreen()));
        int bl = (int) (a.getBlue() + ratio * (b.getBlue() - a.getBlue()));
        return new Color(
                Math.max(0, Math.min(255, r)),
                Math.max(0, Math.min(255, g)),
                Math.max(0, Math.min(255, bl)));
    }
}
