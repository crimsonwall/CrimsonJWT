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
import com.crimsonwall.crimsonjwt.analysis.Finding;
import com.crimsonwall.crimsonjwt.analysis.Severity;
import com.crimsonwall.crimsonjwt.jwt.JwtRecord;
import com.crimsonwall.crimsonjwt.store.JwtStorage;
import com.crimsonwall.crimsonjwt.store.JwtStorageListener;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Font;
import java.awt.GridLayout;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.SwingUtilities;
import org.jfree.chart.ChartFactory;
import org.jfree.chart.ChartPanel;
import org.jfree.chart.JFreeChart;
import org.jfree.chart.plot.PiePlot;
import org.jfree.data.general.DefaultPieDataset;

/** Overview dashboard with metric cards, theme-aware charts and top riskiest tokens. */
@SuppressWarnings("serial")
public final class DashboardPanel extends JPanel implements JwtStorageListener {

    private static final long serialVersionUID = 1L;
    private static final Object COORD_KEY = new Object();

    private final JwtStorage storage;
    private final UiUpdateCoordinator coordinator;
    private final JwtFilter filter;
    private final Consumer<JwtRecord> onNavigate;
    private final Runnable onShowFindings;
    private final Runnable onClearFilters;
    private final Runnable onShowTokens;

    private final JLabel totalLabel = metricValue();
    private final JLabel usersLabel = metricValue();
    private final JLabel issuersLabel = metricValue();
    private final JLabel algosLabel = metricValue();
    private final JLabel findingsLabel = metricValue();
    private final JLabel highLabel = metricValue();

    private final DefaultPieDataset<String> algDataset = new DefaultPieDataset<>();
    private final DefaultPieDataset<String> validityDataset = new DefaultPieDataset<>();
    private final JFreeChart algChart;
    private final JFreeChart validityChart;
    private final JPanel riskiestList = new JPanel();

    public DashboardPanel(
            JwtStorage storage,
            UiUpdateCoordinator coordinator,
            JwtFilter filter,
            Consumer<JwtRecord> onNavigate) {
        this(storage, coordinator, filter, onNavigate, () -> {}, () -> {}, () -> {});
    }

    public DashboardPanel(
            JwtStorage storage,
            UiUpdateCoordinator coordinator,
            JwtFilter filter,
            Consumer<JwtRecord> onNavigate,
            Runnable onShowFindings,
            Runnable onClearFilters) {
        this(storage, coordinator, filter, onNavigate, onShowFindings, onClearFilters, () -> {});
    }

    public DashboardPanel(
            JwtStorage storage,
            UiUpdateCoordinator coordinator,
            JwtFilter filter,
            Consumer<JwtRecord> onNavigate,
            Runnable onShowFindings,
            Runnable onClearFilters,
            Runnable onShowTokens) {
        this.storage = storage;
        this.coordinator = coordinator;
        this.filter = filter;
        this.onNavigate = onNavigate;
        this.onShowFindings = onShowFindings == null ? () -> {} : onShowFindings;
        this.onClearFilters = onClearFilters == null ? () -> {} : onClearFilters;
        this.onShowTokens = onShowTokens == null ? () -> {} : onShowTokens;

        setLayout(new BorderLayout());
        setBorder(BorderFactory.createEmptyBorder(8, 8, 8, 8));

        JPanel main = new JPanel();
        main.setLayout(new BoxLayout(main, BoxLayout.Y_AXIS));

        JPanel cards =
                new JPanel(new GridLayout(1, 6, 8, 8));
        cards.setMaximumSize(new Dimension(Integer.MAX_VALUE, 82));
        cards.add(
                card(
                        I18n.t("crimsonjwt.dashboard.tokens", "Tokens"),
                        totalLabel,
                        null,
                        onShowTokens,
                        "Open Tokens tab"));
        cards.add(card(I18n.t("crimsonjwt.dashboard.users", "Users"), usersLabel, null, null, null));
        cards.add(
                card(I18n.t("crimsonjwt.dashboard.issuers", "Issuers"), issuersLabel, null, null, null));
        cards.add(
                card(
                        I18n.t("crimsonjwt.dashboard.algorithms", "Algorithms"),
                        algosLabel,
                        null,
                        null,
                        null));
        cards.add(
                card(
                        I18n.t("crimsonjwt.dashboard.findings", "Findings"),
                        findingsLabel,
                        null,
                        onShowFindings,
                        "Open Findings tab"));
        cards.add(
                card(
                        I18n.t("crimsonjwt.dashboard.high", "High/Critical"),
                        highLabel,
                        ThemeColors.getSeverityColor(Severity.HIGH),
                        onShowFindings,
                        "Open Findings tab"));
        main.add(cards);
        main.add(Box.createVerticalStrut(8));

        algChart =
                ChartFactory.createPieChart(
                        I18n.t("crimsonjwt.stats.algorithms", "Algorithm Distribution"),
                        algDataset,
                        true,
                        true,
                        false);
        validityChart =
                ChartFactory.createPieChart(
                        I18n.t("crimsonjwt.dashboard.validity", "Token Validity"),
                        validityDataset,
                        true,
                        true,
                        false);
        configurePie(algChart);
        configurePie(validityChart);
        @SuppressWarnings("unchecked")
        PiePlot<String> validityPlot = (PiePlot<String>) validityChart.getPlot();
        validityPlot.setSectionPaint("Valid", new Color(0x2E, 0x7D, 0x32));
        validityPlot.setSectionPaint("Expired", new Color(0xC6, 0x28, 0x28));
        validityPlot.setSectionPaint("Not yet valid", new Color(0xF2, 0xB7, 0x05));
        validityPlot.setSectionPaint("Unknown", new Color(0x75, 0x75, 0x75));

        ChartPanel algPanel = new ChartPanel(algChart);
        ChartPanel validityPanel = new ChartPanel(validityChart);
        Dimension chartSize = new Dimension(360, 220);
        algPanel.setPreferredSize(chartSize);
        validityPanel.setPreferredSize(chartSize);

        JPanel charts = new JPanel(new GridLayout(1, 2, 8, 0));
        charts.add(algPanel);
        charts.add(validityPanel);
        charts.setMaximumSize(new Dimension(Integer.MAX_VALUE, 250));
        main.add(charts);
        main.add(Box.createVerticalStrut(8));

        JPanel riskPanel = new JPanel(new BorderLayout());
        riskPanel.setBorder(
                BorderFactory.createTitledBorder(
                        I18n.t("crimsonjwt.dashboard.topRisk", "Top 5 Riskiest Tokens")));
        riskiestList.setLayout(new BoxLayout(riskiestList, BoxLayout.Y_AXIS));
        riskPanel.add(riskiestList, BorderLayout.CENTER);
        main.add(riskPanel);

        JScrollPane scroll = new JScrollPane(main);
        scroll.setHorizontalScrollBarPolicy(JScrollPane.HORIZONTAL_SCROLLBAR_NEVER);
        scroll.getVerticalScrollBar().setUnitIncrement(16);
        add(scroll, BorderLayout.CENTER);

        storage.addListener(this);
        refresh();
    }

    private JLabel metricValue() {
        JLabel l = new JLabel("0");
        l.setFont(l.getFont().deriveFont(Font.BOLD, 24f));
        l.setHorizontalAlignment(JLabel.CENTER);
        return l;
    }

    private JPanel card(
            String title, JLabel value, Color color, Runnable onClick, String clickTooltip) {
        JPanel p = new JPanel(new BorderLayout());
        p.setBorder(
                BorderFactory.createCompoundBorder(
                        BorderFactory.createLineBorder(ThemeColors.getBorderColor()),
                        BorderFactory.createEmptyBorder(4, 6, 4, 6)));
        if (color != null) value.setForeground(color);
        p.add(value, BorderLayout.CENTER);
        JLabel t = new JLabel(title);
        t.setHorizontalAlignment(JLabel.CENTER);
        t.setForeground(ThemeColors.getMutedForeground());
        p.add(t, BorderLayout.SOUTH);
        if (onClick != null) {
            makeClickable(p, onClick, clickTooltip);
            makeClickable(value, onClick, clickTooltip);
            makeClickable(t, onClick, clickTooltip);
        }
        return p;
    }

    private static void makeClickable(
            javax.swing.JComponent component, Runnable onClick, String tooltip) {
        component.setCursor(
                java.awt.Cursor.getPredefinedCursor(java.awt.Cursor.HAND_CURSOR));
        component.setToolTipText(tooltip);
        component.addMouseListener(
                new java.awt.event.MouseAdapter() {
                    @Override
                    public void mouseClicked(java.awt.event.MouseEvent e) {
                        onClick.run();
                    }
                });
    }

    private void configurePie(JFreeChart chart) {
        @SuppressWarnings("unchecked")
        PiePlot<String> plot = (PiePlot<String>) chart.getPlot();
        plot.setNoDataMessage("No data yet");
        plot.setLabelGenerator(null);
    }

    public void onFilterChanged() {
        coordinator.scheduleUpdate(COORD_KEY, this::refresh);
    }

    private void refresh() {
        List<JwtRecord> records = new ArrayList<>();
        for (JwtRecord r : storage.getAllSnapshot()) {
            if (filter.matches(r)) records.add(r);
        }

        int total = records.size();
        Set<String> users = new LinkedHashSet<>();
        Set<String> issuers = new LinkedHashSet<>();
        Set<String> algos = new LinkedHashSet<>();
        int totalFindings = 0;
        int highCritical = 0;
        Map<String, Integer> algCounts = new HashMap<>();
        int valid = 0, expired = 0, notYetValid = 0, unknown = 0;

        for (JwtRecord r : records) {
            users.add(storage.resolveUser(r));
            if (r.getIssuer() != null && !r.getIssuer().isBlank()) issuers.add(r.getIssuer());
            String alg = r.getAlgorithm() != null ? r.getAlgorithm() : (r.isJwe() ? "JWE" : "unknown");
            algos.add(alg);
            algCounts.merge(alg, 1, Integer::sum);
            for (Finding f : r.getFindings()) {
                totalFindings++;
                if (f.getSeverity() == Severity.CRITICAL || f.getSeverity() == Severity.HIGH) {
                    highCritical++;
                }
            }
            switch (r.getValidityStatus()) {
                case "valid" -> valid++;
                case "expired" -> expired++;
                case "not yet valid" -> notYetValid++;
                default -> unknown++;
            }
        }

        totalLabel.setText(String.valueOf(total));
        usersLabel.setText(String.valueOf(users.size()));
        issuersLabel.setText(String.valueOf(issuers.size()));
        algosLabel.setText(String.valueOf(algos.size()));
        findingsLabel.setText(String.valueOf(totalFindings));
        highLabel.setText(String.valueOf(highCritical));
        highLabel.setForeground(
                highCritical > 0
                        ? ThemeColors.getSeverityColor(Severity.HIGH)
                        : ThemeColors.getMutedForeground());

        algDataset.clear();
        for (Map.Entry<String, Integer> e : algCounts.entrySet()) {
            algDataset.setValue(e.getKey(), e.getValue());
        }
        validityDataset.clear();
        if (valid > 0) validityDataset.setValue("Valid", valid);
        if (expired > 0) validityDataset.setValue("Expired", expired);
        if (notYetValid > 0) validityDataset.setValue("Not yet valid", notYetValid);
        if (unknown > 0) validityDataset.setValue("Unknown", unknown);

        ThemeColors.applyChartTheme(algChart);
        ThemeColors.applyChartTheme(validityChart);
        @SuppressWarnings("unchecked")
        PiePlot<String> algPlot = (PiePlot<String>) algChart.getPlot();
        @SuppressWarnings("unchecked")
        PiePlot<String> validityPlot = (PiePlot<String>) validityChart.getPlot();
        String noData =
                storage.size() == 0
                        ? I18n.t("crimsonjwt.empty.noTokens", "No tokens captured yet")
                        : I18n.t("crimsonjwt.empty.noMatches", "No tokens match current filters");
        algPlot.setNoDataMessage(noData);
        validityPlot.setNoDataMessage(noData);
        Color[] palette = ThemeColors.getChartPalette();
        int idx = 0;
        for (String key : algCounts.keySet()) {
            algPlot.setSectionPaint(key, palette[idx++ % palette.length]);
        }

        riskiestList.removeAll();
        if (records.isEmpty()) {
            JPanel emptyBox = new JPanel();
            emptyBox.setLayout(new BoxLayout(emptyBox, BoxLayout.Y_AXIS));
            emptyBox.setAlignmentX(CENTER_ALIGNMENT);
            // The text is fixed. ZAP shows HTML only in this label type.
            JLabel empty =
                    new ZapHtmlLabel(
                            storage.size() == 0
                                    ? "<html><center><b>No JWTs captured yet</b><br>"
                                            + "Browse through the ZAP proxy to start collecting tokens, "
                                            + "or use 'Decode JWT' to inspect a token manually.</center></html>"
                                    : "<html><center><b>No tokens match the current filters.</b><br>"
                                            + "Reset the search, risk or status filter to see all tokens.</center></html>");
            empty.setForeground(ThemeColors.getMutedForeground());
            empty.setAlignmentX(CENTER_ALIGNMENT);
            emptyBox.add(empty);
            if (storage.size() > 0) {
                JButton clear = new JButton(I18n.t("crimsonjwt.button.clear", "Reset filters"));
                clear.setAlignmentX(CENTER_ALIGNMENT);
                clear.addActionListener(e -> onClearFilters.run());
                emptyBox.add(Box.createVerticalStrut(6));
                emptyBox.add(clear);
            }
            riskiestList.add(emptyBox);
        } else {
            List<JwtRecord> sorted = new ArrayList<>();
            for (JwtRecord r : records) {
                if (r.getWorstSeverityOrNull() != null) sorted.add(r);
            }
            if (sorted.isEmpty()) {
                // The text is fixed. ZAP shows HTML only in this label type.
                JLabel none =
                        new ZapHtmlLabel(
                                "<html><center><b>No findings in the current view.</b><br>"
                                        + "Captured tokens look clean so far.</center></html>");
                none.setForeground(ThemeColors.getMutedForeground());
                none.setAlignmentX(CENTER_ALIGNMENT);
                riskiestList.add(none);
            } else {
                sorted.sort(
                        Comparator.comparing(
                                        (JwtRecord r) -> r.getWorstSeverityOrNull().getWeight(),
                                        Comparator.reverseOrder())
                                .thenComparing(r -> r.getFindings().size(), Comparator.reverseOrder()));
                int limit = Math.min(5, sorted.size());
                for (int i = 0; i < limit; i++) {
                    riskiestList.add(createRiskItem(i + 1, sorted.get(i)));
                }
            }
        }
        riskiestList.revalidate();
        riskiestList.repaint();
    }

    private JPanel createRiskItem(int rank, JwtRecord record) {
        JPanel item = new JPanel(new BorderLayout(6, 2));
        item.setBorder(BorderFactory.createEmptyBorder(4, 6, 4, 6));
        item.setMaximumSize(new Dimension(Integer.MAX_VALUE, 46));
        JLabel rankLabel = new JLabel(String.valueOf(rank));
        rankLabel.setFont(rankLabel.getFont().deriveFont(Font.BOLD, 14f));
        rankLabel.setForeground(ThemeColors.getMutedForeground());
        item.add(rankLabel, BorderLayout.WEST);

        JPanel info = new JPanel(new FlowLayout(FlowLayout.LEFT, 6, 0));
        Severity worst = record.getWorstSeverityOrNull();
        info.add(UiComponents.severityBadge(worst));
        JLabel label = new JLabel(record.getLabel());
        label.setFont(label.getFont().deriveFont(Font.BOLD, 12f));
        info.add(label);
        int count = record.getFindings().size();
        JLabel findings = new JLabel(count + " finding" + (count == 1 ? "" : "s"));
        findings.setForeground(ThemeColors.getMutedForeground());
        info.add(findings);
        item.add(info, BorderLayout.CENTER);

        JButton viewBtn = new JButton(I18n.t("crimsonjwt.button.view", "View"));
        viewBtn.addActionListener(e -> { if (onNavigate != null) onNavigate.accept(record); });
        item.add(viewBtn, BorderLayout.EAST);
        Runnable open = () -> { if (onNavigate != null) onNavigate.accept(record); };
        makeClickable(item, open, "Open token");
        makeClickable(info, open, "Open token");
        makeClickable(label, open, "Open token");
        return item;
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
