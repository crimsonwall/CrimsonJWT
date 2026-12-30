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
import com.crimsonwall.crimsonjwt.store.JwtStorageListener;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.FlowLayout;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Date;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import javax.swing.BorderFactory;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.SwingUtilities;
import org.jfree.chart.ChartFactory;
import org.jfree.chart.ChartMouseEvent;
import org.jfree.chart.ChartMouseListener;
import org.jfree.chart.ChartPanel;
import org.jfree.chart.JFreeChart;
import org.jfree.chart.entity.CategoryItemEntity;
import org.jfree.chart.plot.CategoryPlot;
import org.jfree.chart.plot.ValueMarker;
import org.jfree.chart.renderer.category.GanttRenderer;
import org.jfree.data.gantt.Task;
import org.jfree.data.gantt.TaskSeries;
import org.jfree.data.gantt.TaskSeriesCollection;
import org.jfree.data.time.SimpleTimePeriod;

@SuppressWarnings("serial")
public final class TimelinePanel extends JPanel implements JwtStorageListener {

    private static final long serialVersionUID = 1L;
    private static final Object COORD_KEY = new Object();
    private static final int MAX_TASKS = 400;

    private final JwtStorage storage;
    private final UiUpdateCoordinator coordinator;
    private final JwtFilter filter;
    private final Consumer<JwtRecord> onNavigate;
    private final JComboBox<String> groupByCombo =
            new JComboBox<>(new String[] {"Issuer", "Algorithm", "Domains", "Status"});
    private final JLabel countLabel = new JLabel();
    private final JLabel clickHint =
            new JLabel(I18n.t("crimsonjwt.timeline.hint", "Click a bar to inspect its token"));
    private final ChartPanel chartPanel;
    private final JFreeChart chart = ChartFactory.createGanttChart(
            "JWT Timeline", "JWT", "Time", new TaskSeriesCollection(), false, true, false);
    private final Map<String, JwtRecord> taskToRecord = new HashMap<>();

    public TimelinePanel(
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
        groupByCombo.addActionListener(e -> scheduleRebuild());
        groupByCombo.setToolTipText("Group timeline bars by issuer, algorithm, domain or validity status");
        clickHint.setForeground(ThemeColors.getMutedForeground());
        controls.add(new JLabel(I18n.t("crimsonjwt.tree.groupBy", "Group by") + ":"));
        controls.add(groupByCombo);
        controls.add(countLabel);
        controls.add(clickHint);
        add(controls, BorderLayout.NORTH);

        chartPanel = new ChartPanel(chart);
        chartPanel.setMouseWheelEnabled(true);
        chartPanel.setPreferredSize(new java.awt.Dimension(700, 320));
        chartPanel.addChartMouseListener(
                new ChartMouseListener() {
                    @Override
                    public void chartMouseClicked(ChartMouseEvent event) {
                        Object entity = event.getEntity();
                        if (entity instanceof CategoryItemEntity cie) {
                            String key = String.valueOf(cie.getColumnKey());
                            JwtRecord record = taskToRecord.get(key);
                            if (record != null && onNavigate != null) onNavigate.accept(record);
                        }
                    }

                    @Override
                    public void chartMouseMoved(ChartMouseEvent event) {}
                });
        add(chartPanel, BorderLayout.CENTER);

        storage.addListener(this);
        rebuildChart();
    }

    public void onFilterChanged() {
        coordinator.scheduleUpdate(COORD_KEY, this::rebuildChart);
    }

    private void scheduleRebuild() {
        coordinator.scheduleUpdate(COORD_KEY, this::rebuildChart);
    }

    private void rebuildChart() {
        if (!SwingUtilities.isEventDispatchThread()) {
            SwingUtilities.invokeLater(this::rebuildChart);
            return;
        }
        List<JwtRecord> records = new ArrayList<>();
        for (JwtRecord r : storage.getAllSnapshot()) {
            if (filter.matches(r)) records.add(r);
        }
        records.sort(
                Comparator.comparingLong(
                                (JwtRecord r) -> {
                                    Long iat = r.getIssuedAt();
                                    return iat != null ? iat * 1000 : r.getFirstSeenEpochMs();
                                })
                        .reversed());
        int total = records.size();
        if (records.size() > MAX_TASKS) {
            records = new ArrayList<>(records.subList(0, MAX_TASKS));
        }
        countLabel.setText(
                total > MAX_TASKS
                        ? "Showing latest " + MAX_TASKS + " of " + total
                        : total + " token" + (total == 1 ? "" : "s"));

        TaskSeriesCollection dataset = new TaskSeriesCollection();
        taskToRecord.clear();
        String groupBy = (String) groupByCombo.getSelectedItem();
        Map<String, TaskSeries> seriesMap = new LinkedHashMap<>();

        for (JwtRecord r : records) {
            String groupValue = resolveGroup(r, groupBy);
            TaskSeries series = seriesMap.computeIfAbsent(groupValue, TaskSeries::new);

            long startMs = r.getIssuedAt() != null ? r.getIssuedAt() * 1000L : r.getFirstSeenEpochMs();
            long endMs;
            if (r.getExpires() != null) {
                endMs = r.getExpires() * 1000L;
            } else if (r.getIssuedAt() != null) {
                endMs = startMs + 60_000L;
            } else {
                endMs = startMs + 60_000L;
            }
            if (endMs <= startMs) endMs = startMs + 60_000L;

            String label = r.getLabel();
            taskToRecord.put(label, r);
            Task task =
                    new Task(
                            label,
                            new SimpleTimePeriod(new Date(startMs), new Date(endMs)));
            series.add(task);
        }
        for (TaskSeries series : seriesMap.values()) {
            dataset.add(series);
        }

        CategoryPlot plot = (CategoryPlot) chart.getPlot();
        plot.setNoDataMessage(
                storage.size() == 0
                        ? I18n.t("crimsonjwt.empty.noTokens", "No tokens captured yet")
                        : I18n.t("crimsonjwt.empty.noMatches", "No tokens match current filters"));
        plot.setDataset(dataset);
        plot.clearRangeMarkers();
        ValueMarker nowMarker =
                new ValueMarker(
                        System.currentTimeMillis(),
                        ThemeColors.getLabelForeground(),
                        new java.awt.BasicStroke(1.2f));
        nowMarker.setLabel(I18n.t("crimsonjwt.timeline.now", "Now"));
        nowMarker.setLabelPaint(ThemeColors.getLabelForeground());
        nowMarker.setLabelBackgroundColor(ThemeColors.getChartBackground());
        nowMarker.setLabelAnchor(org.jfree.chart.ui.RectangleAnchor.TOP_RIGHT);
        plot.addRangeMarker(nowMarker);
        ThemeColors.applyChartTheme(chart);
        plot.setBackgroundPaint(ThemeColors.getPlotBackground());
        plot.setDomainGridlinePaint(ThemeColors.getBorderColor());
        plot.setRangeGridlinePaint(ThemeColors.getBorderColor());

        GanttRenderer renderer = (GanttRenderer) plot.getRenderer();
        Color[] palette = ThemeColors.getChartPalette();
        for (int i = 0; i < dataset.getSeriesCount(); i++) {
            renderer.setSeriesPaint(i, palette[i % palette.length]);
        }
        chart.setTitle(
                I18n.t("crimsonjwt.timeline.title", "JWT Timeline")
                        + (total > MAX_TASKS ? " (showing latest " + MAX_TASKS + " of " + total + ")" : ""));
        clickHint.setVisible(total > 0);
        chartPanel.repaint();
    }

    private String resolveGroup(JwtRecord r, String groupBy) {
        if (groupBy == null) return "Default";
        return switch (groupBy) {
            case "Issuer" -> r.getIssuer() != null ? r.getIssuer() : "unknown";
            case "Algorithm" -> r.getAlgorithm() != null ? r.getAlgorithm() : "unknown";
            case "Domains" -> {
                var it = r.getTlds().iterator();
                yield it.hasNext() ? it.next() : "unknown";
            }
            case "Status" -> r.getValidityStatus();
            default -> "Default";
        };
    }

    @Override
    public void onJwtAdded(JwtRecord record) {
        coordinator.scheduleUpdate(COORD_KEY, this::rebuildChart);
    }

    @Override
    public void onJwtUpdated(JwtRecord record) {
        coordinator.scheduleUpdate(COORD_KEY, this::rebuildChart);
    }

    @Override
    public void onJwtRemoved(JwtRecord record) {
        coordinator.scheduleUpdate(COORD_KEY, this::rebuildChart);
    }

    @Override
    public void onStorageCleared() {
        SwingUtilities.invokeLater(this::rebuildChart);
    }

    @Override
    public void onStoreRefreshed() {
        coordinator.scheduleUpdate(COORD_KEY, this::rebuildChart);
    }

    public void cleanup() {
        storage.removeListener(this);
    }
}
