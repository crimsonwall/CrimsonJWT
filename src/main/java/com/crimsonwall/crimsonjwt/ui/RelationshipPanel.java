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
import edu.uci.ics.jung.algorithms.layout.Layout;
import edu.uci.ics.jung.algorithms.layout.StaticLayout;
import edu.uci.ics.jung.graph.SparseMultigraph;
import edu.uci.ics.jung.visualization.VisualizationViewer;
import edu.uci.ics.jung.visualization.control.DefaultModalGraphMouse;
import edu.uci.ics.jung.visualization.control.ModalGraphMouse;
import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Color;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Paint;
import java.awt.Shape;
import java.awt.event.ItemEvent;
import java.awt.event.ItemListener;
import java.awt.geom.Ellipse2D;
import java.awt.geom.Path2D;
import java.awt.geom.Rectangle2D;
import java.awt.geom.RoundRectangle2D;
import java.util.Collection;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.SwingUtilities;

@SuppressWarnings("serial")
public final class RelationshipPanel extends JPanel implements JwtStorageListener {

    private static final long serialVersionUID = 1L;
    private static final Object COORD_KEY = new Object();
    private static final int MAX_TOKENS = 150;

    private enum NodeType {
        JWT(new Ellipse2D.Float(-8, -8, 16, 16), 0),
        ISSUER(new Rectangle2D.Float(-8, -8, 16, 16), 1),
        SUBJECT(new RoundRectangle2D.Float(-9, -8, 18, 16, 6, 6), 2),
        DOMAIN(createHexagon(), 3),
        AUDIENCE(new RoundRectangle2D.Float(-8, -8, 16, 16, 4, 4), 4),
        ALGORITHM(createTriangle(), 5);

        final Shape shape;
        final int paletteIndex;

        NodeType(Shape shape, int paletteIndex) {
            this.shape = shape;
            this.paletteIndex = paletteIndex;
        }
    }

    private static Shape createHexagon() {
        Path2D.Double p = new Path2D.Double();
        for (int i = 0; i < 6; i++) {
            double angle = Math.PI / 3 * i - Math.PI / 6;
            double x = 10 * Math.cos(angle);
            double y = 10 * Math.sin(angle);
            if (i == 0) p.moveTo(x, y);
            else p.lineTo(x, y);
        }
        p.closePath();
        return p;
    }

    private static Shape createTriangle() {
        Path2D.Double p = new Path2D.Double();
        p.moveTo(0, -10);
        p.lineTo(9, 8);
        p.lineTo(-9, 8);
        p.closePath();
        return p;
    }

    private final JwtStorage storage;
    private final UiUpdateCoordinator coordinator;
    private final JwtFilter filter;
    private final Consumer<JwtRecord> onNavigate;
    private final JCheckBox showIssuers = new JCheckBox("Issuers", true);
    private final JCheckBox showSubjects = new JCheckBox("Subjects", true);
    private final JCheckBox showTlds = new JCheckBox("Domains", true);
    private final JCheckBox showAudiences = new JCheckBox("Audiences", false);
    private final JCheckBox showAlgorithms = new JCheckBox("Algorithms", false);
    private final JLabel statusLabel = new JLabel();
    private final JPanel legendPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 8, 2));
    private final JPanel graphContainer = new JPanel(new BorderLayout());
    private final CardLayout graphCards = new CardLayout();
    private final JPanel graphCard = new JPanel(graphCards);
    private final JLabel emptyLabel = UiComponents.emptyState("");

    private VisualizationViewer<String, String> viewer;
    private DefaultModalGraphMouse<String, String> graphMouse;
    private final Map<String, java.awt.geom.Point2D> savedPositions = new java.util.HashMap<>();

    public RelationshipPanel(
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
        showIssuers.setToolTipText("Connect tokens to their issuer (iss) nodes");
        showSubjects.setToolTipText("Connect tokens to their subject (sub) nodes");
        showTlds.setToolTipText("Connect tokens to the domains where they were seen");
        showAudiences.setToolTipText("Connect tokens to their audience (aud) claim");
        showAlgorithms.setToolTipText("Connect tokens to their signature/encryption algorithm");
        controls.add(showIssuers);
        controls.add(showSubjects);
        controls.add(showTlds);
        controls.add(showAudiences);
        controls.add(showAlgorithms);
        controls.add(new JLabel("Mouse:"));
        graphMouse = new DefaultModalGraphMouse<>();
        JComboBox<ModalGraphMouse.Mode> modeCombo = graphMouse.getModeComboBox();
        modeCombo.setToolTipText(
                "Picking: click/drag nodes to select a token. Transforming: pan and zoom the graph.");
        controls.add(modeCombo);
        JButton resetView = new JButton(I18n.t("crimsonjwt.graph.resetView", "Reset view"));
        resetView.setToolTipText("Restore the default zoom and pan");
        resetView.addActionListener(
                e -> {
                    if (viewer != null) {
                        viewer.getRenderContext().getMultiLayerTransformer().setToIdentity();
                        viewer.repaint();
                    }
                });
        controls.add(resetView);
        controls.add(statusLabel);

        ItemListener il = e -> scheduleRebuild();
        showIssuers.addItemListener(il);
        showSubjects.addItemListener(il);
        showTlds.addItemListener(il);
        showAudiences.addItemListener(il);
        showAlgorithms.addItemListener(il);

        graphCard.add(graphContainer, "graph");
        graphCard.add(emptyLabel, "empty");
        add(controls, BorderLayout.NORTH);
        add(graphCard, BorderLayout.CENTER);
        legendPanel.setBorder(BorderFactory.createEmptyBorder(2, 6, 2, 6));
        add(legendPanel, BorderLayout.SOUTH);

        buildLegend();
        storage.addListener(this);
        buildGraph();
    }

    public void onFilterChanged() {
        coordinator.scheduleUpdate(COORD_KEY, this::buildGraph);
    }

    private void scheduleRebuild() {
        coordinator.scheduleUpdate(COORD_KEY, this::buildGraph);
    }

    private void buildLegend() {
        legendPanel.removeAll();
        Color[] palette = ThemeColors.getChartPalette();
        for (NodeType type : NodeType.values()) {
            String name =
                    switch (type) {
                        case JWT -> "JWT";
                        case ISSUER -> "Issuer";
                        case SUBJECT -> "Subject";
                        case DOMAIN -> "Domain";
                        case AUDIENCE -> "Audience";
                        case ALGORITHM -> "Algorithm";
                    };
            JLabel label = new JLabel(name);
            label.setIcon(new ShapeIcon(type.shape, palette[type.paletteIndex % palette.length], 14));
            legendPanel.add(label);
        }
        legendPanel.revalidate();
        legendPanel.repaint();
    }

    private void buildGraph() {
        if (!SwingUtilities.isEventDispatchThread()) {
            SwingUtilities.invokeLater(this::buildGraph);
            return;
        }
        SparseMultigraph<String, String> graph = new SparseMultigraph<>();
        Set<String> vertices = new HashSet<>();
        int tokenCount = 0;
        int totalMatched = 0;

        for (JwtRecord r : storage.getAllSnapshot()) {
            if (!filter.matches(r)) continue;
            totalMatched++;
            if (tokenCount >= MAX_TOKENS) continue;

            String jwtVertex = "JWT:" + r.getTokenHash();
            if (vertices.add(jwtVertex)) {
                graph.addVertex(jwtVertex);
            }
            tokenCount++;

            if (showIssuers.isSelected()) {
                String iss = r.getIssuer();
                if (iss != null) {
                    addEdge(graph, vertices, jwtVertex, "ISS:" + iss, "ISS");
                }
            }
            if (showSubjects.isSelected()) {
                String sub = r.getSubject();
                if (sub != null) {
                    addEdge(graph, vertices, jwtVertex, "SUB:" + sub, "SUB");
                }
            }
            if (showTlds.isSelected()) {
                for (String domain : r.getTlds()) {
                    addEdge(graph, vertices, jwtVertex, "DOM:" + domain, "DOM");
                }
            }
            if (showAudiences.isSelected()) {
                String aud = r.getPayloadField("aud");
                if (aud != null) {
                    addEdge(graph, vertices, jwtVertex, "AUD:" + aud, "AUD");
                }
            }
            if (showAlgorithms.isSelected()) {
                String alg = r.getAlgorithm();
                if (alg != null) {
                    addEdge(graph, vertices, jwtVertex, "ALG:" + alg, "ALG");
                }
            }
        }

        if (totalMatched == 0) {
            statusLabel.setText(
                    storage.size() == 0
                            ? I18n.t("crimsonjwt.empty.noTokens", "No tokens captured yet")
                            : I18n.t("crimsonjwt.empty.noMatches", "No tokens match current filters"));
            emptyLabel.setText(
                    "<html><center>"
                            + (storage.size() == 0
                                    ? "<b>No JWTs captured yet.</b><br>Browse through the ZAP proxy or use 'Decode JWT' to build the graph."
                                    : "<b>No tokens match the current filters.</b><br>Reset the filters to show relationships.")
                            + "</center></html>");
            if (viewer != null) {
                graphContainer.remove(viewer);
                viewer = null;
            }
            graphCard.revalidate();
            graphCards.show(graphCard, "empty");
            buildLegend();
            return;
        }
        if (totalMatched > MAX_TOKENS) {
            statusLabel.setText(
                    "Showing first " + MAX_TOKENS + " of " + totalMatched + " tokens");
        } else {
            statusLabel.setText(totalMatched + " token" + (totalMatched == 1 ? "" : "s"));
        }
        graphCards.show(graphCard, "graph");

        savedPositions.keySet().retainAll(graph.getVertices());
        Layout<String, String> layout =
                new StaticLayout<>(
                        graph,
                        vertex -> savedPositions.computeIfAbsent(vertex, this::initialPosition),
                        new Dimension(800, 600));

        if (viewer != null) {
            graphContainer.remove(viewer);
        }
        viewer = new VisualizationViewer<>(layout);
        viewer.setPreferredSize(new Dimension(800, 600));
        viewer.setBackground(ThemeColors.getPlotBackground());

        viewer.getRenderContext()
                .setVertexFillPaintTransformer(
                        v -> {
                            NodeType type = getNodeType(v);
                            Color[] palette = ThemeColors.getChartPalette();
                            return type != null
                                    ? palette[type.paletteIndex % palette.length]
                                    : Color.GRAY;
                        });
        viewer.getRenderContext()
                .setVertexDrawPaintTransformer(
                        v ->
                                viewer.getPickedVertexState().isPicked(v)
                                        ? ThemeColors.getLabelForeground()
                                        : ThemeColors.getBorderColor());
        viewer.getRenderContext()
                .setVertexStrokeTransformer(
                        v ->
                                viewer.getPickedVertexState().isPicked(v)
                                        ? new java.awt.BasicStroke(2.6f)
                                        : new java.awt.BasicStroke(1f));
        viewer.getRenderContext()
                .setVertexShapeTransformer(
                        v -> {
                            NodeType type = getNodeType(v);
                            return type != null ? type.shape : new Ellipse2D.Float(-6, -6, 12, 12);
                        });
        viewer.getRenderContext()
                .setVertexLabelTransformer(
                        v -> {
                            int colon = v.indexOf(':');
                            String value = colon >= 0 ? v.substring(colon + 1) : v;
                            if (v.startsWith("JWT:") && value.length() > 8) {
                                return value.substring(0, 8);
                            }
                            return value.length() > 28 ? value.substring(0, 26) + ".." : value;
                        });
        viewer.getRenderContext().setEdgeLabelTransformer(e -> null);
        viewer.setVertexToolTipTransformer(
                v -> {
                    int colon = v.indexOf(':');
                    return colon >= 0 ? v.substring(colon + 1) : v;
                });
        viewer.setGraphMouse(graphMouse);
        graphMouse.setMode(ModalGraphMouse.Mode.PICKING);

        viewer.getPickedVertexState()
                .addItemListener(
                        e -> {
                            if (e.getStateChange() == ItemEvent.SELECTED
                                    && e.getItem() instanceof String vertex
                                    && vertex.startsWith("JWT:")) {
                                String hash = vertex.substring(4);
                                JwtRecord record = storage.get(hash);
                                if (record != null && onNavigate != null) {
                                    onNavigate.accept(record);
                                }
                            }
                        });

        graphContainer.add(viewer, BorderLayout.CENTER);
        graphContainer.revalidate();
        graphContainer.repaint();
        buildLegend();
    }

    private java.awt.geom.Point2D initialPosition(String vertex) {
        int hash = vertex.hashCode();
        double angle = ((hash & 0xFFFF) / 65536.0) * Math.PI * 2.0;
        double radius = 140.0 + ((Math.abs(hash) % 170));
        return new java.awt.geom.Point2D.Double(
                400.0 + Math.cos(angle) * radius, 300.0 + Math.sin(angle) * radius);
    }

    private void addEdge(
            SparseMultigraph<String, String> graph,
            Set<String> vertices,
            String jwtVertex,
            String attributeVertex,
            String type) {
        if (vertices.add(attributeVertex)) {
            graph.addVertex(attributeVertex);
        }
        String edgeId = jwtVertex + "->" + attributeVertex + ":" + type;
        if (graph.findEdge(jwtVertex, attributeVertex) == null) {
            graph.addEdge(edgeId, jwtVertex, attributeVertex);
        }
    }

    private NodeType getNodeType(String vertex) {
        if (vertex.startsWith("JWT:")) return NodeType.JWT;
        if (vertex.startsWith("ISS:")) return NodeType.ISSUER;
        if (vertex.startsWith("SUB:")) return NodeType.SUBJECT;
        if (vertex.startsWith("DOM:")) return NodeType.DOMAIN;
        if (vertex.startsWith("AUD:")) return NodeType.AUDIENCE;
        if (vertex.startsWith("ALG:")) return NodeType.ALGORITHM;
        return null;
    }

    @Override
    public void onJwtAdded(JwtRecord record) {
        coordinator.scheduleUpdate(COORD_KEY, this::buildGraph);
    }

    @Override
    public void onJwtUpdated(JwtRecord record) {
        coordinator.scheduleUpdate(COORD_KEY, this::buildGraph);
    }

    @Override
    public void onJwtRemoved(JwtRecord record) {
        coordinator.scheduleUpdate(COORD_KEY, this::buildGraph);
    }

    @Override
    public void onStorageCleared() {
        SwingUtilities.invokeLater(this::buildGraph);
    }

    @Override
    public void onStoreRefreshed() {
        coordinator.scheduleUpdate(COORD_KEY, this::buildGraph);
    }

    public void cleanup() {
        storage.removeListener(this);
    }

    /** Paints a small node shape with the node colour for the legend. */
    private static final class ShapeIcon implements javax.swing.Icon {
        private final Shape shape;
        private final Color color;
        private final int size;

        ShapeIcon(Shape shape, Color color, int size) {
            this.shape = shape;
            this.color = color;
            this.size = size;
        }

        @Override
        public void paintIcon(java.awt.Component c, java.awt.Graphics g, int x, int y) {
            java.awt.Graphics2D g2 = (java.awt.Graphics2D) g.create();
            g2.translate(x + size / 2.0, y + size / 2.0);
            g2.setRenderingHint(
                    java.awt.RenderingHints.KEY_ANTIALIASING,
                    java.awt.RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setColor(color);
            g2.fill(shape);
            g2.dispose();
        }

        @Override
        public int getIconWidth() {
            return size;
        }

        @Override
        public int getIconHeight() {
            return size;
        }
    }
}
