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
import com.crimsonwall.crimsonjwt.store.JwtStorage;
import com.crimsonwall.crimsonjwt.store.JwtStorageListener;
import java.awt.BorderLayout;
import java.awt.CardLayout;
import java.awt.Component;
import java.awt.FlowLayout;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.ActionEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import javax.swing.BorderFactory;
import javax.swing.DefaultListCellRenderer;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JMenuItem;
import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import javax.swing.JTree;
import javax.swing.SwingUtilities;
import javax.swing.tree.DefaultMutableTreeNode;
import javax.swing.tree.DefaultTreeCellRenderer;
import javax.swing.tree.DefaultTreeModel;
import javax.swing.tree.TreePath;

@SuppressWarnings("serial")
public final class TreeViewPanel extends JPanel implements JwtStorageListener {

    private static final long serialVersionUID = 1L;
    private static final Object COORD_KEY = new Object();

    private static final DateTimeFormatter DATE_FMT =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm").withZone(ZoneId.systemDefault());

    private final JwtStorage storage;
    private final UiUpdateCoordinator coordinator;
    private final JwtFilter filter;
    private final Consumer<JwtRecord> onNavigate;
    private final JComboBox<String> groupByCombo = new JComboBox<>();
    private final JComboBox<String> subGroupByCombo = new JComboBox<>();
    private final JTree tree;
    private final DefaultTreeModel treeModel;
    private final DefaultMutableTreeNode rootNode;
    private final CardLayout treeCards = new CardLayout();
    private final JPanel treeCard = new JPanel(treeCards);
    private final JLabel emptyLabel = UiComponents.emptyState("");
    private String lastFieldSignature = "";
    private final Set<String> expandedGroups = new HashSet<>();
    private boolean initialExpand = true;

    public TreeViewPanel(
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
        subGroupByCombo.addActionListener(e -> scheduleRebuild());
        groupByCombo.setRenderer(new FieldRenderer());
        subGroupByCombo.setRenderer(new FieldRenderer());
        groupByCombo.setToolTipText("Choose a JWT claim or domain to group tokens by");
        subGroupByCombo.setToolTipText("Optional second grouping level");

        controls.add(new JLabel(I18n.t("crimsonjwt.tree.groupBy", "Group by") + ":"));
        controls.add(groupByCombo);
        controls.add(new JLabel(I18n.t("crimsonjwt.tree.subGroupBy", "Sub-group by") + ":"));
        controls.add(subGroupByCombo);

        rootNode = new DefaultMutableTreeNode("JWTs");
        treeModel = new DefaultTreeModel(rootNode);
        tree = new JTree(treeModel);
        tree.setRootVisible(false);
        tree.setShowsRootHandles(true);
        tree.setCellRenderer(new JwtTreeCellRenderer());
        tree.addTreeSelectionListener(
                e -> {
                    TreePath path = e.getNewLeadSelectionPath();
                    if (path == null) return;
                    Object component = path.getLastPathComponent();
                    if (component instanceof DefaultMutableTreeNode node
                            && node.getUserObject() instanceof JwtRecord record
                            && onNavigate != null) {
                        onNavigate.accept(record);
                    }
                });
        tree.addMouseListener(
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
                });

        JPopupMenu popup = new JPopupMenu();
        JMenuItem copyItem = new JMenuItem(I18n.t("crimsonjwt.tree.copyGroup", "Copy JWTs in group"));
        copyItem.addActionListener(this::copyGroupJwt);
        popup.add(copyItem);
        tree.setComponentPopupMenu(popup);

        treeCard.add(new JScrollPane(tree), "tree");
        treeCard.add(emptyLabel, "empty");

        add(controls, BorderLayout.NORTH);
        add(treeCard, BorderLayout.CENTER);

        storage.addListener(this);
        refreshData();
    }

    private void maybePopup(MouseEvent e) {
        if (e.isPopupTrigger()) {
            TreePath path = tree.getPathForLocation(e.getX(), e.getY());
            if (path != null) tree.setSelectionPath(path);
        }
    }

    private void selectRowAt(java.awt.Point p) {
        TreePath path = tree.getPathForLocation(p.x, p.y);
        if (path != null) tree.setSelectionPath(path);
    }

    public void onFilterChanged() {
        coordinator.scheduleUpdate(COORD_KEY, this::rebuildTree);
    }

    private void scheduleRebuild() {
        coordinator.scheduleUpdate(COORD_KEY, this::rebuildTree);
    }

    private void refreshData() {
        String signature = String.join(",", storage.getAllFieldNames());
        if (!signature.equals(lastFieldSignature)) {
            lastFieldSignature = signature;
            refreshFieldOptions();
        }
        rebuildTree();
    }

    private void refreshFieldOptions() {
        Set<String> fields = storage.getAllFieldNames();
        String selectedGroup = (String) groupByCombo.getSelectedItem();
        String selectedSub = (String) subGroupByCombo.getSelectedItem();

        groupByCombo.removeAllItems();
        subGroupByCombo.removeAllItems();
        subGroupByCombo.addItem("(none)");
        for (String f : fields) {
            groupByCombo.addItem(f);
            subGroupByCombo.addItem(f);
        }

        if (selectedGroup != null && fields.contains(selectedGroup)) {
            groupByCombo.setSelectedItem(selectedGroup);
        } else {
            String preferred = null;
            for (String candidate : List.of("preferred_username", "sub", "iss", "email")) {
                if (fields.contains(candidate)) {
                    preferred = candidate;
                    break;
                }
            }
            if (preferred == null && !fields.isEmpty()) {
                preferred = fields.iterator().next();
            }
            if (preferred != null) groupByCombo.setSelectedItem(preferred);
        }
        if (selectedSub != null && "(none)".equals(selectedSub)) {
            subGroupByCombo.setSelectedItem("(none)");
        } else if (selectedSub != null && fields.contains(selectedSub)) {
            subGroupByCombo.setSelectedItem(selectedSub);
        } else {
            subGroupByCombo.setSelectedItem("(none)");
        }
    }

    private void rebuildTree() {
        if (!SwingUtilities.isEventDispatchThread()) {
            SwingUtilities.invokeLater(this::rebuildTree);
            return;
        }
        String groupField = (String) groupByCombo.getSelectedItem();
        String subField = (String) subGroupByCombo.getSelectedItem();
        if ("(none)".equals(subField)) subField = null;

        // capture expanded group labels
        for (int i = 0; i < tree.getRowCount(); i++) {
            TreePath path = tree.getPathForRow(i);
            if (path.getPathCount() == 2 && tree.isExpanded(path)) {
                expandedGroups.add(path.getLastPathComponent().toString());
            }
        }

        rootNode.removeAllChildren();
        if (groupField == null) {
            treeModel.reload();
            updateEmptyState();
            return;
        }

        Map<String, List<JwtRecord>> grouped = new LinkedHashMap<>();
        for (JwtRecord r : storage.getAllSnapshot()) {
            if (!filter.matches(r)) continue;
            if ("TLD".equalsIgnoreCase(groupField)
                    || "DOMAIN".equalsIgnoreCase(groupField)
                    || "DOMAINS".equalsIgnoreCase(groupField)
                    || "REGISTRABLEDOMAIN".equalsIgnoreCase(groupField)) {
                if (r.getTlds().isEmpty()) {
                    grouped.computeIfAbsent("[not present]", k -> new java.util.ArrayList<>()).add(r);
                } else {
                    for (String d : r.getTlds()) {
                        grouped.computeIfAbsent(d, k -> new java.util.ArrayList<>()).add(r);
                    }
                }
            } else {
                String val = r.getField(groupField);
                grouped.computeIfAbsent(val != null ? val : "[not present]", k -> new java.util.ArrayList<>())
                        .add(r);
            }
        }
        List<Map.Entry<String, List<JwtRecord>>> sortedGroups = new java.util.ArrayList<>(grouped.entrySet());
        sortedGroups.sort(
                (a, b) -> {
                    int cmp = Integer.compare(b.getValue().size(), a.getValue().size());
                    return cmp != 0 ? cmp : a.getKey().compareToIgnoreCase(b.getKey());
                });

        for (Map.Entry<String, List<JwtRecord>> entry : sortedGroups) {
            String groupLabel = formatGroupValue(groupField, entry.getKey());
            String groupText = groupLabel + " (" + entry.getValue().size() + ")";
            DefaultMutableTreeNode groupNode = new DefaultMutableTreeNode(groupText);
            if (subField != null) {
                Map<String, List<JwtRecord>> subGrouped = subGroup(entry.getValue(), subField);
                for (Map.Entry<String, List<JwtRecord>> subEntry : subGrouped.entrySet()) {
                    String subLabel = formatGroupValue(subField, subEntry.getKey());
                    DefaultMutableTreeNode subNode =
                            new DefaultMutableTreeNode(subLabel + " (" + subEntry.getValue().size() + ")");
                    for (JwtRecord r : subEntry.getValue()) {
                        subNode.add(new DefaultMutableTreeNode(r));
                    }
                    groupNode.add(subNode);
                }
            } else {
                for (JwtRecord r : entry.getValue()) {
                    groupNode.add(new DefaultMutableTreeNode(r));
                }
            }
            rootNode.add(groupNode);
        }
        treeModel.reload();
        for (int i = 0; i < tree.getRowCount(); i++) {
            TreePath path = tree.getPathForRow(i);
            if (path.getPathCount() == 2) {
                String label = path.getLastPathComponent().toString();
                if (initialExpand || expandedGroups.contains(label)) {
                    tree.expandRow(i);
                    expandedGroups.add(label);
                }
            }
        }
        initialExpand = false;
        updateEmptyState();
    }

    private void updateEmptyState() {
        if (rootNode.getChildCount() == 0) {
            emptyLabel.setText(
                    "<html><center>"
                            + (storage.size() == 0
                                    ? "<b>No JWTs captured yet.</b><br>Browse through the ZAP proxy or use 'Decode JWT'."
                                    : "<b>No tokens match the current filters.</b><br>Reset the filters to populate the tree.")
                            + "</center></html>");
            treeCards.show(treeCard, "empty");
        } else {
            treeCards.show(treeCard, "tree");
        }
    }

    private static String fieldDisplay(String key) {
        if (key == null) return "";
        if ("(none)".equals(key)) return "(none)";
        return switch (key) {
            case "sub" -> "Subject (sub)";
            case "iss" -> "Issuer (iss)";
            case "aud" -> "Audience (aud)";
            case "alg" -> "Algorithm (alg)";
            case "email" -> "Email";
            case "preferred_username" -> "Preferred username";
            case "username" -> "Username";
            case "name" -> "Name";
            case "roles" -> "Roles";
            case "scope" -> "Scope";
            case "azp" -> "Authorized party (azp)";
            case "jti" -> "JWT ID (jti)";
            case "Domains" -> "Domains";
            default -> key;
        };
    }

    private final class FieldRenderer extends DefaultListCellRenderer {
        private static final long serialVersionUID = 1L;

        @Override
        public Component getListCellRendererComponent(
                JList<?> list, Object value, int index, boolean isSelected, boolean cellHasFocus) {
            super.getListCellRendererComponent(list, value, index, isSelected, cellHasFocus);
            setText(fieldDisplay(value == null ? null : value.toString()));
            return this;
        }
    }

    private Map<String, List<JwtRecord>> subGroup(List<JwtRecord> records, String field) {
        Map<String, List<JwtRecord>> map = new LinkedHashMap<>();
        for (JwtRecord r : records) {
            String val = r.getField(field);
            map.computeIfAbsent(val != null ? val : "[not present]", k -> new java.util.ArrayList<>())
                    .add(r);
        }
        return map;
    }

    private String formatGroupValue(String field, String value) {
        if ("iat".equals(field)
                || "exp".equals(field)
                || "nbf".equals(field)
                || "auth_time".equals(field)) {
            try {
                long epoch = Long.parseLong(value);
                if (epoch > 1_000_000_000L && epoch < 10_000_000_000L) {
                    return DATE_FMT.format(Instant.ofEpochSecond(epoch));
                }
            } catch (NumberFormatException ignored) {
            }
        }
        return value;
    }

    private void copyGroupJwt(ActionEvent e) {
        TreePath[] paths = tree.getSelectionPaths();
        if (paths == null || paths.length == 0) return;
        StringBuilder sb = new StringBuilder();
        for (TreePath path : paths) {
            collectJwtTokens((DefaultMutableTreeNode) path.getLastPathComponent(), sb);
        }
        String text = sb.toString().trim();
        if (!text.isEmpty()) {
            Toolkit.getDefaultToolkit()
                    .getSystemClipboard()
                    .setContents(new StringSelection(text), null);
        }
    }

    private void collectJwtTokens(DefaultMutableTreeNode node, StringBuilder sb) {
        Object userObj = node.getUserObject();
        if (userObj instanceof JwtRecord record) {
            sb.append(record.getRawToken()).append("\n");
        }
        for (int i = 0; i < node.getChildCount(); i++) {
            collectJwtTokens((DefaultMutableTreeNode) node.getChildAt(i), sb);
        }
    }

    @Override
    public void onJwtAdded(JwtRecord record) {
        coordinator.scheduleUpdate(COORD_KEY, this::refreshData);
    }

    @Override
    public void onJwtUpdated(JwtRecord record) {
        coordinator.scheduleUpdate(COORD_KEY, this::rebuildTree);
    }

    @Override
    public void onJwtRemoved(JwtRecord record) {
        coordinator.scheduleUpdate(COORD_KEY, this::refreshData);
    }

    @Override
    public void onStorageCleared() {
        SwingUtilities.invokeLater(this::refreshData);
    }

    @Override
    public void onStoreRefreshed() {
        coordinator.scheduleUpdate(COORD_KEY, this::refreshData);
    }

    public void cleanup() {
        storage.removeListener(this);
    }

    private static final class JwtTreeCellRenderer extends DefaultTreeCellRenderer {
        private static final long serialVersionUID = 1L;

        @Override
        public Component getTreeCellRendererComponent(
                JTree tree,
                Object value,
                boolean sel,
                boolean expanded,
                boolean leaf,
                int row,
                boolean hasFocus) {
            super.getTreeCellRendererComponent(
                    tree, value, sel, expanded, leaf, row, hasFocus);
            if (!sel && value instanceof DefaultMutableTreeNode node
                    && node.getUserObject() instanceof JwtRecord record) {
                Severity worst = record.getWorstSeverityOrNull();
                if (worst != null && worst != Severity.INFO) {
                    setForeground(ThemeColors.getSeverityColor(worst));
                } else {
                    setForeground(ThemeColors.getTextForeground());
                }
                setToolTipText(
                        record.getLabel()
                                + " — "
                                + (worst == null ? "No findings" : worst.getDisplayName()));
            } else {
                setToolTipText(null);
            }
            return this;
        }
    }
}
