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
package com.crimsonwall.crimsonjwt;

import static org.junit.jupiter.api.Assertions.*;

import com.crimsonwall.crimsonjwt.jwt.JwtRecord;
import com.crimsonwall.crimsonjwt.store.JwtStorage;
import com.crimsonwall.crimsonjwt.config.CrimsonJwtParam;
import com.crimsonwall.crimsonjwt.ui.DashboardPanel;
import com.crimsonwall.crimsonjwt.ui.FindingsPanel;
import com.crimsonwall.crimsonjwt.ui.JwtDetailPanel;
import com.crimsonwall.crimsonjwt.ui.JwtFilter;
import com.crimsonwall.crimsonjwt.ui.RelationshipPanel;
import com.crimsonwall.crimsonjwt.ui.TimelinePanel;
import com.crimsonwall.crimsonjwt.ui.TreeViewPanel;
import com.crimsonwall.crimsonjwt.ui.UiUpdateCoordinator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import javax.swing.SwingUtilities;
import org.junit.jupiter.api.Test;

class CrimsonJwtUiSmokeTest {

    @Test
    void panelsConstructAndRenderSampleTokenHeadlessly() throws Exception {
        System.setProperty("java.awt.headless", "true");
        JwtStorage storage = new JwtStorage(new CrimsonJwtParam());
        UiUpdateCoordinator coordinator = new UiUpdateCoordinator();
        JwtFilter filter = new JwtFilter();
        long now = System.currentTimeMillis() / 1000L;
        Map<String, Object> header = new LinkedHashMap<>();
        header.put("alg", "none");
        header.put("typ", "JWT");
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("sub", "alice");
        payload.put("iat", now);
        payload.put("exp", now + 3600);
        payload.put("roles", List.of("admin"));
        JwtRecord record =
                new JwtRecord(
                        "0123456789abcdef",
                        "eyJhbGciOiJub25lIn0.eyJzdWIiOiJhbGljZSJ9.",
                        header,
                        payload,
                        "",
                        System.currentTimeMillis(),
                        "example.com",
                        "authorization-header");
        storage.addOrUpdate(record);
        try {
            JwtDetailPanel detail = new JwtDetailPanel(storage);
            SwingUtilities.invokeAndWait(() -> detail.displayJwt(record));
            SwingUtilities.invokeAndWait(
                    () -> {
                        DashboardPanel dashboard =
                                new DashboardPanel(storage, coordinator, filter, r -> {});
                        FindingsPanel findings =
                                new FindingsPanel(storage, coordinator, filter, r -> {});
                        TreeViewPanel tree =
                                new TreeViewPanel(storage, coordinator, filter, r -> {});
                        TimelinePanel timeline =
                                new TimelinePanel(storage, coordinator, filter, r -> {});
                        assertNotNull(dashboard);
                        assertNotNull(findings);
                        assertNotNull(tree);
                        assertNotNull(timeline);
                        dashboard.cleanup();
                        findings.cleanup();
                        tree.cleanup();
                        timeline.cleanup();
                        if (!java.awt.GraphicsEnvironment.isHeadless()) {
                            RelationshipPanel graph =
                                    new RelationshipPanel(storage, coordinator, filter, r -> {});
                            assertNotNull(graph);
                            graph.cleanup();
                        }
                    });
            detail.cleanup();
        } finally {
            coordinator.stop();
            storage.shutdown();
        }
    }
}
