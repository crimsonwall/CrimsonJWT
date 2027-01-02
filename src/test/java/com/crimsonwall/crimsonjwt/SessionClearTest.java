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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.crimsonwall.crimsonjwt.jwt.JwtRecord;
import java.lang.reflect.Field;
import java.nio.file.Path;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.parosproxy.paros.Constant;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.model.Session;
import org.parosproxy.paros.model.SiteMap;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

/** With "clear on session change" on, a save keeps the tokens and an open removes them. */
class SessionClearTest {

    private final Session session = mock(Session.class);
    private final ExtensionCrimsonJwt extension = new ExtensionCrimsonJwt();

    /** ZAP builds a new Sites tree at each open. */
    private void newTree() {
        SiteMap tree = mock(SiteMap.class);
        when(session.getSiteTree()).thenReturn(tree);
    }

    private void change(boolean open) {
        extension.sessionAboutToChange(null);
        if (open) {
            newTree();
        }
        extension.sessionChanged(session);
    }

    private void addToken() {
        extension
                .getStorage()
                .addOrUpdate(
                        new JwtRecord(
                                "crimson-token",
                                "CW-token",
                                Map.of(),
                                Map.of(),
                                "",
                                1L,
                                "crimsonwall.com",
                                "test"));
    }

    @Test
    void aSaveKeepsTheTokensAndAnOpenRemovesThem(@TempDir Path home) throws Exception {
        String previous = Constant.getZapHome();
        // Model.setSingletonForTesting does not accept null, so set the field.
        Field field = Model.class.getDeclaredField("model");
        field.setAccessible(true);
        Object modelBefore = field.get(null);
        Constant.setZapHome(home.toString());
        Model model = mock(Model.class);
        when(model.getSession()).thenReturn(session);
        field.set(null, model);
        try {
            when(session.getSessionId()).thenReturn(5L);
            newTree();
            extension.getParam().load(new ZapXmlConfiguration());
            extension.getParam().setClearOnSessionChange(true);
            // ZAP reports the first session at the start.
            change(true);
            addToken();

            // "Save as" and "Persist session": the same data.
            change(false);
            assertEquals(1, extension.getStorage().size(), "A save removed the tokens");

            // Another session, also with the same ID.
            change(true);
            assertEquals(0, extension.getStorage().size(), "An open kept the tokens");
        } finally {
            extension.getStorage().shutdown();
            field.set(null, modelBefore);
            // There is no home before the first test that sets one.
            if (previous != null) {
                Constant.setZapHome(previous);
            }
        }
    }
}
