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
package com.crimsonwall.crimsonjwt.store;

import static org.junit.jupiter.api.Assertions.assertEquals;

import com.crimsonwall.crimsonjwt.config.CrimsonJwtParam;
import com.crimsonwall.crimsonjwt.jwt.JwtRecord;
import java.nio.file.Path;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import org.json.JSONString;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

/** Checks that the automatic save keeps a token that arrives during a write. */
class JwtStorageSaveTest {

    private static JwtRecord record(String name, Object claim) {
        return new JwtRecord(
                name, "CW-" + name, Map.of(), Map.of("claim", claim), "", 1L,
                "crimsonwall.com", "test");
    }

    @Test
    void tokenThatArrivesDuringAWriteIsSavedLater(@TempDir Path home) throws Exception {
        String previous = Constant.getZapHome();
        Constant.setZapHome(home.toString());
        CrimsonJwtParam param = new CrimsonJwtParam();
        param.load(new ZapXmlConfiguration());
        param.setPersist(true);
        JwtStorage storage = new JwtStorage(param);
        JwtStorage reader = new JwtStorage(param);
        try {
            AtomicBoolean added = new AtomicBoolean();
            // The save reads this claim during the write. Then a new token arrives.
            JSONString claim =
                    () -> {
                        if (added.compareAndSet(false, true)) {
                            storage.addOrUpdate(record("crimson-late", "CW-b"));
                        }
                        return "\"CW-a\"";
                    };
            storage.addOrUpdate(record("crimson-first", claim));
            storage.save();
            storage.autoSave();
            reader.load();
            assertEquals(2, reader.size());
        } finally {
            reader.shutdown();
            storage.shutdown();
            // There is no home before the first test that sets one.
            if (previous != null) {
                Constant.setZapHome(previous);
            }
        }
    }
}
