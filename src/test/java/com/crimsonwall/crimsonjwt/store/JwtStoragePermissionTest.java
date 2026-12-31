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
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import com.crimsonwall.crimsonjwt.config.CrimsonJwtParam;
import java.nio.file.FileSystems;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

/** Checks the access rights of an old token store. */
class JwtStoragePermissionTest {

    @Test
    void loadLimitsAccessWhenPersistenceIsOff(@TempDir Path home) throws Exception {
        assumeTrue(FileSystems.getDefault().supportedFileAttributeViews().contains("posix"));
        Path file = Files.createDirectory(home.resolve("crimsonjwt")).resolve("jwt-store.xml");
        Files.writeString(file, "<config/>");
        Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-r--r--"));
        String previous = Constant.getZapHome();
        Constant.setZapHome(home.toString());
        CrimsonJwtParam param = new CrimsonJwtParam();
        param.load(new ZapXmlConfiguration());
        param.setPersist(false);
        JwtStorage storage = new JwtStorage(param);
        try {
            storage.load();
        } finally {
            Constant.setZapHome(previous);
        }
        assertEquals(
                "rw-------",
                PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
    }
}
