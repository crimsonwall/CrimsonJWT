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
package com.crimsonwall.crimsonjwt.analysis;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashMap;
import java.util.Map;
import java.util.zip.GZIPOutputStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.parosproxy.paros.network.HttpMalformedHeaderException;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpSender;
import org.zaproxy.zap.network.HttpRequestConfig;
import org.zaproxy.zap.network.HttpSenderContext;
import org.zaproxy.zap.network.HttpSenderImpl;
import org.zaproxy.zap.users.User;

/** Checks how the fetcher sends the request. A fake sender records the settings. */
class JwksFetcherSendTest {

    // Records each setting that the fetcher gives to ZAP.
    private static final class FakeContext implements HttpSenderContext {
        private final Map<String, Object> settings = new HashMap<>();

        @Override
        public void setUseGlobalState(boolean value) {
            settings.put("globalState", value);
        }

        @Override
        public void setUseCookies(boolean value) {
            settings.put("cookies", value);
        }

        @Override
        public void setFollowRedirects(boolean value) {}

        @Override
        public void setMaxRedirects(int value) {}

        @Override
        public void setMaxRetriesOnIoError(int value) {}

        @Override
        public void setRemoveUserDefinedAuthHeaders(boolean value) {
            settings.put("removeAuth", value);
        }

        @Override
        public void setUser(User user) {}

        @Override
        public User getUser(HttpMessage msg) {
            return null;
        }
    }

    private static final class FakeSender implements HttpSenderImpl<FakeContext> {
        private final FakeContext context = new FakeContext();
        private HttpRequestConfig config;

        @Override
        public boolean isGlobalStateEnabled() {
            return true;
        }

        @Override
        public void addListener(org.zaproxy.zap.network.HttpSenderListener listener) {}

        @Override
        public void removeListener(org.zaproxy.zap.network.HttpSenderListener listener) {}

        @Override
        public FakeContext createContext(HttpSender parent, int initiator) {
            return context;
        }

        @Override
        public FakeContext getContext(HttpSender parent) {
            return context;
        }

        @Override
        public void sendAndReceive(
                FakeContext ctx, HttpRequestConfig cfg, HttpMessage msg, Path file)
                throws IOException {
            answer(cfg, msg, file);
        }

        @Override
        public void sendAndReceive(
                HttpSender parent, HttpRequestConfig cfg, HttpMessage msg, Path file)
                throws IOException {
            answer(cfg, msg, file);
        }

        private void answer(HttpRequestConfig cfg, HttpMessage msg, Path file) throws IOException {
            config = cfg;
            try {
                msg.setResponseHeader("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n");
            } catch (HttpMalformedHeaderException e) {
                throw new IOException(e);
            }
            Files.writeString(file, "{\"keys\":[]}");
        }
    }

    @Test
    void theFetchSendsNoCredentials() throws Exception {
        FakeSender fake = new FakeSender();
        HttpSender.setImpl(fake);
        // This documentation address needs no name lookup.
        assertEquals("{\"keys\":[]}", JwksFetcher.get("http://203.0.113.10/CW-jwks"));
        assertEquals(true, fake.context.settings.get("removeAuth"));
        assertEquals(false, fake.context.settings.get("cookies"));
        assertEquals(false, fake.context.settings.get("globalState"));
        assertFalse(fake.config.isNotifyListeners());
        assertFalse(fake.config.isFollowRedirects());
    }

    @Test
    void theReadStopsAtTheSizeLimit(@TempDir Path dir) throws Exception {
        Path plain = dir.resolve("CW-plain");
        Files.write(plain, new byte[2 * 1024 * 1024]);
        assertThrows(IOException.class, () -> JwksFetcher.readLimited(plain, null));
        // A small compressed body can hold a very large document.
        Path packed = dir.resolve("CW-packed");
        try (OutputStream out = new GZIPOutputStream(Files.newOutputStream(packed))) {
            out.write(new byte[8 * 1024 * 1024]);
        }
        assertTrue(Files.size(packed) < 100_000);
        assertThrows(IOException.class, () -> JwksFetcher.readLimited(packed, "gzip"));
    }
}
