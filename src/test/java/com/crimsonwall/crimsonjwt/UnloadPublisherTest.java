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

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonjwt.config.CrimsonJwtParam;
import com.crimsonwall.crimsonjwt.jwt.JwtRecord;
import com.crimsonwall.crimsonjwt.proxy.ProxyListener;
import com.crimsonwall.crimsonjwt.store.JwtStorage;
import com.crimsonwall.crimsonjwt.store.JwtStorageListener;
import java.lang.reflect.Field;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.zaproxy.zap.ZAP;
import org.zaproxy.zap.eventBus.EventPublisher;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

/** Checks that an unload leaves no event publisher on the ZAP event bus. */
class UnloadPublisherTest {

    private static String part(String json) {
        return Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(json.getBytes(StandardCharsets.UTF_8));
    }

    private static void set(Object target, String name, Object value) throws Exception {
        Field field = target.getClass().getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }

    // Do not end on an interrupt. Then the worker is still busy after the wait ends.
    private static void await(CountDownLatch latch) {
        boolean interrupted = false;
        while (true) {
            try {
                latch.await(10, TimeUnit.SECONDS);
                break;
            } catch (InterruptedException e) {
                interrupted = true;
            }
        }
        if (interrupted) {
            Thread.currentThread().interrupt();
        }
    }

    @Test
    void workerThatStillRunsRegistersNoPublisher() throws Exception {
        CrimsonJwtParam param = new CrimsonJwtParam();
        param.load(new ZapXmlConfiguration());
        param.setPersist(false);
        param.setOnlyInScope(false);
        param.setAlertsEnabled(false);
        JwtStorage storage = new JwtStorage(param);
        CountDownLatch entered = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        CountDownLatch done = new CountDownLatch(1);
        Thread[] worker = new Thread[1];
        // The worker calls this before it publishes the result.
        storage.addListener(
                new JwtStorageListener() {
                    @Override
                    public void onJwtAdded(JwtRecord record) {
                        worker[0] = Thread.currentThread();
                        entered.countDown();
                        await(release);
                        done.countDown();
                    }

                    @Override
                    public void onJwtUpdated(JwtRecord record) {}

                    @Override
                    public void onJwtRemoved(JwtRecord record) {}

                    @Override
                    public void onStorageCleared() {}

                    @Override
                    public void onStoreRefreshed() {}
                });
        ProxyListener listener = new ProxyListener(storage, param);
        ExtensionCrimsonJwt extension = new ExtensionCrimsonJwt();
        set(extension, "param", param);
        set(extension, "storage", storage);
        set(extension, "proxyListener", listener);

        String token =
                part("{\"alg\":\"HS256\",\"typ\":\"JWT\"}") + "."
                        + part("{\"sub\":\"CW-user\"}") + ".Q1ctc2lnbmF0dXJl";
        listener.analyzeMessage(
                new HttpMessage(
                        new HttpRequestHeader(
                                "GET https://crimsonwall.com/x HTTP/1.1\r\n"
                                        + "Host: crimsonwall.com\r\n"
                                        + "Authorization: Bearer " + token + "\r\n\r\n")));
        assertTrue(entered.await(10, TimeUnit.SECONDS));
        // The wait for the worker ends early.
        Thread.currentThread().interrupt();
        extension.unload();
        assertTrue(Thread.interrupted());
        release.countDown();
        assertTrue(done.await(10, TimeUnit.SECONDS));
        // The executor thread ends after the task. Then the publish is complete.
        worker[0].join(10000);

        // The event bus refuses a second publisher with the same name.
        EventPublisher probe = () -> "crimson.jwt";
        assertDoesNotThrow(
                () -> ZAP.getEventBus().registerPublisher(probe, "test.completed"));
        ZAP.getEventBus().unregisterPublisher(probe);
    }
}
