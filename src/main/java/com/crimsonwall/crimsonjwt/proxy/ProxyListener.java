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
package com.crimsonwall.crimsonjwt.proxy;

import com.crimsonwall.crimsonjwt.CoverageEvents;
import com.crimsonwall.crimsonjwt.analysis.JwtAlertManager;
import com.crimsonwall.crimsonjwt.config.CrimsonJwtParam;
import com.crimsonwall.crimsonjwt.jwt.JwtExtractor;
import com.crimsonwall.crimsonjwt.jwt.JwtRecord;
import com.crimsonwall.crimsonjwt.jwt.MessageSnapshot;
import com.crimsonwall.crimsonjwt.store.JwtStorage;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.function.Predicate;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpSender;
import org.zaproxy.zap.network.HttpSenderListener;

/**
 * Listens to proxy traffic, takes a lightweight snapshot on the sender thread and performs JWT
 * extraction/analysis on a bounded background executor.
 */
public final class ProxyListener implements HttpSenderListener {

    private static final Logger LOGGER = LogManager.getLogger(ProxyListener.class);
    private static final int QUEUE_CAPACITY = 2000;
    private static final int THREAD_IDLE_SECONDS = 30;

    private final JwtStorage storage;
    private final CrimsonJwtParam param;
    private final ExecutorService worker;
    private volatile boolean closed = false;
    private volatile String cachedCustomCsv = null;
    private volatile JwtExtractor.CustomNames cachedCustomNames = JwtExtractor.CustomNames.EMPTY;

    /** Guards the event publisher against a thread that still runs during an unload. */
    private final Object publishLock = new Object();

    /** True after unload. No event goes out then. */
    private boolean publishClosed;

    private final Predicate<String> scope;

    public ProxyListener(JwtStorage storage, CrimsonJwtParam param) {
        this(storage, param, ProxyListener::isInScope);
    }

    ProxyListener(JwtStorage storage, CrimsonJwtParam param, Predicate<String> scope) {
        this.scope = scope;
        this.storage = storage;
        this.param = param;
        this.worker =
                new ThreadPoolExecutor(
                        1,
                        1,
                        THREAD_IDLE_SECONDS,
                        TimeUnit.SECONDS,
                        new ArrayBlockingQueue<>(QUEUE_CAPACITY),
                        r -> {
                            Thread t = new Thread(r, "crimsonjwt-extract");
                            t.setDaemon(true);
                            return t;
                        },
                        (r, executor) -> storage.recordDropped());
    }

    @Override
    public int getListenerOrder() {
        return 99999;
    }

    /**
     * Scans request headers/cookies/query on the outbound path so tokens in requests whose response
     * never completes are still captured. Bodies are scanned on the response path only.
     */
    @Override
    public void onHttpRequestSend(HttpMessage msg, int initiator, HttpSender sender) {
        if (!isWantedInitiator(initiator) || !isWantedTarget(msg)) return;
        submitSnapshot(msg, true, initiator);
    }

    @Override
    public void onHttpResponseReceive(HttpMessage msg, int initiator, HttpSender sender) {
        if (!isWantedInitiator(initiator) || !isWantedTarget(msg)) return;
        submitSnapshot(msg, false, initiator);
    }

    /** Explicitly analyses a selected message (for example from a ZAP History context menu). */
    public void analyzeMessage(HttpMessage msg) {
        submitSnapshot(msg, false, HttpSender.MANUAL_REQUEST_INITIATOR);
    }

    private void submitSnapshot(HttpMessage msg, boolean requestOnly, int initiator) {
        if (closed) return;
        final MessageSnapshot snapshot;
        try {
            JwtExtractor.CustomNames names = customNames();
            int maxBody = requestOnly ? 0 : param.getMaxBodyBytes();
            snapshot = MessageSnapshot.capture(msg, maxBody, names);
        } catch (Throwable t) {
            storage.recordExtraction(true, false);
            LOGGER.debug("Could not snapshot HttpMessage: {}", t.getMessage());
            return;
        }
        try {
            worker.submit(
                    () -> {
                        try {
                            process(snapshot);
                        } catch (Throwable t) {
                            storage.recordExtraction(true, false);
                            if (t instanceof InterruptedException) {
                                Thread.currentThread().interrupt();
                            }
                            LOGGER.debug(
                                    "JWT extraction failed: {} - {}",
                                    t.getClass().getSimpleName(),
                                    t.getMessage());
                        }
                    });
        } catch (RejectedExecutionException e) {
            storage.recordDropped();
            LOGGER.debug("Crimson JWT extraction queue full/closed - item dropped");
        } catch (Throwable t) {
            storage.recordExtraction(true, false);
            LOGGER.debug("Could not queue JWT extraction: {}", t.getMessage());
        }
    }

    private void process(MessageSnapshot snapshot) {
        JwtExtractor.CustomNames names = customNames();
        List<JwtExtractor.ExtractedJwt> extracted = JwtExtractor.extract(snapshot, names);
        storage.recordExtraction(false, false);
        if (extracted.isEmpty()) return;

        HttpMessage alertMessage = null;
        for (JwtExtractor.ExtractedJwt ej : extracted) {
            JwtStorage.AddResult result = storage.addOrUpdate(ej.record);
            JwtRecord stored = result.record();
            if (result.added() || result.changed()) {
                stored.recomputeFindings(param.isAutoCrack());
            }
            if (param.isAlertsEnabled() && (result.added() || result.changed())) {
                if (alertMessage == null) {
                    alertMessage = snapshot.toAlertMessage();
                }
                if (alertMessage != null) {
                    JwtAlertManager.raiseAlerts(alertMessage, stored);
                }
            }
            LOGGER.debug("Found JWT from {}: {}", ej.source, stored.getLabel());
            if (result.added() || result.changed()) {
                // Tell other add-ons that this token was analysed.
                publishResult(snapshot.getMethod(), snapshot.getUri(), true);
            }
        }
    }

    /** Publishes one analysis result, until the add-on unloads. */
    public void publishResult(String method, String url, boolean completed) {
        synchronized (publishLock) {
            if (!publishClosed) {
                CoverageEvents.publish("CW-JWT-01", method, url, "", completed);
            }
        }
    }

    /** Removes the event publisher. No later result can register it again. */
    public void closePublishing() {
        synchronized (publishLock) {
            publishClosed = true;
            CoverageEvents.close();
        }
    }

    private JwtExtractor.CustomNames customNames() {
        String csv = param.getCustomTokenNames();
        if (csv == null ? cachedCustomCsv != null : !csv.equals(cachedCustomCsv)) {
            cachedCustomCsv = csv;
            cachedCustomNames = JwtExtractor.CustomNames.fromCsv(csv);
        }
        return cachedCustomNames;
    }

    /** Applies the optional scope filter. A manual "analyze" action does not use it. */
    private boolean isWantedTarget(HttpMessage msg) {
        return !param.isOnlyInScope()
                || scope.test(msg.getRequestHeader().getURI().toString());
    }

    private static boolean isInScope(String url) {
        try {
            return Model.getSingleton().getSession().isInScope(url);
        } catch (RuntimeException e) {
            return false;
        }
    }

    private boolean isWantedInitiator(int initiator) {
        if (param.isProcessOtherInitiators()) return true;
        return initiator == HttpSender.PROXY_INITIATOR
                || initiator == HttpSender.MANUAL_REQUEST_INITIATOR;
    }

    public void shutdown() {
        closed = true;
        worker.shutdown();
        try {
            if (!worker.awaitTermination(5, TimeUnit.SECONDS)) {
                worker.shutdownNow();
                LOGGER.warn("Forced shutdown of crimsonjwt extraction executor");
            }
        } catch (InterruptedException e) {
            worker.shutdownNow();
            Thread.currentThread().interrupt();
        }
    }
}
