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

import java.awt.event.ActionEvent;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import javax.swing.Timer;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Coalesces UI refresh requests by key and runs them on the EDT after a short debounce.
 *
 * <p>At most one pending refresh per view/key is retained; repeated events replace the previous
 * runnable instead of accumulating and replaying every event.
 */
public final class UiUpdateCoordinator {

    private static final Logger LOGGER = LogManager.getLogger(UiUpdateCoordinator.class);

    private static final int DEBOUNCE_DELAY_MS = 300;
    private static final int MAX_PENDING_KEYS = 64;

    private final Timer debounceTimer;
    private final Map<Object, Runnable> pendingUpdates = new LinkedHashMap<>();
    private volatile boolean stopped = false;

    public UiUpdateCoordinator() {
        this.debounceTimer =
                new Timer(
                        DEBOUNCE_DELAY_MS,
                        (ActionEvent e) -> executePendingUpdates());
        this.debounceTimer.setRepeats(false);
    }

    /** Schedules an update using the runnable itself as key (no coalescing across calls). */
    public void scheduleUpdate(Runnable update) {
        scheduleUpdate(update, update);
    }

    /** Schedules/replaces the pending update for {@code key}. */
    public void scheduleUpdate(Object key, Runnable update) {
        if (update == null || stopped) return;
        synchronized (pendingUpdates) {
            if (stopped) return;
            if (pendingUpdates.size() >= MAX_PENDING_KEYS && !pendingUpdates.containsKey(key)) {
                return;
            }
            pendingUpdates.put(key, update);
        }
        debounceTimer.restart();
    }

    private void executePendingUpdates() {
        if (stopped) return;
        List<Runnable> toExecute;
        synchronized (pendingUpdates) {
            if (pendingUpdates.isEmpty()) return;
            toExecute = new ArrayList<>(pendingUpdates.values());
            pendingUpdates.clear();
        }
        for (Runnable update : toExecute) {
            try {
                update.run();
            } catch (Exception e) {
                // One failed update must not stop the other updates.
                LOGGER.warn("Error executing UI update", e);
            }
        }
    }

    public void stop() {
        stopped = true;
        debounceTimer.stop();
        synchronized (pendingUpdates) {
            pendingUpdates.clear();
        }
    }

    public int getDebounceDelayMs() {
        return DEBOUNCE_DELAY_MS;
    }
}
