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

import com.crimsonwall.crimsonjwt.analysis.JwtAlertManager;
import com.crimsonwall.crimsonjwt.analysis.JwtCracker;
import com.crimsonwall.crimsonjwt.config.CrimsonJwtParam;
import com.crimsonwall.crimsonjwt.jwt.JwtDecoder;
import com.crimsonwall.crimsonjwt.jwt.JwtRecord;
import com.crimsonwall.crimsonjwt.jwt.MessageSnapshot;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Collectors;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.json.JSONArray;
import org.json.JSONObject;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.utils.ZapXmlConfiguration;

public final class JwtStorage {

    private static final Logger LOGGER = LogManager.getLogger(JwtStorage.class);
    private static final int MAX_JSON_DEPTH = 32;

    public record AddResult(JwtRecord record, boolean added, boolean changed) {}

    private final CrimsonJwtParam param;
    private final ConcurrentHashMap<String, JwtRecord> records = new ConcurrentHashMap<>();
    private final CopyOnWriteArrayList<JwtStorageListener> listeners = new CopyOnWriteArrayList<>();
    private final AtomicBoolean dirty = new AtomicBoolean(false);
    private final AtomicLong processedMessages = new AtomicLong();
    private final AtomicLong droppedMessages = new AtomicLong();
    private final AtomicLong failedMessages = new AtomicLong();
    private final ScheduledExecutorService saveExecutor;
    private final java.util.concurrent.ExecutorService analysisExecutor;
    private volatile boolean closed = false;

    public JwtStorage(CrimsonJwtParam param) {
        this.param = param;
        this.saveExecutor =
                Executors.newSingleThreadScheduledExecutor(
                        r -> {
                            Thread t = new Thread(r, "crimsonjwt-save");
                            t.setDaemon(true);
                            return t;
                        });
        this.saveExecutor.scheduleWithFixedDelay(this::autoSave, 20, 20, TimeUnit.SECONDS);
        this.analysisExecutor =
                Executors.newSingleThreadExecutor(
                        r -> {
                            Thread t = new Thread(r, "crimsonjwt-analysis");
                            t.setDaemon(true);
                            return t;
                        });
    }

    public AddResult addOrUpdate(JwtRecord record) {
        JwtRecord existing = records.putIfAbsent(record.getTokenHash(), record);
        if (existing != null) {
            boolean changed = false;
            // Merge all metadata from the newly observed record.
            changed |= existing.updateLastSeen(record.getLastSeenEpochMs(), null, null);
            for (String tld : record.getTlds()) {
                changed |= existing.updateLastSeen(record.getLastSeenEpochMs(), tld, null);
            }
            for (String source : record.getSources()) {
                changed |= existing.updateLastSeen(record.getLastSeenEpochMs(), null, source);
            }
            for (String context : record.getRequestContexts()) {
                int space = context.indexOf(' ');
                if (space > 0) {
                    changed |=
                            existing.addRequestContext(
                                    context.substring(0, space), context.substring(space + 1));
                }
            }
            if (record.getRequestTemplate() != null) {
                JwtRecord.RequestTemplate t = record.getRequestTemplate();
                List<MessageSnapshot.Header> headers = new ArrayList<>();
                for (JwtRecord.Header h : t.headers) {
                    headers.add(new MessageSnapshot.Header(h.name(), h.value()));
                }
                existing.setRequestTemplateIfAbsent(t.method, t.uri, headers, t.body);
            }
            if (changed) {
                dirty.set(true);
                fireUpdated(existing);
            }
            return new AddResult(existing, false, changed);
        }
        int max = Math.max(100, param.getMaxStoredTokens());
        while (records.size() > max) {
            JwtRecord removed = evictOldest();
            if (removed == null) break;
            fireRemoved(removed);
        }
        dirty.set(true);
        fireAdded(record);
        return new AddResult(record, true, true);
    }

    public JwtRecord get(String tokenHash) {
        return records.get(tokenHash);
    }

    public Collection<JwtRecord> getAll() {
        return Collections.unmodifiableCollection(records.values());
    }

    public List<JwtRecord> getAllSnapshot() {
        return new ArrayList<>(records.values());
    }

    public int size() {
        return records.size();
    }

    public void clear() {
        records.clear();
        dirty.set(true);
        JwtAlertManager.clear();
        for (JwtStorageListener l : listeners) {
            l.onStorageCleared();
        }
    }

    /** Returns fields actually present in stored tokens, with common JWT fields ordered first. */
    public Set<String> getAllFieldNames() {
        Set<String> present = new LinkedHashSet<>();
        for (JwtRecord r : records.values()) {
            present.addAll(r.getPayloadFields().keySet());
            present.addAll(r.getHeaderFields().keySet());
        }
        Set<String> ordered = new LinkedHashSet<>();
        if (records.isEmpty()) return ordered;
        List<String> common =
                List.of(
                        "sub", "iss", "aud", "alg", "email", "preferred_username", "username",
                        "name", "roles", "scope", "azp", "jti", "Domains");
        for (String field : common) {
            if ("Domains".equals(field) || present.contains(field)) {
                ordered.add(field);
            }
        }
        for (String field : present) {
            if (!ordered.contains(field)) ordered.add(field);
        }
        return ordered;
    }

    public Map<String, List<JwtRecord>> groupByField(String field) {
        Map<String, List<JwtRecord>> grouped = new LinkedHashMap<>();
        for (JwtRecord r : records.values()) {
            if ("TLD".equalsIgnoreCase(field)
                    || "DOMAIN".equalsIgnoreCase(field)
                    || "DOMAINS".equalsIgnoreCase(field)
                    || "REGISTRABLEDOMAIN".equalsIgnoreCase(field)) {
                if (r.getTlds().isEmpty()) {
                    grouped.computeIfAbsent("[not present]", k -> new ArrayList<>()).add(r);
                } else {
                    for (String tld : r.getTlds()) {
                        grouped.computeIfAbsent(tld, k -> new ArrayList<>()).add(r);
                    }
                }
                continue;
            }
            String val = r.getField(field);
            grouped.computeIfAbsent(val != null ? val : "[not present]", k -> new ArrayList<>())
                    .add(r);
        }
        return grouped;
    }

    public List<JwtRecord> search(String query) {
        if (query == null || query.isBlank()) return getAllSnapshot();
        String lower = query.trim().toLowerCase(Locale.ROOT);
        return records.values().stream()
                .filter(r -> r.getSearchText().contains(lower))
                .collect(Collectors.toList());
    }

    public Map<String, Integer> getAlgorithmDistribution() {
        return records.values().stream()
                .collect(
                        Collectors.groupingBy(
                                r -> r.getAlgorithm() != null ? r.getAlgorithm() : "unknown",
                                Collectors.collectingAndThen(Collectors.counting(), Long::intValue)));
    }

    public Map<String, Integer> getTokensPerIssuer() {
        return records.values().stream()
                .collect(
                        Collectors.groupingBy(
                                r -> r.getIssuer() != null ? r.getIssuer() : "unknown",
                                Collectors.collectingAndThen(Collectors.counting(), Long::intValue)));
    }

    public Map<String, Integer> getTokensPerTld() {
        Map<String, Integer> counts = new LinkedHashMap<>();
        for (JwtRecord r : records.values()) {
            for (String tld : r.getTlds()) {
                counts.merge(tld, 1, Integer::sum);
            }
        }
        return counts;
    }

    public Map<String, Set<String>> getUsersPerTld() {
        Map<String, Set<String>> map = new LinkedHashMap<>();
        for (JwtRecord r : records.values()) {
            String user = resolveUser(r);
            for (String tld : r.getTlds()) {
                map.computeIfAbsent(tld, k -> new LinkedHashSet<>()).add(user);
            }
        }
        return map;
    }

    public String resolveUser(JwtRecord r) {
        String user = r.getSubject();
        if (user != null && !user.isBlank()) return user;
        user = r.getPayloadField("email");
        if (user != null && !user.isBlank()) return user;
        user = r.getPayloadField("preferred_username");
        if (user != null && !user.isBlank()) return user;
        user = r.getPayloadField("username");
        return user != null && !user.isBlank() ? user : r.getShortHash();
    }

    public List<JwtRecord> findRelated(JwtRecord target) {
        List<JwtRecord> related = new ArrayList<>();
        String iss = target.getIssuer();
        String sub = target.getSubject();
        for (JwtRecord r : records.values()) {
            if (r.getTokenHash().equals(target.getTokenHash())) continue;
            if (iss != null && iss.equals(r.getIssuer())) {
                related.add(r);
            } else if (sub != null && sub.equals(r.getSubject())) {
                related.add(r);
            }
        }
        return related;
    }

    public void addListener(JwtStorageListener listener) {
        listeners.add(listener);
    }

    public void removeListener(JwtStorageListener listener) {
        listeners.remove(listener);
    }

    private void fireAdded(JwtRecord record) {
        for (JwtStorageListener l : listeners) {
            try {
                l.onJwtAdded(record);
            } catch (Exception e) {
                LOGGER.debug("Listener failed on add: {}", e.getMessage());
            }
        }
    }

    private void fireUpdated(JwtRecord record) {
        for (JwtStorageListener l : listeners) {
            try {
                l.onJwtUpdated(record);
            } catch (Exception e) {
                LOGGER.debug("Listener failed on update: {}", e.getMessage());
            }
        }
    }

    private void fireRemoved(JwtRecord record) {
        for (JwtStorageListener l : listeners) {
            try {
                l.onJwtRemoved(record);
            } catch (Exception e) {
                LOGGER.debug("Listener failed on remove: {}", e.getMessage());
            }
        }
    }

    private JwtRecord evictOldest() {
        String oldestKey = null;
        long oldestTime = Long.MAX_VALUE;
        for (Map.Entry<String, JwtRecord> e : records.entrySet()) {
            if (e.getValue().getLastSeenEpochMs() < oldestTime) {
                oldestTime = e.getValue().getLastSeenEpochMs();
                oldestKey = e.getKey();
            }
        }
        if (oldestKey != null) {
            return records.remove(oldestKey);
        }
        return null;
    }

    /** Runs full analysis (including optional dictionary checks) off the EDT for loaded records. */
    public void analyzeAllAsync() {
        if (closed) return;
        analysisExecutor.submit(
                () -> {
                    boolean crack = param.isAutoCrack();
                    for (JwtRecord record : records.values()) {
                        try {
                            record.recomputeFindings(crack);
                        } catch (Throwable t) {
                            LOGGER.debug("Analysis failed for {}: {}", record.getShortHash(), t.getMessage());
                        }
                    }
                    for (JwtStorageListener l : listeners) {
                        try {
                            l.onStoreRefreshed();
                        } catch (Exception e) {
                            LOGGER.debug("Listener failed on refresh: {}", e.getMessage());
                        }
                    }
                });
    }

    public void recordExtraction(boolean failed, boolean dropped) {
        processedMessages.incrementAndGet();
        if (failed) failedMessages.incrementAndGet();
        if (dropped) droppedMessages.incrementAndGet();
    }

    public void recordDropped() {
        droppedMessages.incrementAndGet();
    }

    public long getProcessedMessages() {
        return processedMessages.get();
    }

    public long getDroppedMessages() {
        return droppedMessages.get();
    }

    public long getFailedMessages() {
        return failedMessages.get();
    }

    // The save thread calls this. Tests call it also.
    void autoSave() {
        if (!dirty.get() || !param.isPersist() || closed) return;
        save();
    }

    /** Limits access to the owner. Systems without POSIX permissions keep their defaults. */
    static void restrictToOwner(Path path, String permissions) throws IOException {
        if (path.getFileSystem().supportedFileAttributeViews().contains("posix")) {
            Files.setPosixFilePermissions(path, PosixFilePermissions.fromString(permissions));
        }
    }

    public synchronized void save() {
        if (!param.isPersist()) return;
        boolean saved = false;
        try {
            File dir = new File(Constant.getZapHome(), "crimsonjwt");
            if (!dir.exists() && !dir.mkdirs()) {
                LOGGER.warn("Could not create crimsonjwt directory");
                return;
            }
            File file = new File(dir, "jwt-store.xml");
            File tmp = new File(dir, "jwt-store.xml.tmp");
            // The file holds live tokens. Only the current user may read it.
            restrictToOwner(dir.toPath(), "rwx------");
            Files.deleteIfExists(tmp.toPath());
            Files.createFile(tmp.toPath());
            restrictToOwner(tmp.toPath(), "rw-------");
            ZapXmlConfiguration config = new ZapXmlConfiguration();

            // Clear the flag before the read. A token that arrives now sets it again.
            dirty.set(false);
            int i = 0;
            for (JwtRecord r : records.values()) {
                String prefix = "jwt(" + i + ")";
                config.setProperty(prefix + ".hash", r.getTokenHash());
                config.setProperty(prefix + ".raw", r.getRawToken());
                config.setProperty(prefix + ".signature", r.getSignature());
                config.setProperty(prefix + ".firstSeen", r.getFirstSeenEpochMs());
                config.setProperty(prefix + ".lastSeen", r.getLastSeenEpochMs());
                config.setProperty(prefix + ".tlds", String.join(",", r.getTlds()));
                config.setProperty(prefix + ".sources", String.join(",", r.getSources()));
                config.setProperty(prefix + ".requests", String.join("\n", r.getRequestContexts()));
                config.setProperty(prefix + ".header", new JSONObject(r.getHeaderFields()).toString());
                config.setProperty(prefix + ".payload", new JSONObject(r.getPayloadFields()).toString());
                i++;
            }
            config.setProperty("count", i);
            config.save(tmp);
            Path tmpPath = tmp.toPath();
            Path target = file.toPath();
            try {
                Files.move(
                        tmpPath,
                        target,
                        StandardCopyOption.ATOMIC_MOVE,
                        StandardCopyOption.REPLACE_EXISTING);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tmpPath, target, StandardCopyOption.REPLACE_EXISTING);
            }
            saved = true;
            LOGGER.debug("Saved {} JWTs to {}", i, file.getAbsolutePath());
        } catch (Exception e) {
            LOGGER.error("Failed to save JWT store", e);
        } finally {
            // The next run must try again after a failure.
            if (!saved) dirty.set(true);
        }
    }

    // An older version could write a store that other users can read.
    private static void restrictExistingStore() {
        File dir = new File(Constant.getZapHome(), "crimsonjwt");
        try {
            if (dir.isDirectory()) {
                restrictToOwner(dir.toPath(), "rwx------");
            }
            for (String name : new String[] {"jwt-store.xml", "jwt-store.xml.tmp"}) {
                File file = new File(dir, name);
                if (file.isFile()) {
                    restrictToOwner(file.toPath(), "rw-------");
                }
            }
        } catch (IOException e) {
            LOGGER.warn("Could not limit access to the JWT store: {}", e.getMessage());
        }
    }

    public synchronized void load() {
        // Limit access even when persistence is off. The old file stays on disk.
        restrictExistingStore();
        if (!param.isPersist()) return;
        try {
            File file = new File(Constant.getZapHome(), "crimsonjwt/jwt-store.xml");
            if (!file.exists()) {
                LOGGER.debug("No existing JWT store found");
                return;
            }
            ZapXmlConfiguration config = new ZapXmlConfiguration(file);
            int count = config.getInt("count", 0);
            int loaded = 0;
            for (int i = 0; i < count; i++) {
                String prefix = "jwt(" + i + ")";
                try {
                    String hash = config.getString(prefix + ".hash", null);
                    String raw = config.getString(prefix + ".raw", null);
                    if (hash == null || raw == null || raw.isEmpty()) continue;
                    String hdrJson = config.getString(prefix + ".header", "{}");
                    String pldJson = config.getString(prefix + ".payload", "{}");
                    String sig = config.getString(prefix + ".signature", "");
                    long firstSeen = config.getLong(prefix + ".firstSeen", System.currentTimeMillis());
                    long lastSeen = config.getLong(prefix + ".lastSeen", firstSeen);
                    String tldsStr = config.getString(prefix + ".tlds", "");
                    String sourcesStr = config.getString(prefix + ".sources", "");
                    String requestsStr = config.getString(prefix + ".requests", "");

                    Map<String, Object> header = toMap(new JSONObject(hdrJson), 0);
                    header.remove("_jwe");
                    header.remove("_encrypted_key_length");
                    header.remove("_ciphertext_length");
                    Map<String, Object> payload = toMap(new JSONObject(pldJson), 0);
                    String[] parts = raw.split("\\.", -1);
                    boolean jwe = parts.length == 5;
                    int encKeyLen = jwe ? parts[1].length() : 0;
                    int cipherLen = jwe ? parts[3].length() : 0;

                    String tld = tldsStr.isEmpty() ? "" : tldsStr.split(",")[0];
                    String source = sourcesStr.isEmpty() ? "persisted" : sourcesStr.split(",")[0];
                    JwtRecord record =
                            new JwtRecord(
                                    hash,
                                    raw,
                                    header,
                                    payload,
                                    sig,
                                    firstSeen,
                                    tld,
                                    source,
                                    jwe,
                                    encKeyLen,
                                    cipherLen);
                    record.updateLastSeen(lastSeen, null, null);
                    for (String t : tldsStr.split(",")) {
                        if (!t.isEmpty()) record.updateLastSeen(lastSeen, t, null);
                    }
                    for (String s : sourcesStr.split(",")) {
                        if (!s.isEmpty()) record.updateLastSeen(lastSeen, null, s);
                    }
                    for (String req : requestsStr.split("\n")) {
                        if (req.isBlank()) continue;
                        int sp = req.indexOf(' ');
                        if (sp > 0) {
                            record.addRequestContext(
                                    req.substring(0, sp), req.substring(sp + 1));
                        }
                    }
                    records.put(hash, record);
                    loaded++;
                } catch (Exception e) {
                    LOGGER.warn("Skipping malformed JWT store record {}: {}", i, e.getMessage());
                }
            }
            LOGGER.info("Loaded {} JWTs from store", loaded);
        } catch (Exception e) {
            LOGGER.error("Failed to load JWT store", e);
        }
    }

    /** Called on extension shutdown/unload. */
    public synchronized void shutdown() {
        if (closed) return;
        closed = true;
        save();
        JwtAlertManager.clear();
        saveExecutor.shutdownNow();
        analysisExecutor.shutdownNow();
    }

    private static Map<String, Object> toMap(JSONObject obj, int depth) {
        Map<String, Object> map = new LinkedHashMap<>();
        if (depth > MAX_JSON_DEPTH) {
            map.put("_truncated", "max depth exceeded");
            return map;
        }
        for (String key : obj.keySet()) {
            map.put(key, convertValue(obj.opt(key), depth + 1));
        }
        return map;
    }

    private static Object convertValue(Object val, int depth) {
        if (depth > MAX_JSON_DEPTH) return "_truncated";
        if (val instanceof JSONObject nested) {
            return toMap(nested, depth);
        }
        if (val instanceof JSONArray arr) {
            List<Object> list = new ArrayList<>();
            for (int j = 0; j < arr.length(); j++) {
                list.add(convertValue(arr.opt(j), depth + 1));
            }
            return list;
        }
        return val;
    }
}
