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
package com.crimsonwall.crimsonjwt.config;

import org.apache.commons.configuration.Configuration;
import org.parosproxy.paros.common.AbstractParam;

/** Persistent Crimson JWT settings stored in ZAP's main configuration under {@code crimsonjwt}. */
public final class CrimsonJwtParam extends AbstractParam {

    private static final String BASE = "crimsonjwt";
    private static final String KEY_AUTO_CRACK = BASE + ".autoCrack";
    private static final String KEY_ALERTS = BASE + ".alerts";
    private static final String KEY_MAX_BODY = BASE + ".maxBodyBytes";
    private static final String KEY_MAX_STORED = BASE + ".maxStoredTokens";
    private static final String KEY_PERSIST = BASE + ".persist";
    private static final String KEY_OTHER_INITIATORS = BASE + ".processOtherInitiators";
    private static final String KEY_CUSTOM_NAMES = BASE + ".customTokenNames";
    private static final String KEY_WORDLIST = BASE + ".wordlistPath";
    private static final String KEY_ONLY_IN_SCOPE = BASE + ".onlyInScope";
    private static final String KEY_CLEAR_ON_SESSION = BASE + ".clearOnSessionChange";

    private volatile boolean autoCrack = true;
    private volatile boolean alertsEnabled = true;
    private volatile int maxBodyBytes = 2 * 1024 * 1024;
    private volatile int maxStoredTokens = 10_000;
    private volatile boolean persist = true;
    private volatile boolean processOtherInitiators = false;
    private volatile String customTokenNames = "";
    private volatile String wordlistPath = "";
    private volatile boolean clearOnSessionChange = false;
    private volatile boolean onlyInScope = false;

    @Override
    protected void parse() {
        Configuration c = getConfig();
        if (c == null) return;
        autoCrack = c.getBoolean(KEY_AUTO_CRACK, true);
        alertsEnabled = c.getBoolean(KEY_ALERTS, true);
        maxBodyBytes = Math.max(1024, c.getInt(KEY_MAX_BODY, 2 * 1024 * 1024));
        maxStoredTokens = Math.max(100, c.getInt(KEY_MAX_STORED, 10_000));
        persist = c.getBoolean(KEY_PERSIST, true);
        processOtherInitiators = c.getBoolean(KEY_OTHER_INITIATORS, false);
        customTokenNames = c.getString(KEY_CUSTOM_NAMES, "");
        wordlistPath = c.getString(KEY_WORDLIST, "");
        clearOnSessionChange = c.getBoolean(KEY_CLEAR_ON_SESSION, false);
        onlyInScope = c.getBoolean(KEY_ONLY_IN_SCOPE, false);
    }

    private void set(String key, Object value) {
        Configuration c = getConfig();
        if (c != null) {
            c.setProperty(key, value);
        }
    }

    public boolean isAutoCrack() {
        return autoCrack;
    }

    public void setAutoCrack(boolean value) {
        this.autoCrack = value;
        set(KEY_AUTO_CRACK, value);
    }

    public boolean isAlertsEnabled() {
        return alertsEnabled;
    }

    public void setAlertsEnabled(boolean value) {
        this.alertsEnabled = value;
        set(KEY_ALERTS, value);
    }

    public int getMaxBodyBytes() {
        return maxBodyBytes;
    }

    public void setMaxBodyBytes(int value) {
        this.maxBodyBytes = Math.max(1024, value);
        set(KEY_MAX_BODY, this.maxBodyBytes);
    }

    public int getMaxStoredTokens() {
        return maxStoredTokens;
    }

    public void setMaxStoredTokens(int value) {
        this.maxStoredTokens = Math.max(100, value);
        set(KEY_MAX_STORED, this.maxStoredTokens);
    }

    public boolean isPersist() {
        return persist;
    }

    public void setPersist(boolean value) {
        this.persist = value;
        set(KEY_PERSIST, value);
    }

    public boolean isProcessOtherInitiators() {
        return processOtherInitiators;
    }

    public void setProcessOtherInitiators(boolean value) {
        this.processOtherInitiators = value;
        set(KEY_OTHER_INITIATORS, value);
    }

    public String getCustomTokenNames() {
        return customTokenNames;
    }

    public void setCustomTokenNames(String value) {
        this.customTokenNames = value == null ? "" : value;
        set(KEY_CUSTOM_NAMES, this.customTokenNames);
    }

    public String getWordlistPath() {
        return wordlistPath;
    }

    public void setWordlistPath(String value) {
        this.wordlistPath = value == null ? "" : value;
        set(KEY_WORDLIST, this.wordlistPath);
    }

    /** True if only traffic of URLs in ZAP scope is analysed. */
    public boolean isOnlyInScope() {
        return onlyInScope;
    }

    public void setOnlyInScope(boolean value) {
        this.onlyInScope = value;
        set(KEY_ONLY_IN_SCOPE, value);
    }

    public boolean isClearOnSessionChange() {
        return clearOnSessionChange;
    }

    public void setClearOnSessionChange(boolean value) {
        this.clearOnSessionChange = value;
        set(KEY_CLEAR_ON_SESSION, value);
    }
}
