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

import com.crimsonwall.crimsonjwt.analysis.Severity;
import com.crimsonwall.crimsonjwt.jwt.JwtRecord;
import java.util.Locale;

/** Shared filter state applied across all Crimson JWT views. */
public final class JwtFilter {

    public enum RiskFilter {
        ALL("All risks"),
        CRITICAL("Critical"),
        HIGH("High+"),
        MEDIUM("Medium+"),
        LOW("Low+"),
        INFO("Info+"),
        NONE("No findings");

        private final String label;

        RiskFilter(String label) {
            this.label = label;
        }

        @Override
        public String toString() {
            return label;
        }

        boolean matches(JwtRecord record) {
            Severity worst = record.getWorstSeverityOrNull();
            return switch (this) {
                case ALL -> true;
                case NONE -> worst == null;
                case CRITICAL -> worst != null && worst.getWeight() >= Severity.CRITICAL.getWeight();
                case HIGH -> worst != null && worst.getWeight() >= Severity.HIGH.getWeight();
                case MEDIUM -> worst != null && worst.getWeight() >= Severity.MEDIUM.getWeight();
                case LOW -> worst != null && worst.getWeight() >= Severity.LOW.getWeight();
                case INFO -> worst != null;
            };
        }
    }

    public enum StatusFilter {
        ALL("All statuses", "All"),
        VALID("Valid", "valid"),
        EXPIRED("Expired", "expired"),
        NOT_YET_VALID("Not yet valid", "not yet valid"),
        UNKNOWN("Unknown", "unknown");

        private final String label;
        private final String value;

        StatusFilter(String label, String value) {
            this.label = label;
            this.value = value;
        }

        @Override
        public String toString() {
            return label;
        }

        public String getValue() {
            return value;
        }
    }

    private volatile String query = "";
    private volatile RiskFilter riskFilter = RiskFilter.ALL;
    private volatile StatusFilter statusFilter = StatusFilter.ALL;

    public String getQuery() {
        return query;
    }

    public void setQuery(String query) {
        this.query = query == null ? "" : query.trim();
    }

    public RiskFilter getRiskFilter() {
        return riskFilter;
    }

    public void setRiskFilter(RiskFilter riskFilter) {
        this.riskFilter = riskFilter == null ? RiskFilter.ALL : riskFilter;
    }

    public StatusFilter getStatusFilter() {
        return statusFilter;
    }

    public void setStatusFilter(StatusFilter statusFilter) {
        this.statusFilter = statusFilter == null ? StatusFilter.ALL : statusFilter;
    }

    public boolean hasActiveFilters() {
        return !query.isEmpty()
                || riskFilter != RiskFilter.ALL
                || statusFilter != StatusFilter.ALL;
    }

    public boolean matches(JwtRecord record) {
        if (record == null) return false;
        if (!riskFilter.matches(record)) return false;
        String q = query;
        if (!q.isEmpty()) {
            if (!record.getSearchText().contains(q.toLowerCase(Locale.ROOT))) return false;
        }
        if (statusFilter != StatusFilter.ALL) {
            if (!record.getValidityStatus().equalsIgnoreCase(statusFilter.getValue())) return false;
        }
        return true;
    }
}
