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

/**
 * Severity levels for JWT security findings.
 *
 * <p>Aligns with common vulnerability scoring:
 * <ul>
 *   <li>CRITICAL - Immediate exploit possible (e.g., unsigned tokens)</li>
 *   <li>HIGH - Serious vulnerability requiring action (e.g., injection risks)</li>
 *   <li>MEDIUM - Important security issues (e.g., missing expiration)</li>
 *   <li>LOW - Minor issues or informational findings</li>
 *   <li>INFO - General information without security impact</li>
 * </ul>
 */
public enum Severity {
    /** Critical severity - immediate exploit possible */
    CRITICAL,

    /** High severity - serious vulnerability */
    HIGH,

    /** Medium severity - important security issue */
    MEDIUM,

    /** Low severity - minor issue */
    LOW,

    /** Informational - no security impact */
    INFO;

    /**
     * Returns the display-friendly name for this severity.
     *
     * @return the severity name in title case
     */
    public String getDisplayName() {
        return name().charAt(0) + name().substring(1).toLowerCase();
    }

    /**
     * Returns the suggested color for UI rendering of this severity.
     *
     * @return hex color code (e.g., "#FF0000" for CRITICAL)
     */
    public String getColor() {
        return switch (this) {
            case CRITICAL -> "#D32F2F"; // Red
            case HIGH -> "#E65100"; // Orange
            case MEDIUM -> "#F2B705"; // Amber/Gold
            case LOW -> "#1E88E5"; // Blue
            case INFO -> "#757575"; // Grey
        };
    }

    /**
     * Returns the numerical weight of this severity for sorting.
     *
     * @return weight (5 for CRITICAL, 1 for INFO)
     */
    public int getWeight() {
        return switch (this) {
            case CRITICAL -> 5;
            case HIGH -> 4;
            case MEDIUM -> 3;
            case LOW -> 2;
            case INFO -> 1;
        };
    }
}
