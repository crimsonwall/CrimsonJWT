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

import java.util.Objects;

/**
 * Represents a security finding in a JWT token, with stable alert metadata from {@link
 * FindingType}.
 */
public final class Finding {

    private final FindingType type;
    private final Severity severity;
    private final String title;
    private final String description;
    private final String field;
    private final Object value;

    public Finding(
            FindingType type,
            Severity severity,
            String description,
            String field,
            Object value) {
        this.type = Objects.requireNonNull(type, "type cannot be null");
        this.severity = Objects.requireNonNull(severity, "severity cannot be null");
        this.title = type.getTitle();
        this.description = Objects.requireNonNull(description, "description cannot be null");
        this.field = field;
        this.value = value;
    }

    public FindingType getType() {
        return type;
    }

    public Severity getSeverity() {
        return severity;
    }

    public String getTitle() {
        return title;
    }

    public String getDescription() {
        return description;
    }

    public String getField() {
        return field;
    }

    public Object getValue() {
        return value;
    }

    public String getValueString() {
        if (value == null) return "null";
        if (value instanceof String) return (String) value;
        return value.toString();
    }

    public String getAlertRef() {
        return type.getAlertRef();
    }

    public int getCweId() {
        return type.getCweId();
    }

    public int getWascId() {
        return type.getWascId();
    }

    public String getSolution() {
        return type.getSolution();
    }

    public FindingType.AlertConfidence getConfidence() {
        return type.getConfidence();
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof Finding)) return false;
        Finding finding = (Finding) o;
        return type == finding.type
                && severity == finding.severity
                && title.equals(finding.title)
                && description.equals(finding.description)
                && Objects.equals(field, finding.field)
                && Objects.equals(value, finding.value);
    }

    @Override
    public int hashCode() {
        return Objects.hash(type, severity, title, description, field, value);
    }

    @Override
    public String toString() {
        return "Finding{"
                + "type="
                + type
                + ", severity="
                + severity
                + ", title='"
                + title
                + '\''
                + ", field='"
                + field
                + '\''
                + ", value="
                + value
                + '}';
    }
}
