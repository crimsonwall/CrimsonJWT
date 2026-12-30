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

import org.parosproxy.paros.Constant;

/** Safe access to ZAP's i18n messages with an English fallback. */
public final class I18n {

    private I18n() {}

    public static String t(String key, String fallback) {
        try {
            String value = Constant.messages.getString(key);
            if (value != null && !value.isBlank() && !value.startsWith("!")) {
                return value;
            }
        } catch (Exception ignored) {
        }
        return fallback;
    }
}
