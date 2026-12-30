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

import java.util.Map;
import org.json.JSONObject;

/** Small JSON formatting helpers shared by the UI. */
public final class JsonUtil {

    private JsonUtil() {}

    public static String toJson(Map<String, Object> map) {
        if (map == null) return "{}";
        try {
            return new JSONObject(map).toString(2);
        } catch (Exception e) {
            return "{}";
        }
    }

    public static String toJson(Object value) {
        if (value instanceof Map<?, ?> map) {
            try {
                return new JSONObject(map).toString(2);
            } catch (Exception e) {
                return "{}";
            }
        }
        return String.valueOf(value);
    }
}
