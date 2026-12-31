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
package com.crimsonwall.crimsonjwt.jwt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;

/** A token in a request is first seen before the response exists. */
class RequestOnlyAlertTest {

    @Test
    void buildsAnAlertMessageBeforeTheResponseExists() throws Exception {
        HttpMessage msg =
                new HttpMessage(
                        new HttpRequestHeader(
                                "GET http://crimsonwall.com/a HTTP/1.1\r\n"
                                        + "Host: crimsonwall.com\r\n"
                                        + "Authorization: Bearer CW-token\r\n\r\n"));

        MessageSnapshot snapshot = MessageSnapshot.capture(msg, 0, null);
        HttpMessage alertMessage = snapshot.toAlertMessage();

        assertNotNull(alertMessage);
        // No response exists, so the alert must not show one.
        assertTrue(alertMessage.getResponseHeader().isEmpty());
        assertEquals(
                "http://crimsonwall.com/a", alertMessage.getRequestHeader().getURI().toString());
    }
}
