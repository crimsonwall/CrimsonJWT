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

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.crimsonwall.crimsonjwt.jwt.JwtDecoder;
import com.crimsonwall.crimsonjwt.jwt.JwtRecord;
import java.io.IOException;
import org.apache.commons.httpclient.URI;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.network.HttpMessage;

/** Checks which URLs the verifier may request. */
class ReviewFindingsTest {

    @Test
    void refusesInternalAddressesOutOfScope() {
        for (String url :
                new String[] {
                    "http://127.0.0.1/CW-jwks",
                    "http://[::1]/CW-jwks",
                    "http://10.0.0.1/CW-jwks",
                    "http://169.254.169.254/latest/meta-data",
                    "file:///etc/hostname"
                }) {
            assertThrows(
                    IOException.class,
                    () -> JwksFetcher.checkTarget(url, Control.Mode.standard, u -> false),
                    url);
        }
        assertDoesNotThrow(
                () -> JwksFetcher.checkTarget(
                        "http://127.0.0.1/CW-jwks", Control.Mode.standard, u -> true));
    }

    @Test
    void followsTheZapMode() {
        assertThrows(
                IOException.class,
                () -> JwksFetcher.checkTarget(
                        "http://127.0.0.1/", Control.Mode.safe, u -> true));
        assertThrows(
                IOException.class,
                () -> JwksFetcher.checkTarget(
                        "http://127.0.0.1/", Control.Mode.protect, u -> false));
    }

    @Test
    void theCrackedSecretIsInTheEvidenceOnly() throws Exception {
        String secret = "CW-secret";
        Finding finding =
                new Finding(
                        FindingType.WEAK_HMAC_SECRET,
                        Severity.CRITICAL,
                        "The secret was cracked: '" + secret + "'.",
                        "alg",
                        secret);
        JwtRecord record =
                JwtDecoder.decode(
                        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJDVyJ9.CW-signature", "crimsonwall.com", "test");
        HttpMessage msg = new HttpMessage(new URI("https://crimsonwall.com/", true));
        Alert alert = JwtAlertManager.buildAlert(msg, record, finding, "https://crimsonwall.com/");
        assertEquals(secret, alert.getEvidence());
        assertEquals("", alert.getAttack());
        assertFalse(alert.getOtherInfo().contains(secret));
        assertFalse(alert.getDescription().contains(secret));
    }

    @Test
    void everyFindingTypeGivesAnAlertThatZapAccepts() throws Exception {
        JwtRecord record =
                JwtDecoder.decode(
                        "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJDVyJ9.CW-signature", "crimsonwall.com", "test");
        HttpMessage msg = new HttpMessage(new URI("https://crimsonwall.com/", true));
        for (FindingType type : FindingType.values()) {
            Finding finding = new Finding(type, Severity.LOW, "CW", "alg", "CW");
            Alert alert =
                    JwtAlertManager.buildAlert(msg, record, finding, "https://crimsonwall.com/");
            assertEquals("60001-" + (type.ordinal() + 1), alert.getAlertRef());
        }
    }
}
