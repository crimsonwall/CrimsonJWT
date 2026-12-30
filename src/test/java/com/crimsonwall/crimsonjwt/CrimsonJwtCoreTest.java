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
package com.crimsonwall.crimsonjwt;

import static org.junit.jupiter.api.Assertions.*;

import com.crimsonwall.crimsonjwt.analysis.Finding;
import com.crimsonwall.crimsonjwt.analysis.FindingType;
import com.crimsonwall.crimsonjwt.analysis.JwtAnalyzer;
import com.crimsonwall.crimsonjwt.analysis.JwtCracker;
import com.crimsonwall.crimsonjwt.analysis.JwtVerifier;
import com.crimsonwall.crimsonjwt.analysis.Severity;
import com.crimsonwall.crimsonjwt.config.CrimsonJwtParam;
import com.crimsonwall.crimsonjwt.jwt.JwtDecoder;
import com.crimsonwall.crimsonjwt.jwt.JwtExtractor;
import com.crimsonwall.crimsonjwt.jwt.JwtRecord;
import com.crimsonwall.crimsonjwt.store.JwtStorage;
import com.crimsonwall.crimsonjwt.util.DomainUtil;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;

class CrimsonJwtCoreTest {

    private static String b64(String s) {
        return Base64.getUrlEncoder()
                .withoutPadding()
                .encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    private static String token(String headerJson, String payloadJson, String signature) {
        return b64(headerJson) + "." + b64(payloadJson) + "." + signature;
    }

    @Test
    void domainUtilUsesPublicSuffixListAndDoesNotCrash() {
        assertEquals("example.com", DomainUtil.extractRegistrableDomain("api.example.com"));
        assertEquals("example.co.uk", DomainUtil.extractRegistrableDomain("a.b.example.co.uk"));
        assertEquals("www.ck", DomainUtil.extractRegistrableDomain("www.ck"));
        assertEquals("foo.bar.ck", DomainUtil.extractRegistrableDomain("x.foo.bar.ck"));
        assertEquals("192.168.1.1", DomainUtil.extractRegistrableDomain("192.168.1.1"));
        assertEquals("localhost", DomainUtil.extractRegistrableDomain("localhost"));
    }

    @Test
    void algNoneWithEmptySignatureIsDecodedAndFlagged() {
        String t = token("{\"alg\":\"none\",\"typ\":\"JWT\"}", "{\"sub\":\"alice\"}", "");
        JwtRecord r = JwtDecoder.decode(t, "example.com", "authorization-header");
        assertNotNull(r, "alg:none with trailing dot must decode");
        assertEquals("none", r.getAlgorithm());
        assertEquals("", r.getSignature());
        List<Finding> findings = r.recomputeFindings(true);
        assertTrue(findings.stream().anyMatch(f -> f.getType() == FindingType.UNSIGNED));
    }

    @Test
    void jweMetadataIsNotStoredAsFakeHeaderClaims() {
        String jwe = b64("{\"alg\":\"RSA-OAEP-256\",\"enc\":\"A256GCM\"}") + ".enckey.iv.cipher.tag";
        JwtRecord r = JwtDecoder.decode(jwe, "example.com", "cookie");
        assertNotNull(r);
        assertTrue(r.isJwe());
        assertFalse(r.getHeaderFields().containsKey("_jwe"));
        assertTrue(r.getFindings().stream().anyMatch(f -> f.getType() == FindingType.JWE_DETECTED));
        assertTrue(r.getFindings().stream().noneMatch(f -> f.getType() == FindingType.JWE_WEAK_ALG));
    }

    @Test
    void cleanTokenHasNoFindings() {
        long now = System.currentTimeMillis() / 1000L;
        Map<String, Object> h = new LinkedHashMap<>();
        h.put("alg", "RS256");
        h.put("typ", "JWT");
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("sub", "alice");
        p.put("iat", now);
        p.put("exp", now + 3600);
        p.put("roles", List.of("user"));
        JwtRecord r = new JwtRecord("0123456789abcdef", "raw", h, p, "sig", System.currentTimeMillis(), "example.com", "authorization-header");
        List<Finding> findings = JwtAnalyzer.analyze(r, true);
        assertTrue(findings.isEmpty(), "clean RS256 token should have no findings, got: " + findings);
        assertNull(r.getWorstSeverityOrNull());
    }

    @Test
    void sensitiveDataCheckIsTypedAndNotTimestampFalsePositive() {
        long now = System.currentTimeMillis() / 1000L;
        Map<String, Object> h = Map.of("alg", "RS256");
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("iat", now);
        p.put("exp", now + 3600);
        p.put("password", "supersecret123");
        p.put("ssn", "123-45-6789");
        JwtRecord r = new JwtRecord("0123456789abcdef", "raw", h, p, "sig", System.currentTimeMillis(), "example.com", "cookie");
        List<Finding> findings = JwtAnalyzer.analyze(r, false);
        assertTrue(findings.stream().anyMatch(f -> f.getType() == FindingType.PASSWORD_IN_PAYLOAD));
        assertTrue(findings.stream().anyMatch(f -> f.getType() == FindingType.SSN_IN_PAYLOAD));
        // Timestamp values alone should not trigger SSN.
        Map<String, Object> clean = new LinkedHashMap<>();
        clean.put("iat", now);
        clean.put("exp", now + 3600);
        JwtRecord cleanRecord = new JwtRecord("abcdef0123456789", "raw", h, clean, "sig", System.currentTimeMillis(), "example.com", "cookie");
        assertTrue(JwtAnalyzer.analyze(cleanRecord, false).stream()
                .noneMatch(f -> f.getType() == FindingType.SSN_IN_PAYLOAD));
    }

    @Test
    void headerClaimsDoNotGetShadowedByPayloadAndBracketPathsWork() {
        Map<String, Object> h = new LinkedHashMap<>();
        h.put("alg", "RS256");
        h.put("kid", "real-key");
        Map<String, Object> p = new LinkedHashMap<>();
        p.put("alg", "none");
        p.put("kid", "payload-kid");
        p.put("roles", List.of("admin", "user"));
        JwtRecord r = new JwtRecord("0123456789abcdef", "raw", h, p, "sig", System.currentTimeMillis(), "example.com", "cookie");
        assertEquals("RS256", r.getAlgorithm());
        assertEquals("real-key", r.getHeaderField("kid"));
        assertEquals("admin", r.getField("roles[0]"));
        assertEquals("user", r.getField("roles.1"));
    }

    @Test
    void findingsAreRecomputedAfterReuseAndPlacementChanges() {
        long now = System.currentTimeMillis() / 1000L;
        Map<String, Object> h = Map.of("alg", "RS256");
        Map<String, Object> p = Map.of("sub", "alice", "iat", now, "exp", now + 3600);
        JwtRecord r = new JwtRecord("0123456789abcdef", "raw", h, p, "sig", System.currentTimeMillis(), "example.com", "authorization-header");
        assertTrue(r.getFindings().isEmpty());
        assertTrue(r.updateLastSeen(System.currentTimeMillis(), "other.org", "cookie"));
        List<Finding> after = r.getFindings();
        assertTrue(after.stream().anyMatch(f -> f.getType() == FindingType.REUSED_ACROSS_DOMAINS));
        assertTrue(after.stream().anyMatch(f -> f.getType() == FindingType.BOTH_HEADER_AND_COOKIE));
    }

    @Test
    void crackerSupportsEmptySecretAndSigning() throws Exception {
        String header = "{\"alg\":\"HS256\",\"typ\":\"JWT\"}";
        String payload = "{\"sub\":\"alice\"}";
        String t = JwtCracker.signHs("HS256", header, payload, "");
        JwtRecord r = JwtDecoder.decode(t, "example.com", "cookie");
        assertNotNull(r);
        assertTrue(JwtCracker.verifyHs(r, ""));
        assertEquals("", JwtCracker.crack(r).orElse("not-cracked"));
        assertTrue(JwtCracker.verifyHs(r, "") == true);
        assertFalse(JwtCracker.verifyHs(r, "wrong"));
    }

    @Test
    void verifierValidatesHmacTokens() throws Exception {
        String t = JwtCracker.signHs("HS256", "{\"alg\":\"HS256\"}", "{\"sub\":\"alice\"}", "my-test-secret");
        JwtRecord r = JwtDecoder.decode(t, "example.com", "cookie");
        assertNotNull(r);
        assertTrue(JwtVerifier.verify(r, "my-test-secret", "Auto").valid());
        assertFalse(JwtVerifier.verify(r, "wrong", "Auto").valid());
    }

    @Test
    void extractorFindsJsonArraysJweAndResponseHeaders() throws Exception {
        long now = System.currentTimeMillis() / 1000L;
        String jws = token("{\"alg\":\"RS256\"}", "{\"sub\":\"alice\",\"iat\":" + now + ",\"exp\":" + (now + 3600) + "}", "abcdefghij");
        String jwe = b64("{\"alg\":\"RSA-OAEP-256\",\"enc\":\"A256GCM\"}") + ".enckey.iv.cipher.tag";
        String body = "{\"tokens\":[\"" + jws + "\"],\"nested\":{\"accessToken\":\"" + jwe + "\"}}";
        HttpMessage msg = new HttpMessage();
        msg.setRequestHeader("GET https://api.example.com/api HTTP/1.1\r\nHost: api.example.com\r\n\r\n");
        msg.setRequestBody("");
        msg.setResponseHeader("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Auth-Token: " + jws + "\r\n\r\n");
        msg.setResponseBody(body);
        var extracted = JwtExtractor.extract(msg);
        assertTrue(extracted.size() >= 2, "expected JWS and JWE, got " + extracted.size());
        assertTrue(extracted.stream().anyMatch(e -> e.record.isJwe()));
        assertTrue(extracted.stream().anyMatch(e -> !e.record.isJwe()));
        assertTrue(extracted.stream().anyMatch(e -> e.source.contains("response-header")));
        var snapshot = com.crimsonwall.crimsonjwt.jwt.MessageSnapshot.capture(msg, 10000, JwtExtractor.CustomNames.EMPTY);
        var alertMessage = snapshot.toAlertMessage();
        assertNotNull(alertMessage);
        assertTrue(alertMessage.getRequestHeader().getURI().toString().contains("api.example.com"));
        assertEquals(200, alertMessage.getResponseHeader().getStatusCode());
    }

    @Test
    void extractorFindsAlgNoneInBearerAndUrlEncodedCookieWithoutDuplicateResponsePrefix() throws Exception {
        String unsigned = token("{\"alg\":\"none\"}", "{\"sub\":\"bob\"}", "");
        String cookieToken = token("{\"alg\":\"none\"}", "{\"sub\":\"carol\"}", "");
        String encoded = java.net.URLEncoder.encode(cookieToken, StandardCharsets.UTF_8);
        HttpMessage msg = new HttpMessage();
        msg.setRequestHeader(
                "GET https://app.example.com/ HTTP/1.1\r\nHost: app.example.com\r\n"
                        + "Authorization: Bearer \""
                        + unsigned
                        + "\"\r\nCookie: session="
                        + encoded
                        + "\r\n\r\n");
        msg.setRequestBody("");
        msg.setResponseHeader("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n");
        msg.setResponseBody("{\"token\":\""
                + token("{\"alg\":\"HS256\"}", "{\"sub\":\"bob\"}", "abcdefghij")
                + "\"}");
        var extracted = JwtExtractor.extract(msg);
        var unsignedRecord =
                extracted.stream()
                        .filter(e -> e.record.getAlgorithm().equals("none") && "bob".equals(e.record.getSubject()))
                        .map(e -> e.record)
                        .findFirst()
                        .orElse(null);
        assertNotNull(unsignedRecord, "unsigned Bearer token with trailing dot must be extracted");
        var cookieRecord =
                extracted.stream()
                        .filter(e -> "carol".equals(e.record.getSubject()))
                        .map(e -> e.record)
                        .findFirst()
                        .orElse(null);
        assertNotNull(cookieRecord, "URL-encoded cookie token should be decoded and extracted");
        assertTrue(cookieRecord.getSources().contains("cookie"));
        assertTrue(extracted.stream().anyMatch(e -> e.source.contains("response-body")));
    }

    @Test
    void searchFilterIncludesFindingTextAndStatusLabels() {
        long now = System.currentTimeMillis() / 1000L;
        Map<String, Object> h = Map.of("alg", "none");
        Map<String, Object> p = Map.of("sub", "alice", "iat", now, "exp", now + 3600);
        JwtRecord r = new JwtRecord("0123456789abcdef", "raw", h, p, "", System.currentTimeMillis(), "example.com", "cookie");
        assertTrue(r.getSearchText().contains("unsigned token"), "search text should include finding titles");
        var filter = new com.crimsonwall.crimsonjwt.ui.JwtFilter();
        filter.setStatusFilter(com.crimsonwall.crimsonjwt.ui.JwtFilter.StatusFilter.VALID);
        assertTrue(filter.matches(r));
        filter.setStatusFilter(com.crimsonwall.crimsonjwt.ui.JwtFilter.StatusFilter.EXPIRED);
        assertFalse(filter.matches(r));
        filter.setStatusFilter(com.crimsonwall.crimsonjwt.ui.JwtFilter.StatusFilter.ALL);
        filter.setRiskFilter(com.crimsonwall.crimsonjwt.ui.JwtFilter.RiskFilter.CRITICAL);
        assertTrue(filter.matches(r));
        filter.setQuery("unsigned");
        assertTrue(filter.matches(r));
    }

    @Test
    void storageUpdatesOnlyWhenMetadataChanges() {
        JwtStorage storage = new JwtStorage(new CrimsonJwtParam());
        try {
            long now = System.currentTimeMillis() / 1000L;
            Map<String, Object> h = Map.of("alg", "RS256");
            Map<String, Object> p = Map.of("sub", "alice", "iat", now, "exp", now + 3600);
            JwtRecord a = new JwtRecord("hash1", "raw1", h, p, "sig", System.currentTimeMillis(), "example.com", "authorization-header");
            var r1 = storage.addOrUpdate(a);
            assertTrue(r1.added());
            JwtRecord b = new JwtRecord("hash1", "raw1", h, p, "sig", System.currentTimeMillis(), "example.com", "authorization-header");
            var r2 = storage.addOrUpdate(b);
            assertFalse(r2.added());
            assertFalse(r2.changed(), "repeat sighting with no new metadata should not fire changed");
            JwtRecord c = new JwtRecord("hash1", "raw1", h, p, "sig", System.currentTimeMillis(), "other.org", "cookie");
            var r3 = storage.addOrUpdate(c);
            assertTrue(r3.changed());
            assertEquals(2, storage.get("hash1").getTlds().size());
            assertTrue(storage.get("hash1").getSources().size() == 2);
        } finally {
            storage.shutdown();
        }
    }
}
