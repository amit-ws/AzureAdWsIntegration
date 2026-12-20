package com.ws.wsAgenticSecurityGateway.intent.report;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.JWKSet;
import com.ws.wsAgenticSecurityGateway.audit.evidence.EvidenceKeyService;
import com.ws.wsAgenticSecurityGateway.audit.evidence.MemoryEvidenceKeys;
import com.ws.wsAgenticSecurityGateway.audit.service.RecordChain;
import com.ws.wsAgenticSecurityGateway.audit.service.StoredRows;
import com.ws.wsAgenticSecurityGateway.common.crypto.TestCrypto;
import com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Saved run report files, signed and checked (build order step 57): the gateway's signature over the file's canonical
 * form, with the point the record chain had reached; a check says whether the file is as saved and whether the records
 * it was made from are still on record, unchanged.
 */
class SignedReportFilesTest {

    private static final String TENANT = "acme";
    private static final UUID RUN = UUID.fromString("5f0c2a64-0000-4000-8000-000000000001");
    private static final ObjectMapper JSON = new ObjectMapper();

    private final MemoryEvidenceKeys store = new MemoryEvidenceKeys();
    private final EvidenceKeyService keys = store.service(TestCrypto.crypto(), Clock.systemUTC());
    private final RecordChain chain = mock(RecordChain.class);
    private final SignedReportFiles files = new SignedReportFiles(keys, chain);
    private RecordChain.Link last;

    @BeforeEach
    void setUp() {
        last = link(42, "seal-of-42");
        when(chain.lastLink(any())).thenAnswer(inv -> Optional.ofNullable(last));
        when(chain.link(any(), anyLong())).thenAnswer(inv -> Optional.ofNullable(last)
                .filter(l -> l.seq() == (long) inv.getArgument(1)));
    }

    private static RecordChain.Link link(long seq, String mac) {
        return new RecordChain.Link(TENANT, seq, StoredRows.Table.TIMELINE, UUID.randomUUID(), "INTENT_RUN_REPORT_SAVED",
                "2026-12-20T10:00:00.000000", "hash", "dk-1", "prev", mac, LocalDateTime.now(), false);
    }

    private static Map<String, Object> report() {
        Map<String, Object> file = new LinkedHashMap<>();
        file.put("format", RunReportService.FORMAT);
        file.put("saved", Map.of("run", RUN.toString(), "tenant", TENANT, "savedBy", "gw-admin",
                "savedAt", "2026-12-20T10:00:00Z"));
        file.put("steps", List.of(Map.of("tool", "broker_place_order", "decision", "Allowed", "quantity", 3,
                "limit", 412.5)));
        file.put("summary", "One step, allowed.");
        return file;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> read(byte[] bytes) throws Exception {
        return JSON.readValue(bytes, LinkedHashMap.class);
    }

    @Test
    @SuppressWarnings("unchecked")
    @DisplayName("a saved file is canonical JSON with the chain's point and the gateway's signature; checked as it "
            + "is, it is as saved and its records are unchanged")
    void savedAndChecked() throws Exception {
        SignedReportFiles.Saved saved = files.sign(TENANT, report(), "gw-admin");
        assertThat(saved.madeKey()).isTrue();
        Map<String, Object> file = read(saved.bytes());
        assertThat(file.get("records")).isEqualTo(Map.of("entry", 42, "seal", "seal-of-42"));
        assertThat((Map<String, Object>) file.get("signature")).containsEntry("alg", "ES256")
                .containsEntry("kid", saved.keyId()).containsKey("value");
        Map<String, Object> unsigned = new LinkedHashMap<>(file);
        unsigned.remove("signature");
        assertThat(new String(saved.bytes(), StandardCharsets.UTF_8)).doesNotContain(" \"").doesNotContain("\n");

        SignedReportFiles.Check c = files.check(TENANT, saved.bytes());
        assertThat(c.file()).isEqualTo(SignedReportFiles.FileVerdict.AS_SAVED);
        assertThat(c.records()).isEqualTo(SignedReportFiles.RecordsVerdict.UNCHANGED);
        assertThat(c.ok()).isTrue();
        assertThat(c.run()).isEqualTo(RUN);
        assertThat(c.savedBy()).isEqualTo("gw-admin");
        assertThat(c.entry()).isEqualTo(42L);
        assertThat(c.words()).startsWith("This file is exactly as the gateway saved it on 2026-12-20T10:00:00Z")
                .contains("unchanged");

        // Anyone can check it with the tenant's published keys alone.
        JWKSet published = JWKSet.parse(keys.jwks(TENANT).toString());
        String value = (String) ((Map<?, ?>) file.get("signature")).get("value");
        assertThat(JWSObject.parse(value, new Payload(CanonicalJson.bytes(unsigned)))
                .verify(new ECDSAVerifier(published.getKeyByKeyId(saved.keyId()).toECKey()))).isTrue();
    }

    @Test
    @DisplayName("the file's form doesn't matter, its content does: indented and reordered it still checks")
    void formDoesNotMatter() throws Exception {
        Map<String, Object> file = read(files.sign(TENANT, report(), "gw-admin").bytes());
        Map<String, Object> reordered = new LinkedHashMap<>();
        List<String> names = new java.util.ArrayList<>(file.keySet());
        java.util.Collections.reverse(names);
        names.forEach(n -> reordered.put(n, file.get(n)));
        byte[] pretty = JSON.copy().enable(SerializationFeature.INDENT_OUTPUT).writeValueAsBytes(reordered);
        assertThat(files.check(TENANT, pretty).ok()).isTrue();
    }

    @Test
    @DisplayName("any change to the content is found: a value, the saved-by line, the chain's point, a step removed")
    void changesFound() throws Exception {
        byte[] bytes = files.sign(TENANT, report(), "gw-admin").bytes();
        for (String edit : List.of("\"Allowed\"|\"Refused\"", "\"gw-admin\"|\"someone\"", "42|41",
                "\"One step, allowed.\"|\"No steps.\"")) {
            String[] fromTo = edit.split("\\|");
            String text = new String(bytes, StandardCharsets.UTF_8);
            assertThat(text).contains(fromTo[0]);
            SignedReportFiles.Check c = files.check(TENANT, text.replaceFirst(java.util.regex.Pattern.quote(fromTo[0]),
                    fromTo[1]).getBytes(StandardCharsets.UTF_8));
            assertThat(c.file()).as(edit).isEqualTo(SignedReportFiles.FileVerdict.CHANGED);
            assertThat(c.ok()).isFalse();
            assertThat(c.words()).contains("was changed after the gateway saved it");
        }
    }

    @Test
    @DisplayName("a file with no signature, one of another tenant, or that isn't a run report says so")
    void notVouchedFor() throws Exception {
        byte[] bytes = files.sign(TENANT, report(), "gw-admin").bytes();
        Map<String, Object> file = read(bytes);
        file.remove("signature");
        SignedReportFiles.Check unsigned = files.check(TENANT, JSON.writeValueAsBytes(file));
        assertThat(unsigned.file()).isEqualTo(SignedReportFiles.FileVerdict.UNSIGNED);
        assertThat(unsigned.ok()).isFalse();

        assertThat(files.check("globex", bytes).file()).isEqualTo(SignedReportFiles.FileVerdict.OTHER_KEY);
        // The tenant's own key, its public part swapped in the table: the file names a key the gateway didn't make.
        String kid = (String) ((Map<?, ?>) read(bytes).get("signature")).get("kid");
        store.rows.get(kid).setPublicJwk(new com.nimbusds.jose.jwk.gen.ECKeyGenerator(
                com.nimbusds.jose.jwk.Curve.P_256).generate().toPublicJWK().toJSONString());
        SignedReportFiles.Check untrusted = files.check(TENANT, bytes);
        assertThat(untrusted.file()).isEqualTo(SignedReportFiles.FileVerdict.OTHER_KEY);
        assertThat(untrusted.words()).contains("the gateway didn't make");
        for (String notReport : List.of("not json", "[1,2]", "{\"format\":\"something-else\"}", "null", "")) {
            assertThat(files.check(TENANT, notReport.getBytes(StandardCharsets.UTF_8)).file()).as(notReport)
                    .isEqualTo(SignedReportFiles.FileVerdict.NOT_A_REPORT);
        }
        // A key given twice could be read two ways: not taken.
        String text = new String(bytes, StandardCharsets.UTF_8);
        String twice = text.replaceFirst("\\{", "{\"summary\":\"Other words.\",");
        assertThat(files.check(TENANT, twice.getBytes(StandardCharsets.UTF_8)).file())
                .isEqualTo(SignedReportFiles.FileVerdict.NOT_A_REPORT);
    }

    @Test
    @DisplayName("the records a file was made from: gone from the chain, or changed since, is said, though the file "
            + "itself is as saved")
    void recordsSince() {
        byte[] bytes = files.sign(TENANT, report(), "gw-admin").bytes();
        last = link(42, "another-seal");
        SignedReportFiles.Check changed = files.check(TENANT, bytes);
        assertThat(changed.file()).isEqualTo(SignedReportFiles.FileVerdict.AS_SAVED);
        assertThat(changed.records()).isEqualTo(SignedReportFiles.RecordsVerdict.CHANGED);
        assertThat(changed.ok()).isFalse();
        assertThat(changed.words()).contains("were changed since");

        last = link(40, "seal-of-40");
        SignedReportFiles.Check removed = files.check(TENANT, bytes);
        assertThat(removed.records()).isEqualTo(SignedReportFiles.RecordsVerdict.REMOVED);
        assertThat(removed.ok()).isFalse();
        assertThat(removed.words()).contains("no longer reaches the point it was saved at");
    }

    @Test
    @DisplayName("saved before the chain had any entry: the file names no point, and checks on its signature alone")
    void noChainYet() throws Exception {
        last = null;
        byte[] bytes = files.sign(TENANT, report(), "gw-admin").bytes();
        assertThat(read(bytes)).doesNotContainKey("records");
        SignedReportFiles.Check c = files.check(TENANT, bytes);
        assertThat(c.records()).isEqualTo(SignedReportFiles.RecordsVerdict.NOT_NAMED);
        assertThat(c.ok()).isTrue();
    }

    @Test
    @DisplayName("a report that already holds a signature or chain point gets the gateway's own, not the one given")
    void ownSignatureOnly() throws Exception {
        Map<String, Object> r = report();
        r.put("signature", Map.of("alg", "none"));
        r.put("records", Map.of("entry", 1, "seal", "x"));
        Map<String, Object> file = read(files.sign(TENANT, r, "gw-admin").bytes());
        assertThat(((Map<?, ?>) file.get("signature")).get("alg")).isEqualTo("ES256");
        assertThat(((Map<?, ?>) file.get("records")).get("entry")).isEqualTo(42);
    }
}
