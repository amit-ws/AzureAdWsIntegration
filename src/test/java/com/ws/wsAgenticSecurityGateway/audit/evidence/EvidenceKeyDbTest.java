package com.ws.wsAgenticSecurityGateway.audit.evidence;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.ws.ThrowawayDatabaseTest;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;

import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Build order step 57 against a real database: a tenant's report-signing keys. The first is made on first use and
 * sealed so that it is still trusted after a round trip through the database; a rotation retires the old key in one
 * step (no longer active, its private part erased, its public part kept so what it signed still checks); the database
 * keeps one active key per tenant; and a key added by hand, or one whose public part was swapped in place, is trusted
 * for nothing until the key is rotated.
 */
@ThrowawayDatabaseTest
class EvidenceKeyDbTest {

    private static final String T = "ws_agentic_security.gateway_evidence_key";
    private static final byte[] FILE = "{\"format\":\"ws-run-report-v1\",\"steps\":[]}".getBytes(StandardCharsets.UTF_8);

    @Autowired
    private EvidenceKeyService keys;

    @Autowired
    private JdbcTemplate jdbc;

    private final String tenant = "test-evidence-" + UUID.randomUUID();

    private Map<String, Object> row(String id) {
        return jdbc.queryForMap("select status, active_slot, private_sealed, key_seal, key_seal_key_id, retired_by "
                + "from " + T + " where id = ?", id);
    }

    private static EvidenceKeyService.Signature signedBy(ECKey key, String kid) throws Exception {
        JWSObject jws = new JWSObject(new JWSHeader.Builder(JWSAlgorithm.ES256).keyID(kid).build(), new Payload(FILE));
        jws.sign(new ECDSASigner(key));
        return new EvidenceKeyService.Signature("ES256", kid, jws.serialize(true));
    }

    @Test
    @DisplayName("made on first use and sealed, still trusted after the database round trip; a rotation retires it in "
            + "one step: not active, its private part erased, its public part kept, and what it signed still checks")
    void madeSealedRetired() {
        EvidenceKeyService.Signed first = keys.sign(tenant, FILE, "gw-admin");
        String kid = first.signature().kid();
        assertThat(first.madeKey()).isTrue();
        Map<String, Object> made = row(kid);
        assertThat(made.get("status")).isEqualTo(EvidenceKeyEntity.ACTIVE);
        assertThat(made.get("active_slot")).isEqualTo(1);
        assertThat((String) made.get("private_sealed")).isNotBlank().doesNotContain("\"d\"");
        assertThat((String) made.get("key_seal")).hasSize(43);
        assertThat((String) made.get("key_seal_key_id")).isNotBlank();
        assertThat(keys.keysOf(tenant)).singleElement().satisfies(k -> assertThat(k.trusted()).isTrue());
        assertThat(keys.verify(tenant, FILE, first.signature())).isEqualTo(EvidenceKeyService.Verdict.VALID);

        EvidenceKeyService.Rotation r = keys.rotate(tenant, "gw-admin", "Yearly rotation");
        assertThat(r.retiredKeyId()).isEqualTo(kid);
        Map<String, Object> retired = row(kid);
        assertThat(retired.get("status")).isEqualTo(EvidenceKeyEntity.RETIRED);
        assertThat(retired.get("active_slot")).isNull();
        assertThat(retired.get("private_sealed")).isNull();
        assertThat(retired.get("retired_by")).isEqualTo("gw-admin");
        assertThat(keys.verify(tenant, FILE, first.signature())).isEqualTo(EvidenceKeyService.Verdict.VALID);

        EvidenceKeyService.Signed second = keys.sign(tenant, FILE, "gw-admin");
        assertThat(second.signature().kid()).isEqualTo(r.newKeyId());
        assertThat(second.madeKey()).isFalse();
        assertThat(keys.jwks(tenant).getKeys()).extracting(JWK::getKeyID).containsExactlyInAnyOrder(kid, r.newKeyId());
        assertThat(keys.keysOf(tenant)).hasSize(2).allSatisfy(k -> assertThat(k.trusted()).isTrue());
    }

    @Test
    @DisplayName("the database keeps one active key per tenant: a second one can't be added")
    void oneActive() {
        keys.sign(tenant, FILE, "gw-admin");
        assertThatThrownBy(() -> jdbc.update("insert into " + T + " (id, ws_tenant_name, alg, status, active_slot, "
                + "public_jwk, created_at) values (?, ?, 'ES256', 'ACTIVE', 1, '{}', now())",
                "ek-20261220-second01", tenant)).isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    @DisplayName("a key added by hand (even with a seal copied from a real key) or one whose public part was swapped "
            + "is trusted for nothing: files naming it don't check, it isn't published, it is flagged, and the gateway "
            + "won't sign with a swapped active key until it is rotated")
    void outsideKeysNotTrusted() throws Exception {
        EvidenceKeyService.Signed genuine = keys.sign(tenant, FILE, "gw-admin");
        String kid = genuine.signature().kid();
        ECKey outsider = new ECKeyGenerator(Curve.P_256).generate();
        String outsideKid = "ek-20261220-outside1";
        jdbc.update("insert into " + T + " (id, ws_tenant_name, alg, status, public_jwk, created_at, key_seal, "
                + "key_seal_key_id) select ?, ws_tenant_name, alg, 'RETIRED', ?, created_at, key_seal, key_seal_key_id "
                + "from " + T + " where id = ?", outsideKid,
                new ECKey.Builder(outsider.toPublicJWK()).keyID(outsideKid).build().toJSONString(), kid);

        assertThat(keys.verify(tenant, FILE, signedBy(outsider, outsideKid)))
                .isEqualTo(EvidenceKeyService.Verdict.UNTRUSTED_KEY);
        assertThat(keys.jwks(tenant).getKeys()).extracting(JWK::getKeyID).containsExactly(kid);
        assertThat(keys.keysOf(tenant)).filteredOn(k -> k.id().equals(outsideKid)).singleElement()
                .satisfies(k -> assertThat(k.trusted()).isFalse());
        assertThat(keys.verify(tenant, FILE, genuine.signature())).isEqualTo(EvidenceKeyService.Verdict.VALID);

        // The active key's public part swapped in place, its seal left.
        jdbc.update("update " + T + " set public_jwk = ? where id = ?",
                new ECKey.Builder(outsider.toPublicJWK()).keyID(kid).build().toJSONString(), kid);
        assertThat(keys.verify(tenant, FILE, signedBy(outsider, kid)))
                .isEqualTo(EvidenceKeyService.Verdict.UNTRUSTED_KEY);
        assertThatThrownBy(() -> keys.sign(tenant, FILE, "gw-admin")).isInstanceOf(IllegalStateException.class);
        assertThat(keys.jwks(tenant).getKeys()).isEmpty();

        // Rotating puts it right: a new key the gateway made signs, and its files check.
        keys.rotate(tenant, "gw-admin", "Key changed outside the gateway");
        EvidenceKeyService.Signed after = keys.sign(tenant, FILE, "gw-admin");
        assertThat(keys.verify(tenant, FILE, after.signature())).isEqualTo(EvidenceKeyService.Verdict.VALID);
        assertThat(keys.jwks(tenant).getKeys()).extracting(JWK::getKeyID).containsExactly(after.signature().kid());
    }
}
