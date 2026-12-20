package com.ws.wsAgenticSecurityGateway.audit.evidence;

import com.nimbusds.jose.JWSObject;
import com.nimbusds.jose.Payload;
import com.nimbusds.jose.crypto.ECDSAVerifier;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.common.crypto.TestCrypto;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.transaction.support.TransactionOperations;

import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.when;

/**
 * Each tenant's report-signing keys (build order step 57): ES256, the first made with the first saved report, the
 * private part encrypted with the tenant's data key and erased at rotation, every public part kept, so a file signed
 * with a retired key still checks, with the gateway or without it.
 */
class EvidenceKeyServiceTest {

    private static final String TENANT = "acme";
    private static final byte[] FILE = "{\"format\":\"ws-run-report-v1\",\"steps\":[]}".getBytes(StandardCharsets.UTF_8);

    private final MemoryEvidenceKeys store = new MemoryEvidenceKeys();
    private final SecretCryptoService crypto = TestCrypto.crypto();
    private final Clock clock = Clock.fixed(Instant.parse("2026-12-20T10:00:00Z"), ZoneOffset.UTC);
    private final EvidenceKeyService keys = new EvidenceKeyService(store.repository, crypto,
            TransactionOperations.withoutTransaction(), clock);

    @Test
    @DisplayName("the first saved report makes the tenant's key; later ones use it; a detached ES256 signature that "
            + "checks against the same bytes only")
    void signAndVerify() {
        EvidenceKeyService.Signed first = keys.sign(TENANT, FILE, "gw-admin");
        assertThat(first.madeKey()).isTrue();
        assertThat(first.signature().alg()).isEqualTo("ES256");
        assertThat(first.signature().kid()).matches("ek-20261220-[a-z0-9]{8}");
        assertThat(first.signature().value()).contains("..");
        EvidenceKeyService.Signed second = keys.sign(TENANT, FILE, "gw-admin");
        assertThat(second.madeKey()).isFalse();
        assertThat(second.signature().kid()).isEqualTo(first.signature().kid());
        assertThat(store.rows).hasSize(1);
        assertThat(store.rows.values().iterator().next().getCreatedBy()).isEqualTo("gw-admin");

        assertThat(keys.verify(TENANT, FILE, first.signature())).isEqualTo(EvidenceKeyService.Verdict.VALID);
        byte[] changed = "{\"format\":\"ws-run-report-v1\",\"steps\":[1]}".getBytes(StandardCharsets.UTF_8);
        assertThat(keys.verify(TENANT, changed, first.signature())).isEqualTo(EvidenceKeyService.Verdict.CHANGED);
        assertThat(keys.verify("globex", FILE, first.signature())).isEqualTo(EvidenceKeyService.Verdict.UNKNOWN_KEY);
    }

    @Test
    @DisplayName("a signature the gateway doesn't make is malformed: missing, another algorithm, another key named "
            + "inside, a non-detached one, or not a signature at all")
    void malformed() {
        EvidenceKeyService.Signature good = keys.sign(TENANT, FILE, "gw-admin").signature();
        String kid = good.kid();
        assertThat(keys.verify(TENANT, FILE, null)).isEqualTo(EvidenceKeyService.Verdict.MALFORMED);
        assertThat(keys.verify(TENANT, FILE, new EvidenceKeyService.Signature("HS256", kid, good.value())))
                .isEqualTo(EvidenceKeyService.Verdict.MALFORMED);
        assertThat(keys.verify(TENANT, FILE, new EvidenceKeyService.Signature("ES256", kid, "not-a-signature")))
                .isEqualTo(EvidenceKeyService.Verdict.MALFORMED);
        String[] parts = good.value().split("\\.", -1);
        String attached = parts[0] + "." + com.nimbusds.jose.util.Base64URL.encode(FILE) + "." + parts[2];
        assertThat(keys.verify(TENANT, FILE, new EvidenceKeyService.Signature("ES256", kid, attached)))
                .isEqualTo(EvidenceKeyService.Verdict.MALFORMED);
        // A second key of the tenant named outside, while the signature names the first inside.
        String other = keys.rotate(TENANT, "gw-admin", "yearly").newKeyId();
        assertThat(keys.verify(TENANT, FILE, new EvidenceKeyService.Signature("ES256", other, good.value())))
                .isEqualTo(EvidenceKeyService.Verdict.MALFORMED);
    }

    @Test
    @DisplayName("the private part is stored encrypted with the tenant's data key; the public part holds no private "
            + "member")
    void privatePartSealed() throws Exception {
        keys.sign(TENANT, FILE, "gw-admin");
        EvidenceKeyEntity row = store.rows.values().iterator().next();
        assertThat(crypto.isEncryptedValue(row.getPrivateSealed())).isTrue();
        assertThat(row.getPrivateSealed()).doesNotContain("\"d\"");
        assertThat(JWK.parse(row.getPublicJwk()).isPrivate()).isFalse();
        assertThat(ECKey.parse(crypto.decryptIfEncrypted(TENANT, row.getPrivateSealed())).isPrivate()).isTrue();
        assertThat(row.getActiveSlot()).isEqualTo(1);
    }

    @Test
    @DisplayName("a key added to the table outside the gateway, or one whose public part was swapped, is trusted for "
            + "nothing: a file it signed doesn't check, it isn't published, the card flags it, and the gateway won't "
            + "sign with it")
    void keysMadeOutsideNotTrusted() throws Exception {
        EvidenceKeyService.Signature genuine = keys.sign(TENANT, FILE, "gw-admin").signature();
        ECKey outsider = new com.nimbusds.jose.jwk.gen.ECKeyGenerator(com.nimbusds.jose.jwk.Curve.P_256)
                .keyID("ek-20261220-outside1").generate();
        store.rows.put(outsider.getKeyID(), EvidenceKeyEntity.builder().id(outsider.getKeyID()).wsTenantName(TENANT)
                .alg("ES256").status(EvidenceKeyEntity.RETIRED).publicJwk(outsider.toPublicJWK().toJSONString())
                .createdAt(java.time.LocalDateTime.parse("2026-12-20T09:00:00")).keySeal("AAAA")
                .keySealKeyId(crypto.activeKeyId(TENANT)).build());
        JWSObject forged = new JWSObject(new com.nimbusds.jose.JWSHeader.Builder(com.nimbusds.jose.JWSAlgorithm.ES256)
                .keyID(outsider.getKeyID()).build(), new Payload(FILE));
        forged.sign(new com.nimbusds.jose.crypto.ECDSASigner(outsider));
        assertThat(keys.verify(TENANT, FILE, new EvidenceKeyService.Signature("ES256", outsider.getKeyID(),
                forged.serialize(true)))).isEqualTo(EvidenceKeyService.Verdict.UNTRUSTED_KEY);
        assertThat(keys.jwks(TENANT).getKeys()).extracting(JWK::getKeyID).containsExactly(genuine.kid());
        assertThat(keys.keysOf(TENANT)).filteredOn(k -> k.id().equals(outsider.getKeyID()))
                .singleElement().satisfies(k -> assertThat(k.trusted()).isFalse());
        assertThat(keys.keysOf(TENANT)).filteredOn(k -> k.id().equals(genuine.kid()))
                .singleElement().satisfies(k -> assertThat(k.trusted()).isTrue());

        // The genuine key's public part swapped for the outsider's, its seal left: not trusted either.
        EvidenceKeyEntity active = store.rows.get(genuine.kid());
        String kept = active.getPublicJwk();
        active.setPublicJwk(outsider.toPublicJWK().toJSONString());
        JWSObject swapped = new JWSObject(new com.nimbusds.jose.JWSHeader.Builder(com.nimbusds.jose.JWSAlgorithm.ES256)
                .keyID(genuine.kid()).build(), new Payload(FILE));
        swapped.sign(new com.nimbusds.jose.crypto.ECDSASigner(outsider));
        assertThat(keys.verify(TENANT, FILE, new EvidenceKeyService.Signature("ES256", genuine.kid(),
                swapped.serialize(true)))).isEqualTo(EvidenceKeyService.Verdict.UNTRUSTED_KEY);
        assertThatThrownBy(() -> keys.sign(TENANT, FILE, "gw-admin")).isInstanceOf(IllegalStateException.class);
        active.setPublicJwk(kept);
        assertThat(keys.verify(TENANT, FILE, genuine)).isEqualTo(EvidenceKeyService.Verdict.VALID);
        // A seal made with another tenant's key isn't this tenant's.
        active.setKeySealKeyId(crypto.activeKeyId("globex"));
        assertThat(keys.verify(TENANT, FILE, genuine)).isEqualTo(EvidenceKeyService.Verdict.UNTRUSTED_KEY);
    }

    @Test
    @DisplayName("rotation: a new key signs from then on; the retired one's private part is erased and its public "
            + "part kept, so what it signed still checks, also from the published keys alone")
    void rotation() throws Exception {
        EvidenceKeyService.Signature old = keys.sign(TENANT, FILE, "gw-admin").signature();
        EvidenceKeyService.Rotation r = keys.rotate(TENANT, "gw-admin", "Yearly rotation");
        assertThat(r.retiredKeyId()).isEqualTo(old.kid());
        assertThat(r.newKeyId()).isNotEqualTo(old.kid());
        EvidenceKeyEntity retired = store.rows.get(old.kid());
        assertThat(retired.getStatus()).isEqualTo(EvidenceKeyEntity.RETIRED);
        assertThat(retired.getPrivateSealed()).isNull();
        assertThat(retired.getActiveSlot()).isNull();
        assertThat(retired.getRetiredBy()).isEqualTo("gw-admin");
        assertThat(store.rows.get(r.newKeyId()).getReason()).isEqualTo("Yearly rotation");

        EvidenceKeyService.Signature now = keys.sign(TENANT, FILE, "gw-admin").signature();
        assertThat(now.kid()).isEqualTo(r.newKeyId());
        assertThat(keys.verify(TENANT, FILE, old)).isEqualTo(EvidenceKeyService.Verdict.VALID);
        assertThat(keys.verify(TENANT, FILE, now)).isEqualTo(EvidenceKeyService.Verdict.VALID);

        assertThat(keys.keysOf(TENANT)).extracting(EvidenceKeyService.KeyView::status)
                .containsExactlyInAnyOrder("ACTIVE", "RETIRED");
        JWKSet published = JWKSet.parse(keys.jwks(TENANT).toString());
        assertThat(published.getKeys()).hasSize(2).noneMatch(JWK::isPrivate);
        ECKey oldPublic = published.getKeyByKeyId(old.kid()).toECKey();
        assertThat(JWSObject.parse(old.value(), new Payload(FILE)).verify(new ECDSAVerifier(oldPublic))).isTrue();
        assertThat(keys.jwks("globex").getKeys()).isEmpty();
    }

    @Test
    @DisplayName("a tenant with no key yet: rotating makes its first; two rotations at once: the second is told it "
            + "lost, and nothing changes for it")
    void rotationEdges() {
        EvidenceKeyService.Rotation first = keys.rotate(TENANT, "gw-admin", "Setting it up");
        assertThat(first.retiredKeyId()).isNull();
        when(store.repository.retire(any(), any(), any(), any())).thenReturn(0);
        assertThatThrownBy(() -> keys.rotate(TENANT, "gw-admin", "again"))
                .isInstanceOf(EvidenceKeyService.RotationRacedException.class);
        assertThat(keys.keysOf(TENANT)).hasSize(1);
    }

    @Test
    @DisplayName("two first saves at once: one key is made, and both sign with it")
    void firstKeyRace() {
        keys.sign(TENANT, FILE, "gw-admin"); // another gateway's first save got there first
        String made = store.rows.keySet().iterator().next();
        when(store.repository.findFirstByWsTenantNameAndStatus(TENANT, EvidenceKeyEntity.ACTIVE))
                .thenReturn(Optional.empty())
                .thenReturn(Optional.of(store.rows.get(made)));
        EvidenceKeyService.Signed second = keys.sign(TENANT, FILE, "gw-admin");
        assertThat(second.madeKey()).isFalse();
        assertThat(second.signature().kid()).isEqualTo(made);
        assertThat(store.rows).hasSize(1);
    }

    @Test
    @DisplayName("after another gateway rotated the key, the next signature uses the new key")
    void rotatedElsewhere() {
        EvidenceKeyService.Signature before = keys.sign(TENANT, FILE, "gw-admin").signature();
        EvidenceKeyService other = new EvidenceKeyService(store.repository, crypto,
                TransactionOperations.withoutTransaction(), Clock.offset(clock, Duration.ofSeconds(1)));
        EvidenceKeyService.Rotation r = other.rotate(TENANT, "gw-admin", "rotated on another gateway");
        EvidenceKeyService.Signature after = keys.sign(TENANT, FILE, "gw-admin").signature();
        assertThat(after.kid()).isEqualTo(r.newKeyId()).isNotEqualTo(before.kid());
    }
}
