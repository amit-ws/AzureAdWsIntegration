package com.ws.wsAgenticSecurityGateway.common.crypto;

import com.ws.wsAgenticSecurityGateway.intent.service.HoldKeys;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/** Values that name their key and tenant, and what was sealed before keys had ids (build order step 55). */
class SecretCryptoServiceTest {

    /**
     * Made by the gateway's code from before this step, with the old key setting below (a test value): an encrypted
     * value, a hold seal and fingerprints. They must still open and check, read-only.
     */
    static final String OLD_SETTING = "golden-old-key-setting-for-tests-0001";
    static final String OLD_VALUE = "ENCv1:4e0mpFMHn0fO3NDAFqq1pFzwwFQcSdMYVLjev4jApSAXNr7dg2Fpf4C0R5A7ZZQ=";
    static final String OLD_SEAL = "N_hzkvEuiWwKQ27L65Bvj_c3ICsmIAv3WiOiCYS5udc";
    static final String OLD_CALL = "7t7lucD41l6ZPgot-4_45KPq5WbWzLoBCRAYmsqsceY";
    static final String OLD_ARGS = "M7V_xyFtqZb6UrOJjcXcd7k4UKVtClQ92vNmqoom33Y";
    static final String OLD_PDP = "C7n4Ljwxx8lki_aWJsJMGNrJmJoKJgRjC9o8BWx8-WY";
    static final UUID OLD_HOLD = UUID.fromString("00000000-0000-4000-8000-000000000001");

    private final SecretCryptoService crypto = TestCrypto.crypto(OLD_SETTING);

    @Test
    @DisplayName("a value names the tenant's active key, opens only as that tenant's, and never shows the plain text")
    void namesItsKeyAndTenant() {
        String v = crypto.encrypt("acme", "s3cret-value");
        String key = crypto.activeKeyId("acme");
        assertThat(v).startsWith("ENCv2:" + key + ":").doesNotContain("s3cret");
        assertThat(SecretCryptoService.keyIdOf(v)).isEqualTo(key);
        assertThat(crypto.isEncryptedValue(v)).isTrue();
        assertThat(crypto.decryptIfEncrypted("acme", v)).isEqualTo("s3cret-value");
        assertThat(crypto.encrypt("acme", "s3cret-value")).as("a fresh nonce every time").isNotEqualTo(v);

        assertThatThrownBy(() -> crypto.decryptIfEncrypted("globex", v)).isInstanceOf(KeyUnavailableException.class);
        assertThatThrownBy(() -> crypto.decryptIfEncrypted(null, v)).isInstanceOf(KeyUnavailableException.class);
        assertThatThrownBy(() -> crypto.encryptWith(key, "globex", "x")).isInstanceOf(IllegalArgumentException.class);
        assertThat(crypto.activeKeyId("globex")).as("each tenant has its own key").isNotEqualTo(key);
    }

    @Test
    @DisplayName("a value relabelled with another key of its tenant, or changed in any byte, doesn't open")
    void relabelledOrChanged() {
        String v = crypto.encrypt("acme", "s3cret-value");
        String key = SecretCryptoService.keyIdOf(v);
        String newer = crypto.keys().rotate("acme", "admin", "test").newKeyId();
        String relabelled = v.replace("ENCv2:" + key + ":", "ENCv2:" + newer + ":");
        assertThatThrownBy(() -> crypto.decryptIfEncrypted("acme", relabelled)).isInstanceOf(IllegalStateException.class);

        String payload = v.substring(v.lastIndexOf(':') + 1);
        byte[] bytes = Base64.getDecoder().decode(payload);
        bytes[bytes.length - 1] ^= 1;
        String changed = v.substring(0, v.lastIndexOf(':') + 1) + Base64.getEncoder().encodeToString(bytes);
        assertThatThrownBy(() -> crypto.decryptIfEncrypted("acme", changed)).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> crypto.decryptIfEncrypted("acme", "ENCv2:" + key + ":AAAA"))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> crypto.decryptIfEncrypted("acme", "ENCv2::AAAA"))
                .isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> crypto.decryptIfEncrypted("acme", "ENCv2:dk-20261220-ZZZZZZZZ:AAAA"))
                .isInstanceOf(KeyUnavailableException.class);
    }

    @Test
    @DisplayName("after a rotation, older values still open and new ones use the new key")
    void rotation() {
        String before = crypto.encrypt("acme", "before");
        KeyRing.Rotation r = crypto.keys().rotate("acme", "admin", "test");
        assertThat(r.retiredKeyId()).isEqualTo(SecretCryptoService.keyIdOf(before));
        String after = crypto.encrypt("acme", "after");
        assertThat(SecretCryptoService.keyIdOf(after)).isEqualTo(r.newKeyId());
        assertThat(crypto.decryptIfEncrypted("acme", before)).isEqualTo("before");
        assertThat(crypto.decryptIfEncrypted("acme", after)).isEqualTo("after");
    }

    @Test
    @DisplayName("a value from before keys had ids opens with the old key setting only; nothing new is made that way")
    void beforeKeyIds() {
        assertThat(SecretCryptoService.keyIdOf(OLD_VALUE)).isEqualTo(KeyRing.OLD_KEY);
        assertThat(crypto.decryptIfEncrypted("acme", OLD_VALUE)).isEqualTo("golden secret value");
        assertThat(crypto.decryptIfEncrypted("any-tenant", OLD_VALUE)).as("old values weren't tenant-bound")
                .isEqualTo("golden secret value");
        assertThat(crypto.encrypt("acme", "new")).startsWith("ENCv2:");

        SecretCryptoService withoutOld = TestCrypto.crypto();
        assertThatThrownBy(() -> withoutOld.decryptIfEncrypted("acme", OLD_VALUE))
                .isInstanceOf(KeyUnavailableException.class).hasMessageContaining("old key setting");
        SecretCryptoService otherOld = TestCrypto.crypto("another-old-setting");
        assertThatThrownBy(() -> otherOld.decryptIfEncrypted("acme", OLD_VALUE))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    @DisplayName("holds and calls from before keys had ids still check with the old key setting")
    void oldSealsStillCheck() {
        HoldKeys keys = new HoldKeys(crypto, task -> null);
        assertThat(keys.seal(null, "{\"golden\":\"hold\"}")).isEqualTo(OLD_SEAL);
        assertThat(keys.seal(KeyRing.OLD_KEY, "{\"golden\":\"hold\"}")).isEqualTo(OLD_SEAL);
        assertThat(keys.callId(UUID.randomUUID(), "golden-call".getBytes(StandardCharsets.UTF_8))).isEqualTo(OLD_CALL);
        assertThat(keys.argsId(null, OLD_HOLD, "{\"symbol\":\"TSLA\"}")).isEqualTo(OLD_ARGS);
        assertThat(keys.pdpId(null, OLD_HOLD, "{\"action\":\"toolCall\"}")).isEqualTo(OLD_PDP);

        String active = crypto.activeKeyId("acme");
        assertThat(keys.seal(active, "{\"golden\":\"hold\"}")).as("new seals use the tenant's key").isNotEqualTo(OLD_SEAL);
    }

    @Test
    @DisplayName("empty and already encrypted values are kept as they are; plain values read back as they are")
    void passThrough() {
        assertThat(crypto.encrypt("acme", null)).isNull();
        assertThat(crypto.encrypt("acme", " ")).isEqualTo(" ");
        String v = crypto.encrypt("acme", "x-value");
        assertThat(crypto.encrypt("acme", v)).isEqualTo(v);
        assertThat(crypto.encrypt("acme", OLD_VALUE)).isEqualTo(OLD_VALUE);
        assertThat(crypto.decryptIfEncrypted("acme", "plain")).isEqualTo("plain");
        assertThat(crypto.decryptIfEncrypted("acme", null)).isNull();
        assertThat(SecretCryptoService.keyIdOf("plain")).isNull();
        assertThat(SecretCryptoService.keyIdOf(null)).isNull();
        assertThat(crypto.isEncryptedValue("ENCv3:x")).isFalse();
        assertThatThrownBy(() -> crypto.encrypt(null, "x")).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> crypto.encrypt(" ", "x")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("a purpose key is its own: different purposes and keys give different keys")
    void purposeKeys() {
        String a = crypto.activeKeyId("acme");
        assertThat(crypto.purposeKey(a, "p1")).hasSize(32).isEqualTo(crypto.purposeKey(a, "p1"))
                .isNotEqualTo(crypto.purposeKey(a, "p2")).isNotEqualTo(crypto.purposeKey(null, "p1"));
        String b = crypto.activeKeyId("globex");
        assertThat(crypto.purposeKey(b, "p1")).isNotEqualTo(crypto.purposeKey(a, "p1"));
        assertThat(crypto.purposeKey(null, "p1")).isEqualTo(TestCrypto.purposeKeyBeforeKeyIds(OLD_SETTING, "p1"));
        assertThatThrownBy(() -> crypto.purposeKey(a, " ")).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    @DisplayName("the stored form: AES-256-GCM with the values key, a 12-byte IV first, and the key id and tenant bound "
            + "in as associated data")
    void storedForm() throws Exception {
        String kid = crypto.activeKeyId("acme");
        String value = crypto.encrypt("acme", "golden secret value");
        assertThat(value).startsWith(SecretCryptoService.V2 + kid + ":");
        byte[] packed = Base64.getDecoder().decode(value.substring((SecretCryptoService.V2 + kid + ":").length()));
        assertThat(packed.length).isEqualTo(12 + "golden secret value".length() + 16);

        javax.crypto.Cipher c = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
        javax.crypto.spec.SecretKeySpec key = new javax.crypto.spec.SecretKeySpec(
                crypto.purposeKey(kid, SecretCryptoService.VALUES_PURPOSE), "AES");
        c.init(javax.crypto.Cipher.DECRYPT_MODE, key, new javax.crypto.spec.GCMParameterSpec(128, packed, 0, 12));
        c.updateAAD((SecretCryptoService.V2 + kid + "|acme").getBytes(StandardCharsets.UTF_8));
        assertThat(new String(c.doFinal(packed, 12, packed.length - 12), StandardCharsets.UTF_8))
                .isEqualTo("golden secret value");

        javax.crypto.Cipher bare = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
        bare.init(javax.crypto.Cipher.DECRYPT_MODE, key, new javax.crypto.spec.GCMParameterSpec(128, packed, 0, 12));
        assertThatThrownBy(() -> bare.doFinal(packed, 12, packed.length - 12))
                .as("without the key id and tenant it doesn't open").isInstanceOf(javax.crypto.AEADBadTagException.class);
    }
}
