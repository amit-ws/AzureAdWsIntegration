package com.ws.azureAdIntegration.util;

import com.ws.azureAdIntegration.constants.Constant;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.common.crypto.TestCrypto;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.lang.reflect.Field;
import java.lang.reflect.Modifier;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The older Azure features encrypt with the gateway's keys (build order step 58): no key in the code, values name their
 * key, and a value saved before step 58 opens only while the read-only older key setting is set.
 */
class EncryptionUtilTest {

    /** A test key (not the one the older code had): 32 characters, as that one was. */
    private static final String OLDER = "test-older-key-0123456789abcdef!";

    @AfterEach
    void reset() {
        EncryptionUtil.use(null, null);
    }

    private static String olderValue(String plain, String key) throws Exception {
        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key.getBytes(StandardCharsets.UTF_8), "AES"));
        return Base64.getEncoder().encodeToString(cipher.doFinal(plain.getBytes(StandardCharsets.UTF_8)));
    }

    @Test
    @DisplayName("a secret is encrypted with the gateway's keys (it names its key) and opens again, trimmed")
    void roundTrip() {
        SecretCryptoService crypto = TestCrypto.crypto();
        EncryptionUtil.use(crypto, null);
        String sealed = EncryptionUtil.getEncryptedKey("  client-secret-value  ", "Azure client secret");
        assertThat(sealed).startsWith("ENCv2:" + crypto.activeKeyId("system") + ":").doesNotContain("client-secret");
        assertThat(EncryptionUtil.getDecryptedKey(sealed, "Azure client secret")).isEqualTo("client-secret-value");
        assertThat(EncryptionUtil.getEncryptedKey("same", "t")).isNotEqualTo(EncryptionUtil.getEncryptedKey("same", "t"));
    }

    @Test
    @DisplayName("a value sealed by another gateway's keys, or changed, doesn't open")
    void otherKeysRefused() {
        EncryptionUtil.use(TestCrypto.crypto(), null);
        String sealed = EncryptionUtil.getEncryptedKey("value", "t");
        EncryptionUtil.use(TestCrypto.crypto(), null);
        assertThatThrownBy(() -> EncryptionUtil.getDecryptedKey(sealed, "Azure token"))
                .hasMessage("Failed to decrypt: Azure token");
    }

    @Test
    @DisplayName("a value saved before step 58 opens only while the older key setting is set; nothing new uses it")
    void olderValues() throws Exception {
        String older = olderValue("cluster-token", OLDER);
        EncryptionUtil.use(TestCrypto.crypto(), null);
        assertThat(EncryptionUtil.hasLegacyKey()).isFalse();
        assertThatThrownBy(() -> EncryptionUtil.getDecryptedKey(older, "AKS token"))
                .hasMessage("Failed to decrypt: AKS token");

        EncryptionUtil.use(TestCrypto.crypto(), OLDER);
        assertThat(EncryptionUtil.getDecryptedKey(older, "AKS token")).isEqualTo("cluster-token");
        assertThat(EncryptionUtil.getEncryptedKey("cluster-token", "AKS token")).startsWith("ENCv2:");
        assertThatThrownBy(() -> EncryptionUtil.getDecryptedKey(olderValue("x", "another-older-key-0123456789abcd"),
                "AKS token")).hasMessage("Failed to decrypt: AKS token");
    }

    @Test
    @DisplayName("an older key setting that can't be an AES key stops the start")
    void wrongOlderKey() {
        assertThatThrownBy(() -> EncryptionUtil.use(TestCrypto.crypto(), "too-short"))
                .isInstanceOf(IllegalStateException.class).hasMessageContaining("16, 24 or 32 characters");
    }

    @Test
    @DisplayName("null keeps its old answers; before the keys are handed over, nothing is encrypted or opened")
    void edges() {
        EncryptionUtil.use(TestCrypto.crypto(), null);
        assertThatThrownBy(() -> EncryptionUtil.getEncryptedKey(null, "Azure client secret"))
                .hasMessage("Azure client secret found as null");
        assertThat(EncryptionUtil.getDecryptedKey(null, "Azure client secret"))
                .isEqualTo("Azure client secret found as null");
        EncryptionUtil.use(null, null);
        assertThatThrownBy(() -> EncryptionUtil.getEncryptedKey("value", "t")).hasMessage("Failed to encrypt: t");
        assertThatThrownBy(() -> EncryptionUtil.getDecryptedKey("ENCv2:k:abc", "t")).hasMessage("Failed to decrypt: t");
    }

    @Test
    @DisplayName("there is no key in the code: no constant holds one, and the helper keeps no fixed key")
    void noKeyInCode() {
        assertThat(Arrays.stream(Constant.class.getDeclaredFields()).map(Field::getName))
                .noneMatch(n -> n.contains("ENCRYPTION_KEY"));
        assertThat(Arrays.stream(EncryptionUtil.class.getDeclaredFields())
                .filter(f -> Modifier.isStatic(f.getModifiers()) && f.getType() == String.class)
                .map(Field::getName)).containsExactly("OWNER");
    }
}
