package com.ws.azureAdIntegration.util;

import com.ws.azureAdIntegration.constants.Constant;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import lombok.extern.slf4j.Slf4j;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Optional;

/**
 * Encrypts the older Azure features' secrets (client secrets, cluster addresses and tokens) with the gateway's own keys
 * (build order step 58): AES-256-GCM under a data key made from the root key the customer controls (build order step
 * 55), named in every value and rotated with the others. There is no key in the code.
 *
 * <p>A value saved before step 58 was encrypted with a key written in the code. It opens only while the read-only
 * setting {@code ws.gateway.azure-legacy-encryption.key} holds that older key; saving it again moves it to the
 * gateway's keys. Nothing new is encrypted with the older key.
 *
 * <p>The older features call this class without Spring, so {@link EncryptionUtilSetup} hands it the gateway's key
 * service at start; a call before then is refused.
 */
@Slf4j
public final class EncryptionUtil {

    /** Whose data key the older Azure features use: their secrets aren't kept per tenant. */
    static final String OWNER = "system";

    private static volatile SecretCryptoService crypto;
    private static volatile SecretKeySpec legacyKey;

    private EncryptionUtil() {
    }

    /**
     * Hands this class the gateway's key service and, when set, the older key (read only). Throws when the older key
     * setting can't be an AES key (16, 24 or 32 characters), so a wrong one is found at start, not at first use.
     */
    static void use(SecretCryptoService service, String legacySetting) {
        SecretKeySpec legacy = null;
        if (legacySetting != null && !legacySetting.isBlank()) {
            byte[] bytes = legacySetting.getBytes(StandardCharsets.UTF_8);
            if (bytes.length != 16 && bytes.length != 24 && bytes.length != 32) {
                throw new IllegalStateException("The older Azure key setting (ws.gateway.azure-legacy-encryption.key) "
                        + "must be 16, 24 or 32 characters long");
            }
            legacy = new SecretKeySpec(bytes, Constant.ENCRYPTION_STANDARD);
        }
        crypto = service;
        legacyKey = legacy;
    }

    /** Whether the older key is set, so values saved before step 58 can still be opened. */
    static boolean hasLegacyKey() {
        return legacyKey != null;
    }

    public static String getEncryptedKey(String input, String type) {
        return Optional.ofNullable(input)
                .map(secret -> {
                    try {
                        return service().encrypt(OWNER, secret.trim());
                    } catch (RuntimeException e) {
                        log.error("Encryption error ({}): {}", type, e.getClass().getSimpleName());
                        throw new RuntimeException(String.format("Failed to encrypt: %s", type));
                    }
                })
                .orElseThrow(() -> new RuntimeException(String.format("%s found as null", type)));
    }

    public static String getDecryptedKey(String input, String type) {
        return Optional.ofNullable(input)
                .map(secret -> {
                    try {
                        return decrypt(secret);
                    } catch (RuntimeException e) {
                        log.error("Decryption error ({}): {}", type, e.getMessage());
                        throw new RuntimeException(String.format("Failed to decrypt: %s", type));
                    }
                })
                .orElse(String.format("%s found as null", type));
    }

    private static String decrypt(String value) {
        SecretCryptoService service = service();
        if (value.isBlank() || service.isEncryptedValue(value)) {
            return service.decryptIfEncrypted(OWNER, value);
        }
        SecretKeySpec legacy = legacyKey;
        if (legacy == null) {
            throw new IllegalStateException("It was saved before the gateway's keys; enter it again, or set the older "
                    + "key (ws.gateway.azure-legacy-encryption.key) once to open it");
        }
        try {
            Cipher cipher = Cipher.getInstance(Constant.ENCRYPTION_STANDARD);
            cipher.init(Cipher.DECRYPT_MODE, legacy);
            return new String(cipher.doFinal(Base64.getDecoder().decode(value)), StandardCharsets.UTF_8);
        } catch (Exception e) {
            throw new IllegalStateException("It can't be opened with the older key", e);
        }
    }

    private static SecretCryptoService service() {
        SecretCryptoService s = crypto;
        if (s == null) {
            throw new IllegalStateException("The gateway's keys aren't ready yet");
        }
        return s;
    }
}
