package com.ws.wsAgenticSecurityGateway.common.crypto;

import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

/**
 * Encrypts the secrets and requests the gateway keeps (tool-server keys, sign-in secrets, token-signing keys, held
 * inputs, people's words) with AES-256-GCM under the tenant's data key (engine plan, build order step 55).
 *
 * <p>Every value names its key: {@code ENCv2:<key id>:<base64 of nonce and sealed bytes>}, with the key id and the
 * tenant bound to the sealed bytes, so a value can't be read as another tenant's or under another key's name, and a
 * value sealed before a rotation still opens after it. {@code ENCv1:} values (from before keys had ids) open only
 * with the old key setting, and nothing new is written that way. There is no key in the code.
 */
@Service
@Slf4j
public class SecretCryptoService {

    static final String V1 = "ENCv1:";
    static final String V2 = "ENCv2:";
    static final String VALUES_PURPOSE = "ws-gateway-values/v2";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int TAG_BITS = 128;
    private static final int IV_BYTES = 12;

    private final KeyRing keys;
    private final SecureRandom random = new SecureRandom();

    public SecretCryptoService(KeyRing keys) {
        this.keys = keys;
    }

    /** The gateway's keys. */
    public KeyRing keys() {
        return keys;
    }

    /** The tenant's ACTIVE key id: what new values and seals are made with. */
    public String activeKeyId(String tenant) {
        return keys.activeKeyId(tenant);
    }

    /**
     * A key for one purpose made from a data key, so a feature can seal or fingerprint its own records without using
     * the encryption key itself. {@code keyId} null or {@link KeyRing#OLD_KEY} means the old key.
     */
    public byte[] purposeKey(String keyId, String purpose) {
        return keys.purposeKey(keyId, purpose);
    }

    /**
     * The tenant a data key belongs to (build order step 57: a seal made with another tenant's key isn't this tenant's).
     * Throws {@link KeyUnavailableException} when the gateway doesn't have that key.
     */
    public String tenantOfKey(String keyId) {
        return keys.tenantOf(keyId);
    }

    public boolean isEncryptedValue(String value) {
        return value != null && (value.startsWith(V2) || value.startsWith(V1));
    }

    /**
     * The key an encrypted value names: its key id, {@link KeyRing#OLD_KEY} for a value from before keys had ids, or
     * null when the value isn't encrypted.
     */
    public static String keyIdOf(String value) {
        if (value == null) {
            return null;
        }
        if (value.startsWith(V1)) {
            return KeyRing.OLD_KEY;
        }
        if (value.startsWith(V2)) {
            int end = value.indexOf(':', V2.length());
            return end > V2.length() ? value.substring(V2.length(), end) : null;
        }
        return null;
    }

    /** Encrypts with the tenant's ACTIVE key. Empty and already encrypted values are returned as they are. */
    public String encrypt(String tenant, String plainText) {
        if (plainText == null || plainText.isBlank() || isEncryptedValue(plainText)) {
            return plainText;
        }
        return encryptWith(keys.activeKeyId(tenant), tenant, plainText);
    }

    /** Encrypts with a given key of the tenant (one record sealed and encrypted with the same key, say). */
    public String encryptWith(String keyId, String tenant, String plainText) {
        if (plainText == null) {
            return null;
        }
        if (tenant == null || !tenant.equals(keys.tenantOf(keyId))) {
            throw new IllegalArgumentException("A key encrypts only for its own tenant");
        }
        try {
            byte[] iv = new byte[IV_BYTES];
            random.nextBytes(iv);
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(keys.purposeKey(keyId, VALUES_PURPOSE), "AES"),
                    new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD(aad(keyId, tenant));
            byte[] sealed = cipher.doFinal(plainText.getBytes(StandardCharsets.UTF_8));
            byte[] packed = ByteBuffer.allocate(iv.length + sealed.length).put(iv).put(sealed).array();
            return V2 + keyId + ":" + Base64.getEncoder().encodeToString(packed);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("A value couldn't be encrypted", e);
        }
    }

    /**
     * The plain value of an encrypted one, read as the given tenant's; other values are returned as they are. Throws
     * when the value can't be read: changed, another tenant's, or sealed with a key the gateway doesn't have.
     */
    public String decryptIfEncrypted(String tenant, String value) {
        if (value == null || value.isBlank() || !isEncryptedValue(value)) {
            return value;
        }
        if (value.startsWith(V1)) {
            return open(keys.oldKey(), null, value.substring(V1.length()));
        }
        String keyId = keyIdOf(value);
        if (keyId == null) {
            throw new IllegalStateException("This stored value names no key");
        }
        if (tenant == null || !tenant.equals(keys.tenantOf(keyId))) {
            throw new KeyUnavailableException("This stored value belongs to another tenant");
        }
        return open(keys.purposeKey(keyId, VALUES_PURPOSE), aad(keyId, tenant),
                value.substring(V2.length() + keyId.length() + 1));
    }

    private static String open(byte[] key, byte[] aad, String payload) {
        try {
            byte[] packed = Base64.getDecoder().decode(payload);
            if (packed.length <= IV_BYTES) {
                throw new IllegalStateException("This stored value is too short to be encrypted");
            }
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(TAG_BITS, packed, 0, IV_BYTES));
            if (aad != null) {
                cipher.updateAAD(aad);
            }
            return new String(cipher.doFinal(Arrays.copyOfRange(packed, IV_BYTES, packed.length)),
                    StandardCharsets.UTF_8);
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new IllegalStateException("This stored value can't be read: it was changed, or sealed with "
                    + "another key", e);
        }
    }

    private static byte[] aad(String keyId, String tenant) {
        return (V2 + keyId + "|" + tenant).getBytes(StandardCharsets.UTF_8);
    }
}
