package com.ws.wsAgenticSecurityGateway.common.crypto;

import java.time.Clock;
import java.time.Duration;

/**
 * The gateway's keys for unit tests (build order step 55): a fixed test root key and data keys kept in memory, so
 * tests encrypt and seal the way the gateway does, with key ids, tenants and rotation, and no key in the main code.
 */
public final class TestCrypto {

    private TestCrypto() {
    }

    /** A root key for tests only: 32 fixed bytes, different for each {@code n}. */
    public static RootKey root(int n) {
        byte[] material = new byte[LocalRootKey.KEY_BYTES];
        for (int i = 0; i < material.length; i++) {
            material[i] = (byte) (i * 37 + 11 * n + 5);
        }
        return new LocalRootKey(RootKey.Kind.FILE, "test-root-" + n, material, false);
    }

    public static RootKey root() {
        return root(1);
    }

    /** A key ring on a new in-memory store with the test root key. */
    public static KeyRing ring() {
        return ring(new MemoryDataKeyStore(), null);
    }

    /** A key ring on {@code store}; {@code oldSetting} opens what was sealed before keys had ids (null: nothing). */
    public static KeyRing ring(DataKeyStore store, String oldSetting) {
        return new KeyRing(store, root(), null, oldSetting, Duration.ofSeconds(30), Clock.systemUTC());
    }

    /** Encryption with its own new keys: what one gateway seals, another made by this method can't open. */
    public static SecretCryptoService crypto() {
        return new SecretCryptoService(ring());
    }

    /** As {@link #crypto()}, and the old key setting {@code oldSetting} opens what was sealed before keys had ids. */
    public static SecretCryptoService crypto(String oldSetting) {
        return new SecretCryptoService(ring(new MemoryDataKeyStore(), oldSetting));
    }

    /**
     * A value encrypted the way the gateway did before keys had ids (an {@code ENCv1:} value), with the old key setting
     * {@code oldSetting}: for tests that old values still open, read-only.
     */
    public static String encryptedBeforeKeyIds(String oldSetting, String plain) {
        try {
            byte[] key = java.security.MessageDigest.getInstance("SHA-256")
                    .digest(oldSetting.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            byte[] iv = new byte[12];
            new java.security.SecureRandom().nextBytes(iv);
            javax.crypto.Cipher c = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
            c.init(javax.crypto.Cipher.ENCRYPT_MODE, new javax.crypto.spec.SecretKeySpec(key, "AES"),
                    new javax.crypto.spec.GCMParameterSpec(128, iv));
            byte[] sealed = c.doFinal(plain.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            byte[] packed = java.nio.ByteBuffer.allocate(iv.length + sealed.length).put(iv).put(sealed).array();
            return SecretCryptoService.V1 + java.util.Base64.getEncoder().encodeToString(packed);
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }

    /** The old key's derived key for a purpose, as the gateway made it before keys had ids. */
    public static byte[] purposeKeyBeforeKeyIds(String oldSetting, String purpose) {
        try {
            byte[] key = java.security.MessageDigest.getInstance("SHA-256")
                    .digest(oldSetting.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            return KeyRing.hmac(key, purpose);
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException(e);
        }
    }
}
