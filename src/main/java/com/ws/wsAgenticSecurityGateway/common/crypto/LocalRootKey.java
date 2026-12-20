package com.ws.wsAgenticSecurityGateway.common.crypto;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;

/**
 * A root key the gateway reads itself, from a file or an environment variable: 32 random bytes that wrap data keys
 * with AES-256-GCM, the data key's id and tenant bound to the wrapped bytes. Its id is a keyed fingerprint (it says
 * which root wrapped a data key and gives nothing away about the key).
 */
final class LocalRootKey implements RootKey {

    static final int KEY_BYTES = 32;
    static final String PREFIX = "lw1:";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int IV_BYTES = 12;
    private static final int TAG_BITS = 128;

    private final Kind kind;
    private final String where;
    private final boolean development;
    private final SecretKey key;
    private final String id;
    private final SecureRandom random = new SecureRandom();

    LocalRootKey(Kind kind, String where, byte[] material, boolean development) {
        if (material == null || material.length != KEY_BYTES) {
            throw new IllegalArgumentException("A root key is 32 bytes");
        }
        this.kind = kind;
        this.where = where;
        this.development = development;
        this.key = new SecretKeySpec(material.clone(), "AES");
        this.id = idOf(material);
    }

    /** The id of a local root key: "local-" and 16 characters of a keyed fingerprint. */
    static String idOf(byte[] material) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(material, "HmacSHA256"));
            byte[] tag = mac.doFinal("ws-gateway-root-id/v1".getBytes(StandardCharsets.US_ASCII));
            return "local-" + Base64.getUrlEncoder().withoutPadding().encodeToString(tag).substring(0, 16);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA256 is not available", e);
        }
    }

    @Override
    public Kind kind() {
        return kind;
    }

    @Override
    public String where() {
        return where;
    }

    @Override
    public boolean development() {
        return development;
    }

    @Override
    public String id() {
        return id;
    }

    @Override
    public boolean opens(String rootKeyId) {
        return id.equals(rootKeyId);
    }

    @Override
    public Wrapped wrap(byte[] dataKey, byte[] context) {
        try {
            byte[] iv = new byte[IV_BYTES];
            random.nextBytes(iv);
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, iv));
            cipher.updateAAD(context);
            byte[] sealed = cipher.doFinal(dataKey);
            byte[] packed = ByteBuffer.allocate(iv.length + sealed.length).put(iv).put(sealed).array();
            return new Wrapped(PREFIX + Base64.getEncoder().encodeToString(packed), id);
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Couldn't wrap a data key", e);
        }
    }

    @Override
    public byte[] unwrap(String wrapped, String rootKeyId, byte[] context) {
        if (!opens(rootKeyId)) {
            throw new IllegalArgumentException("This data key was wrapped by another root key");
        }
        if (wrapped == null || !wrapped.startsWith(PREFIX)) {
            throw new IllegalArgumentException("This data key isn't wrapped the way a local root key wraps");
        }
        try {
            byte[] packed = Base64.getDecoder().decode(wrapped.substring(PREFIX.length()));
            if (packed.length <= IV_BYTES) {
                throw new IllegalArgumentException("This wrapped data key is too short");
            }
            Cipher cipher = Cipher.getInstance(TRANSFORMATION);
            cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(TAG_BITS, packed, 0, IV_BYTES));
            cipher.updateAAD(context);
            return cipher.doFinal(Arrays.copyOfRange(packed, IV_BYTES, packed.length));
        } catch (GeneralSecurityException | IllegalArgumentException e) {
            throw new IllegalArgumentException("This root key doesn't open the wrapped data key", e);
        }
    }
}
