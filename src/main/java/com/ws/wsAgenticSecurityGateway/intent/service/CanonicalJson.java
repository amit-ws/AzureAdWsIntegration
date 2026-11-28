package com.ws.wsAgenticSecurityGateway.intent.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.json.JsonMapper;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

/**
 * One canonical JSON form and one fingerprint format, used for tasks and (later) for call arguments.
 *
 * <p><b>Canonical form:</b> keys sorted at every level, no whitespace, lists in their given order, null values kept.
 * The same content always gives the same bytes, whatever order it was built in. This is deterministic, not a full
 * RFC 8785 implementation; that's enough because a stored task is only ever re-hashed from its own stored bytes,
 * never re-serialized.
 *
 * <p><b>Fingerprint:</b> unpadded base64url SHA-256 (43 characters), the design's {@code *_s256} format.
 */
public final class CanonicalJson {

    private static final ObjectMapper MAPPER = JsonMapper.builder()
            .enable(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS)
            .disable(SerializationFeature.INDENT_OUTPUT)
            .build();

    private CanonicalJson() {
    }

    /**
     * The canonical bytes of any value Jackson can write (maps, lists, records, strings, numbers, booleans, null).
     * The value is first turned into plain maps and lists, so records and nested objects get sorted keys too.
     */
    public static byte[] bytes(Object value) {
        try {
            Object plain = MAPPER.readValue(MAPPER.writeValueAsBytes(value), Object.class);
            return MAPPER.writeValueAsBytes(plain);
        } catch (IOException e) {
            throw new IllegalArgumentException("Value can't be written as canonical JSON: " + e.getMessage(), e);
        }
    }

    /** Fingerprint of bytes: unpadded base64url SHA-256. */
    public static String s256(byte[] bytes) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }

    /** Fingerprint of text, hashed as its UTF-8 bytes. */
    public static String s256(String text) {
        return s256(text.getBytes(StandardCharsets.UTF_8));
    }
}
