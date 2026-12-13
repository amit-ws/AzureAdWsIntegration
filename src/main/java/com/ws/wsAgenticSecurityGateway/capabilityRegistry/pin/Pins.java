package com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Base64;

/**
 * The digests every pin is made of, and the one rule for what counts as declared.
 *
 * <ul>
 *   <li>{@code s256(b)}: base64url SHA-256 with no padding, 43 characters (the gateway's house fingerprint form).</li>
 *   <li>{@code pin} = s256 of the standard form ({@link Rfc8785}) of {"definition": D, "format": F}.</li>
 *   <li>{@code declared} = s256 of the standard form of {"definition": D, "format": F, "recorded": R} when something
 *       is recorded beside the definition (a server's version, a card's version and signatures); otherwise the pin.</li>
 * </ul>
 */
public final class Pins {

    private static final JsonNodeFactory NODES = JsonNodeFactory.instance;

    private Pins() {
    }

    /** base64url SHA-256 of bytes, no padding. */
    public static String s256(byte[] bytes) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(bytes);
            return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is not available", e);
        }
    }

    /** base64url SHA-256 of text's UTF-8 bytes, no padding. */
    public static String s256(String text) {
        return s256(text.getBytes(StandardCharsets.UTF_8));
    }

    /** The pin of a definition in a format. */
    public static String pin(PinFormat format, JsonNode definition) {
        ObjectNode wrapped = NODES.objectNode();
        wrapped.set("definition", definition);
        wrapped.put("format", format.tag());
        return s256(Rfc8785.bytes(wrapped));
    }

    /** The digest of a definition and what is recorded beside it; the pin itself when nothing is recorded. */
    public static String declared(PinFormat format, JsonNode definition, JsonNode recorded) {
        if (recorded == null || recorded.isNull() || recorded.isMissingNode()) {
            return pin(format, definition);
        }
        ObjectNode wrapped = NODES.objectNode();
        wrapped.set("definition", definition);
        wrapped.put("format", format.tag());
        wrapped.set("recorded", recorded);
        return s256(Rfc8785.bytes(wrapped));
    }

    /**
     * Puts a named member under the one rule for what counts as declared: a value that is null, absent, "" or [] is
     * left out; an object is kept whenever present, even {}; anything else (false and 0 included) is kept as it is.
     */
    public static void member(ObjectNode target, String name, JsonNode value) {
        if (isDeclared(value)) {
            target.set(name, value);
        }
    }

    /** Whether a value at a named member counts as declared under {@link #member}'s rule. */
    public static boolean isDeclared(JsonNode value) {
        if (value == null || value.isNull() || value.isMissingNode()) {
            return false;
        }
        if (value.isTextual() && value.textValue().isEmpty()) {
            return false;
        }
        return !(value.isArray() && value.isEmpty());
    }
}
