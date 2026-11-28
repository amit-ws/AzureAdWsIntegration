package com.ws.wsAgenticSecurityGateway.sts.model;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * The {@code task_ref} claim: the person's task sealed into a token the gateway issues (intent-authZ MVP, piece 6).
 * It holds exactly two values, the task's id and its fingerprint ({@code {id, s256}}), never the person's words.
 *
 * <p>One strict definition for both sides: {@code StsService} writes it with {@link #toClaim}, and the gateway reads it
 * back with {@link #fromClaim}, only from tokens its own STS issued. Anything that isn't exactly that shape is not a
 * task reference.
 */
public final class TaskRefClaim {

    /** The claim's name in the token. */
    public static final String NAME = "task_ref";

    static final String ID = "id";
    static final String S256 = "s256";

    /** An unpadded base64url SHA-256: 43 characters. */
    private static final Pattern S256_PATTERN = Pattern.compile("[A-Za-z0-9_-]{43}");

    /** A canonical UUID string: 36 characters. */
    private static final int UUID_LENGTH = 36;

    private TaskRefClaim() {
    }

    /** A task reference read from a token. */
    public record Value(UUID id, String s256) {
    }

    /**
     * The claim for a task, or {@code null} when the pair isn't well-formed (no id, or a fingerprint that isn't 43
     * base64url characters), so a bug can never seal a broken reference.
     */
    public static Map<String, Object> toClaim(UUID id, String s256) {
        if (id == null || s256 == null || !S256_PATTERN.matcher(s256).matches()) {
            return null;
        }
        Map<String, Object> claim = new LinkedHashMap<>();
        claim.put(ID, id.toString());
        claim.put(S256, s256);
        return Collections.unmodifiableMap(claim);
    }

    /**
     * The task reference in a claim value, or empty when it isn't exactly {@code {id, s256}}: a map with those two
     * keys and nothing else, a canonical lowercase UUID string and a 43-character base64url fingerprint. Never throws.
     */
    public static Optional<Value> fromClaim(Object claim) {
        if (!(claim instanceof Map<?, ?> map) || map.size() != 2) {
            return Optional.empty();
        }
        if (!(map.get(ID) instanceof String id) || !(map.get(S256) instanceof String s256)) {
            return Optional.empty();
        }
        if (id.length() != UUID_LENGTH || !S256_PATTERN.matcher(s256).matches()) {
            return Optional.empty();
        }
        UUID uuid;
        try {
            uuid = UUID.fromString(id);
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
        // UUID.fromString is lenient (case, short groups); only the exact canonical form counts.
        if (!uuid.toString().equals(id)) {
            return Optional.empty();
        }
        return Optional.of(new Value(uuid, s256));
    }
}
