package com.ws.wsAgenticSecurityGateway.sts.model;

import java.time.Instant;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * Build order step 89: the {@code ws_approval} claim, sealed into the token an approved step runs with and into every
 * token the gateway mints for the steps that run causes (the other agent's own steps, when the approved step handed
 * work to it). It names the card the person approved ({@code ref}), the fingerprint of the exact call approved on it
 * ({@code call}, never its values) and when the approved run ends ({@code until}, in seconds since the epoch: two
 * minutes after the person's yes was claimed). Modelled on transaction tokens: what was approved travels with the call
 * chain, and no agent can change it, because only the gateway signs the token.
 *
 * <p>One strict definition for both sides, as for {@link TaskRefClaim}: anything that isn't exactly that shape is not
 * an approval.
 */
public final class ApprovalClaim {

    /** The claim's name in the token. */
    public static final String NAME = "ws_approval";

    static final String REF = "ref";
    static final String CALL = "call";
    static final String UNTIL = "until";

    /** An unpadded base64url HMAC-SHA256: 43 characters. */
    private static final Pattern FINGERPRINT = Pattern.compile("[A-Za-z0-9_-]{43}");

    /** A canonical UUID string: 36 characters. */
    private static final int UUID_LENGTH = 36;

    private ApprovalClaim() {
    }

    /**
     * An approval: the card the person approved, the fingerprint of the call approved on it, and when the approved run
     * ends, in seconds since the epoch.
     */
    public record Value(UUID ref, String call, long until) {
        public Value {
            Objects.requireNonNull(ref, "ref");
            if (call == null || !FINGERPRINT.matcher(call).matches()) {
                throw new IllegalArgumentException("call must be a fingerprint");
            }
            if (until <= 0) {
                throw new IllegalArgumentException("until must be a time");
            }
        }

        /** When the approved run ends. */
        public Instant untilInstant() {
            return Instant.ofEpochSecond(until);
        }
    }

    /** The claim for an approval, or {@code null} for none. */
    public static Map<String, Object> toClaim(Value v) {
        if (v == null) {
            return null;
        }
        Map<String, Object> claim = new LinkedHashMap<>();
        claim.put(REF, v.ref().toString());
        claim.put(CALL, v.call());
        claim.put(UNTIL, v.until());
        return Collections.unmodifiableMap(claim);
    }

    /**
     * The approval in a claim value, or empty when it isn't exactly {@code {ref, call, until}}: a map with those three
     * keys and nothing else, a canonical lowercase UUID string, a 43-character base64url fingerprint and a whole
     * positive number of seconds. Never throws.
     */
    public static Optional<Value> fromClaim(Object claim) {
        if (!(claim instanceof Map<?, ?> map) || map.size() != 3) {
            return Optional.empty();
        }
        if (!(map.get(REF) instanceof String ref) || !(map.get(CALL) instanceof String call)
                || !(map.get(UNTIL) instanceof Number until)) {
            return Optional.empty();
        }
        if (ref.length() != UUID_LENGTH || !FINGERPRINT.matcher(call).matches()) {
            return Optional.empty();
        }
        long seconds = until.longValue();
        if (seconds <= 0 || until.doubleValue() != (double) seconds) {
            return Optional.empty();
        }
        UUID uuid;
        try {
            uuid = UUID.fromString(ref);
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
        // UUID.fromString is lenient (case, short groups); only the exact canonical form counts.
        if (!uuid.toString().equals(ref)) {
            return Optional.empty();
        }
        return Optional.of(new Value(uuid, call, seconds));
    }
}
