package com.ws.wsAgenticSecurityGateway.intent.limit;

import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The request limits of one door (build order step 62): how many values one request may name, how many values an open
 * request may look up without naming them, how many steps one request may take per value it names and in all, and how
 * long a request that only reads, or one that may change or send something, lasts.
 *
 * <p>Each limit is the door's config pack's, when an admin approved it there, and never more than the gateway's own
 * (its ceiling, set in the deployment); a door whose pack doesn't set one uses the gateway's own. Immutable.
 */
public final class DoorLimits {

    /** How many values one request may name. */
    public static final String NAMED_MOST = "named-most";
    /** How many values one request may ask the person to add (build order step 69). */
    public static final String OPEN_ROOM = "open-room";
    /** How many steps one request may take for each value it names. */
    public static final String CALLS_PER_VALUE = "calls-per-value";
    /** How many steps one request may take in all. */
    public static final String CALLS_PER_REQUEST = "calls-per-request";
    /** How long a request that only reads lasts, in minutes. */
    public static final String READ_LIFETIME = "read-request-lifetime";
    /** How long a request that may change or send something lasts, in minutes. */
    public static final String CHANGE_LIFETIME = "change-request-lifetime";

    /**
     * How long the request reader may take to read one message, in seconds (build order step 77): the budget of the
     * door's request form. A read that takes longer falls back to the safe defaults.
     */
    public static final String READ_SECONDS = "read-seconds";
    /**
     * How much the request reader may write for one message, in tokens (build order step 77): the budget of the door's
     * request form. An answer that needs more doesn't fit, and the read falls back to the safe defaults.
     */
    public static final String READ_TOKENS = "read-tokens";

    /** The limits a pack may set, in the order screens list them. */
    public static final List<String> KEYS = List.of(NAMED_MOST, OPEN_ROOM, CALLS_PER_VALUE, CALLS_PER_REQUEST,
            READ_LIFETIME, CHANGE_LIFETIME, READ_SECONDS, READ_TOKENS);

    /** What a limit counts. */
    public enum Unit {
        /** Values of one of the pack's kinds. */
        VALUES,
        /** Steps. */
        CALLS,
        /** Minutes. */
        MINUTES,
        /** Seconds (build order step 77). */
        SECONDS,
        /** Tokens: the pieces of words a model writes (build order step 77). */
        TOKENS
    }

    /**
     * One limit as it applies at a door.
     *
     * @param key      the limit's key
     * @param value    the limit that applies: the pack's, never above the ceiling, or else the gateway's own
     * @param ceiling  the gateway's own limit, which a pack may only lower
     * @param fromPack whether the door's pack set it (an approved item); false: the gateway's own
     */
    public record Applied(String key, int value, int ceiling, boolean fromPack) {
    }

    private final Map<String, Applied> byKey;
    private final Duration readLifetime;
    private final Duration changeLifetime;

    private DoorLimits(Map<String, Applied> byKey, Duration readLifetime, Duration changeLifetime) {
        this.byKey = Collections.unmodifiableMap(byKey);
        this.readLifetime = readLifetime;
        this.changeLifetime = changeLifetime;
    }

    /** What a limit counts, or null for a key that isn't a limit. */
    public static Unit unitOf(String key) {
        if (key == null) {
            return null;
        }
        return switch (key) {
            case NAMED_MOST, OPEN_ROOM -> Unit.VALUES;
            case CALLS_PER_VALUE, CALLS_PER_REQUEST -> Unit.CALLS;
            case READ_LIFETIME, CHANGE_LIFETIME -> Unit.MINUTES;
            case READ_SECONDS -> Unit.SECONDS;
            case READ_TOKENS -> Unit.TOKENS;
            default -> null;
        };
    }

    /** The gateway's own limit for a key, which a pack may only lower; 0 for a key that isn't a limit. */
    public static int ceilingOf(String key, IntentProperties p) {
        if (key == null || p == null) {
            return 0;
        }
        return switch (key) {
            case NAMED_MOST -> p.getCapture() == null ? 0 : p.getCapture().getMaxTargets();
            case OPEN_ROOM -> p.getOpenTargetLimit();
            case CALLS_PER_VALUE -> p.getPerTargetCalls();
            case CALLS_PER_REQUEST -> p.getMaxCalls();
            case READ_LIFETIME -> minutes(p.getReadTaskTtl());
            case CHANGE_LIFETIME -> minutes(p.getWriteTaskTtl());
            case READ_SECONDS -> p.getCapture() == null ? 0 : seconds(p.getCapture().getTimeout());
            case READ_TOKENS -> p.getCapture() == null ? 0 : Math.max(0, p.getCapture().getMaxOutputTokens());
            default -> 0;
        };
    }

    /** Every door's limits when no pack sets any: the gateway's own. */
    public static DoorLimits gateway(IntentProperties p) {
        return of(p, Map.of());
    }

    /** These limits, or the gateway's own when there are none. */
    public static DoorLimits orGateway(DoorLimits limits, IntentProperties p) {
        return limits != null ? limits : gateway(p);
    }

    /**
     * A door's limits: each value its pack set, kept only when it is a whole number of at least one, and never above
     * the gateway's ceiling; every other limit is the gateway's own.
     *
     * @param fromPack the values the door's approved limit items set, by key
     */
    public static DoorLimits of(IntentProperties p, Map<String, Integer> fromPack) {
        Map<String, Integer> set = fromPack == null ? Map.of() : fromPack;
        Map<String, Applied> out = new LinkedHashMap<>();
        for (String key : KEYS) {
            int ceiling = ceilingOf(key, p);
            Integer v = set.get(key);
            boolean usable = v != null && v >= 1 && ceiling >= 1;
            out.put(key, new Applied(key, usable ? Math.min(v, ceiling) : ceiling, ceiling, usable));
        }
        Duration readAtMost = p == null || p.getReadTaskTtl() == null ? Duration.ZERO : p.getReadTaskTtl();
        Duration changeAtMost = p == null || p.getWriteTaskTtl() == null ? Duration.ZERO : p.getWriteTaskTtl();
        return new DoorLimits(out, lifetime(out.get(READ_LIFETIME), readAtMost),
                lifetime(out.get(CHANGE_LIFETIME), changeAtMost));
    }

    /** A pack's minutes, never longer than the gateway's own lifetime; the gateway's own when the pack sets none. */
    private static Duration lifetime(Applied a, Duration gatewayOwn) {
        if (a == null || !a.fromPack()) {
            return gatewayOwn;
        }
        Duration set = Duration.ofMinutes(a.value());
        return set.compareTo(gatewayOwn) < 0 ? set : gatewayOwn;
    }

    private static int minutes(Duration d) {
        long m = d == null ? 0 : d.toMinutes();
        return (int) Math.min(Integer.MAX_VALUE, Math.max(0, m));
    }

    /** Whole seconds, rounded down: a pack may set no more than the gateway's own time. */
    private static int seconds(Duration d) {
        long s = d == null ? 0 : d.getSeconds();
        return (int) Math.min(Integer.MAX_VALUE, Math.max(0, s));
    }

    /** One limit as it applies here; null for a key that isn't a limit. */
    public Applied get(String key) {
        return byKey.get(key);
    }

    /** Every limit as it applies here, in {@link #KEYS} order. */
    public List<Applied> all() {
        return new ArrayList<>(byKey.values());
    }

    /** How many values one request may name. */
    public int namedMost() {
        return byKey.get(NAMED_MOST).value();
    }

    /** How many values one request may ask the person to add (build order step 69). */
    public int openRoom() {
        return byKey.get(OPEN_ROOM).value();
    }

    /** How many steps one request may take for each value it names. */
    public int callsPerValue() {
        return byKey.get(CALLS_PER_VALUE).value();
    }

    /** How many steps one request may take in all. */
    public int callsPerRequest() {
        return byKey.get(CALLS_PER_REQUEST).value();
    }

    /** How long a request that only reads lasts. */
    public Duration readLifetime() {
        return readLifetime;
    }

    /** How long a request that may change or send something lasts. */
    public Duration changeLifetime() {
        return changeLifetime;
    }

    /** The lifetime of a request: the shorter one when it may change or send something. */
    public Duration lifetime(boolean changesOrSends) {
        return changesOrSends ? changeLifetime : readLifetime;
    }

    /**
     * The step allowance of a request that names this many values (at least one counts): so many steps per value, never
     * more than the most in all, plus each allowance a person added by answering Continue.
     */
    public long allowance(int named, int grants) {
        long base = Math.min(callsPerRequest(), (long) callsPerValue() * Math.max(1, named));
        return base * (1L + Math.max(0, grants));
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof DoorLimits d && byKey.equals(d.byKey) && readLifetime.equals(d.readLifetime)
                && changeLifetime.equals(d.changeLifetime);
    }

    @Override
    public int hashCode() {
        return byKey.hashCode();
    }

    @Override
    public String toString() {
        return "DoorLimits" + byKey.values();
    }
}
