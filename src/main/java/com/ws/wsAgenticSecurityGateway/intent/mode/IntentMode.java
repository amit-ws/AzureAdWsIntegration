package com.ws.wsAgenticSecurityGateway.intent.mode;

import java.util.Arrays;
import java.util.Locale;
import java.util.Optional;
import java.util.stream.Collectors;

/**
 * The intent state a step runs in. Off: the gateway decides exactly as it did before intent existed. Watch only: the
 * person's request is read and the intent rules decide too, but only to record what On would have done; the decision
 * that counts is Off's, and the person sees what Off shows. On: the person's request is read and the intent rules
 * decide with the stored policies.
 *
 * <p>The declaration order is the strictness order, least strict first. Stored as the names (OFF, WATCH, ON), never by
 * position.
 */
public enum IntentMode {
    OFF, WATCH, ON;

    /** Whether a step in this state reads the person's request (capture, task, facts). */
    public boolean readsRequest() {
        return this != OFF;
    }

    /** Whether the intent rules' answer counts in this state (holds, refusals). */
    public boolean enforces() {
        return this == ON;
    }

    /** The name used in records and settings: "off", "watch" or "on". */
    public String wire() {
        return name().toLowerCase(Locale.ROOT);
    }

    /**
     * A state from a setting or a record: trims, any case; "watch_only" (and "watch-only") also mean Watch only. Empty
     * for anything else, including blank.
     */
    public static Optional<IntentMode> parse(String s) {
        if (s == null || s.isBlank()) {
            return Optional.empty();
        }
        String v = s.trim().toUpperCase(Locale.ROOT);
        if (v.equals("WATCH_ONLY") || v.equals("WATCH-ONLY")) {
            return Optional.of(WATCH);
        }
        for (IntentMode m : values()) {
            if (m.name().equals(v)) {
                return Optional.of(m);
            }
        }
        return Optional.empty();
    }

    /** The stricter of the two (a null counts as the least strict). */
    public static IntentMode stricter(IntentMode a, IntentMode b) {
        if (a == null) {
            return b;
        }
        if (b == null) {
            return a;
        }
        return a.ordinal() >= b.ordinal() ? a : b;
    }

    /** The accepted values for a setting, for its error message: "off, watch or on". */
    public static String choices() {
        String[] names = Arrays.stream(values()).map(IntentMode::wire).toArray(String[]::new);
        if (names.length == 1) {
            return names[0];
        }
        return Arrays.stream(names, 0, names.length - 1).collect(Collectors.joining(", "))
                + " or " + names[names.length - 1];
    }
}
