package com.ws.wsAgenticSecurityGateway.intent.mode;

import java.util.Arrays;
import java.util.Locale;
import java.util.Optional;
import java.util.stream.Collectors;

/**
 * The intent state a step runs in. Off: the gateway decides exactly as it did before intent existed. On: the person's
 * request is read and the intent rules decide with the stored policies.
 *
 * <p>The declaration order is the strictness order, least strict first. Stored as the names (OFF, ON), never by
 * position.
 */
public enum IntentMode {
    OFF, ON;

    /** Whether a step in this state reads the person's request (capture, task, facts). */
    public boolean readsRequest() {
        return this != OFF;
    }

    /** Whether the intent rules' answer counts in this state (holds, refusals). */
    public boolean enforces() {
        return this == ON;
    }

    /** The name used in records and settings: "off" or "on". */
    public String wire() {
        return name().toLowerCase(Locale.ROOT);
    }

    /** A state from a setting or a record: trims, any case. Empty for anything else, including blank. */
    public static Optional<IntentMode> parse(String s) {
        if (s == null || s.isBlank()) {
            return Optional.empty();
        }
        String v = s.trim().toUpperCase(Locale.ROOT);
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

    /** The accepted values for a setting, for its error message: "off or on". */
    public static String choices() {
        String[] names = Arrays.stream(values()).map(IntentMode::wire).toArray(String[]::new);
        if (names.length == 1) {
            return names[0];
        }
        return Arrays.stream(names, 0, names.length - 1).collect(Collectors.joining(", "))
                + " or " + names[names.length - 1];
    }
}
