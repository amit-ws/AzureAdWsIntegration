package com.ws.wsAgenticSecurityGateway.intent.model;

import com.fasterxml.jackson.annotation.JsonInclude;

import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.TreeSet;

/**
 * The values a scope input of a tool may take with no question to the person (build order step 84; engine plan M14):
 * the values an admin approved for it, or any value when an admin approved that. A scope shapes how wide a read is (a
 * period, a kind or a range of results), never what a call acts on, so a value outside the set that the request didn't
 * name either asks the person first rather than being refused.
 *
 * <p>Values compare as written, trimmed: {@code "compact"} and {@code " compact "} are one value, {@code "Compact"} is
 * another, since a tool may read them differently.
 *
 * @param any    true when an admin approved any value; a set that says so lists no values (a config pack or setup
 *               file that does both is refused)
 * @param values the approved values, trimmed, each once, in text order
 */
@JsonInclude(JsonInclude.Include.NON_DEFAULT)
public record ScopeSet(boolean any, List<String> values) {

    /** The most values one scope input may list. */
    public static final int MOST_VALUES = 50;
    /** The most characters one value may have. */
    public static final int MOST_CHARS = 100;

    /** Any value. */
    public static final ScopeSet ANY = new ScopeSet(true, List.of());

    public ScopeSet {
        TreeSet<String> kept = new TreeSet<>();
        if (values != null) {
            for (String v : values) {
                if (v != null && !v.isBlank()) {
                    kept.add(v.strip());
                }
            }
        }
        values = List.copyOf(kept);
    }

    /** These values. */
    public static ScopeSet of(Collection<String> values) {
        return new ScopeSet(false, values == null ? List.of() : new ArrayList<>(values));
    }

    /** Whether a call may give this value with no question: any value, or one of the values, as written, trimmed. */
    public boolean allows(String value) {
        if (value == null) {
            return false;
        }
        return any || values.contains(value.strip());
    }

    /** Whether it allows no value at all: then every value asks, as with no set. */
    public boolean empty() {
        return !any && values.isEmpty();
    }

    /**
     * Whether this set allows a value the other doesn't: wider when it takes any value and the other doesn't, or lists
     * a value the other lacks. A missing other allows nothing.
     */
    public boolean widerThan(ScopeSet other) {
        if (other == null || other.empty()) {
            return !empty();
        }
        if (other.any) {
            return false;
        }
        return any || !other.values.containsAll(values);
    }
}
