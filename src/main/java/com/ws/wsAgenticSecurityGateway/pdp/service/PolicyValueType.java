package com.ws.wsAgenticSecurityGateway.pdp.service;

import java.util.Collection;
import java.util.List;

/**
 * What kind of value a policy reads, and so how it may be compared (engine plan M6). The save check holds every
 * condition to it, the way a policy schema is checked when a policy is written: a value no step could ever have, or a
 * comparison that can't work on that kind of value, is refused with a plain reason instead of never matching.
 *
 * @param kind  the kind of value
 * @param words for {@link Kind#WORDS}: every value it can have, written exactly; otherwise empty
 * @param min   for {@link Kind#NUMBER}: the smallest value it can have, or null
 * @param max   for {@link Kind#NUMBER}: the largest value it can have, or null
 */
public record PolicyValueType(Kind kind, List<String> words, Long min, Long max) {

    /** The kinds of value. */
    public enum Kind {
        /** true or false. */
        YES_NO,
        /** A whole number. */
        NUMBER,
        /** One of a fixed set of words. */
        WORDS,
        /** Free text. */
        TEXT,
        /** A list of items (an agent's roles or groups): only {@code .contains("item")} reads it. */
        LIST
    }

    public static final PolicyValueType YES_NO = new PolicyValueType(Kind.YES_NO, List.of(), null, null);
    public static final PolicyValueType NUMBER = new PolicyValueType(Kind.NUMBER, List.of(), null, null);
    public static final PolicyValueType TEXT = new PolicyValueType(Kind.TEXT, List.of(), null, null);
    public static final PolicyValueType LIST = new PolicyValueType(Kind.LIST, List.of(), null, null);

    public PolicyValueType {
        if (kind == null) {
            throw new IllegalArgumentException("A value's kind is required");
        }
        words = words == null ? List.of() : List.copyOf(words);
        if (kind == Kind.WORDS && words.isEmpty()) {
            throw new IllegalArgumentException("A value of fixed words needs its words");
        }
    }

    /** One of these words, written exactly. */
    public static PolicyValueType words(Collection<String> words) {
        return new PolicyValueType(Kind.WORDS, List.copyOf(words), null, null);
    }

    /** A whole number from {@code min} to {@code max} (either may be null: no limit that side). */
    public static PolicyValueType number(Long min, Long max) {
        return new PolicyValueType(Kind.NUMBER, List.of(), min, max);
    }
}
