package com.ws.wsAgenticSecurityGateway.intent.pack;

import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.limit.DoorLimits;
import com.ws.wsAgenticSecurityGateway.intent.wording.WordingKey;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.function.ToIntFunction;

/**
 * The gateway's closed catalogues for config packs (build order step 46): the only names a pack may use for the texts
 * people read, the limits, the parts of a request form and the fields of an action. A name outside them is refused
 * by the validator, so a pack can never carry something the gateway would silently ignore or read another way. This
 * is the one place the engine names them; the literal-dispatch ratchet allows it.
 */
final class PackCatalog {

    private PackCatalog() {
    }

    /**
     * A text people read.
     *
     * @param fills the placeholders the gateway fills in, written {name} in the text
     * @param one   whether the text names a number, so it may have a wording for one ({@code textOne})
     */
    record Text(Set<String> fills, boolean one) {
    }

    /**
     * The texts the gateway shows, by key: the wording keys (build order step 52), each with the fills the gateway
     * fills in for it, the call nouns included.
     */
    static final Map<String, Text> TEXTS;

    static {
        Map<String, Text> t = new LinkedHashMap<>();
        for (WordingKey k : WordingKey.values()) {
            t.put(k.key(), new Text(k.allowedFills(), k.one()));
        }
        TEXTS = java.util.Collections.unmodifiableMap(t);
    }

    /** How a limit is counted. */
    enum Unit {
        /** In minutes. */
        MINUTES,
        /** In seconds (build order step 77). */
        SECONDS,
        /** In tokens (build order step 77). */
        TOKENS,
        /** In calls. */
        CALLS,
        /** In values of one of the pack's kinds, named by its plural. */
        VALUES
    }

    /**
     * A limit.
     *
     * @param unit    how it is counted
     * @param ceiling the gateway's own limit, which a pack may only lower
     */
    record Limit(Unit unit, ToIntFunction<IntentProperties> ceiling) {
    }

    /** The limits a pack may set, by key. */
    static final Map<String, Limit> LIMITS;

    static {
        Map<String, Limit> l = new LinkedHashMap<>();
        // One table of what each limit counts and its ceiling, kept with the limits themselves (build order step 62).
        for (String key : DoorLimits.KEYS) {
            Unit unit = switch (DoorLimits.unitOf(key)) {
                case VALUES -> Unit.VALUES;
                case CALLS -> Unit.CALLS;
                case MINUTES -> Unit.MINUTES;
                case SECONDS -> Unit.SECONDS;
                case TOKENS -> Unit.TOKENS;
            };
            l.put(key, new Limit(unit, p -> DoorLimits.ceilingOf(key, p)));
        }
        LIMITS = java.util.Collections.unmodifiableMap(l);
    }

    /** The gateway's own longest wait for a person's answer, which an approval may only shorten. */
    static int waitCeiling(IntentProperties p) {
        return minutes(p.getApprovalTtl());
    }

    /** The gateway's own most values one request may name, which a form's slot may only lower. */
    static int slotCeiling(IntentProperties p) {
        return p.getCapture().getMaxTargets();
    }

    private static int minutes(java.time.Duration d) {
        long m = d == null ? 0 : d.toMinutes();
        return (int) Math.min(Integer.MAX_VALUE, Math.max(0, m));
    }

    /** Whether a slot's values are of one of the pack's kinds. */
    enum Kinded {
        /** A slot of this role names its kind. */
        REQUIRED,
        /** A slot of this role takes its values from its action, never from a kind. */
        NONE
    }

    /**
     * A part of a request form.
     *
     * @param rules  the rules it may be read by
     * @param kinded whether it names a kind
     * @param plain  how people would name it in a sentence
     */
    record Role(Set<String> rules, Kinded kinded, String plain) {
    }

    /** The parts of a request a form may read, by role. */
    static final Map<String, Role> ROLES;

    static {
        Map<String, Role> r = new LinkedHashMap<>();
        r.put("target", new Role(Set.of("is"), Kinded.REQUIRED, "what it's about"));
        r.put("quantity", new Role(Set.of("exactly"), Kinded.REQUIRED, "a quantity"));
        r.put("amount", new Role(Set.of("at most"), Kinded.REQUIRED, "an amount"));
        r.put("recipient", new Role(Set.of("as typed"), Kinded.REQUIRED, "who it goes to"));
        r.put("direction", new Role(Set.of("exactly"), Kinded.NONE, "which way it goes"));
        r.put("new-value", new Role(Set.of("exactly"), Kinded.REQUIRED, "a new value"));
        r.put("audience", new Role(Set.of("is"), Kinded.REQUIRED, "who is told"));
        ROLES = java.util.Collections.unmodifiableMap(r);
    }

    /** The role of a slot that reads an amount of money from the request. */
    static final String AMOUNT = "amount";

    /**
     * Whether the gateway checks the amount a request names against what a tool is asked to move. Not yet: requests
     * keep no amount until the engine plan's M9 and M18, so until then a money action asks the person every time,
     * with or without an amount in its form.
     */
    static final boolean AMOUNTS_CHECKED = false;

    /** An action's lists of words: the words that ask for it, and the words that don't. */
    static final Set<String> ACTION_WORDS = Set.of("words", "notWords");
    /** The words that ask for an action. */
    static final String WORDS = "words";
    /** The words that look like asking for an action but don't. */
    static final String NOT_WORDS = "notWords";
    /** An action's lists of words by value, and the slot role each fills. */
    static final Map<String, String> ACTION_VALUES = Map.of("directions", "direction");
    /** An action's statement that it moves money. */
    static final String MONEY = "money";
    /** An action's effect. */
    static final String EFFECT = "effect";

    /** The parts of a request compared by size (build order step 61): their kind must be a number or an amount. */
    static final Set<String> SIZED_ROLES = Set.of("quantity", "amount");
    /** The formats a part compared by size may have. */
    static final Set<com.ws.wsAgenticSecurityGateway.intent.kind.ValueKind.Format> SIZED_FORMATS = Set.of(
            com.ws.wsAgenticSecurityGateway.intent.kind.ValueKind.Format.NUMBER,
            com.ws.wsAgenticSecurityGateway.intent.kind.ValueKind.Format.INTEGER,
            com.ws.wsAgenticSecurityGateway.intent.kind.ValueKind.Format.MONEY);
}
