package com.ws.wsAgenticSecurityGateway.intent.kind;

import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * The kinds of value a door's config pack has in force (build order step 61): the kind each part of a request is read
 * as (from the request forms in force), every kind in force by its key, and the door's time zone. The engine compares
 * the values a request names with the values a step carries through them, the way the business writes them.
 *
 * <p>A part with no kind (a door with no pack, or one whose form isn't in force) compares values only when they are
 * written exactly the same, reads nothing as a value of a kind and has no words for the person themself: the engine
 * never falls back to a built-in shape.
 *
 * @param byRole     the kind each part of a request is read as
 * @param byKey      every kind in force, by its key in the pack
 * @param zone       the door's time zone (UTC when it has none)
 * @param pack       the pack's name, or null
 * @param aliases    the names the door's approved aliases read as values (build order step 78)
 * @param directions the ways a change may go at the door, as its config pack's actions in force name them, in the
 *                   pack's order (build order step 79)
 * @param moneyTools the tools the door's config pack has an action in force that moves money rely on, by the name
 *                   agents see (build order step 101): a step through one of them moves money even when it doesn't
 *                   say how much
 * @param changeTools the change each tool makes, as the door's config pack calls it: the key of the one change in force
 *                   that relies on the tool, by the name agents see, so a card can say what its step does
 */
public record DoorKinds(Map<String, ValueKind> byRole, Map<String, ValueKind> byKey, ZoneId zone, String pack,
                        ValueAliases aliases, Set<String> directions, Set<String> moneyTools,
                        Map<String, String> changeTools) {

    /** What a request names: the values a step must be about. */
    public static final String TARGET = "target";
    /** How many, for an order or a booking. */
    public static final String QUANTITY = "quantity";
    /** How much, at most. */
    public static final String AMOUNT = "amount";
    /** Who it goes to. */
    public static final String RECIPIENT = "recipient";
    /** Build order step 84: what a change sets a value to ("move AI 202 to gate B12"). */
    public static final String NEW_VALUE = "new-value";
    /** Build order step 84: the group a send's server tells for what it acts on ("tell the crew of AI 202"). */
    public static final String AUDIENCE = "audience";

    /** No kinds: values compare only when written the same. */
    public static final DoorKinds NONE = new DoorKinds(Map.of(), Map.of(), ZoneOffset.UTC, null);

    /** A door's kinds with no aliases (every door before build order step 78). */
    public DoorKinds(Map<String, ValueKind> byRole, Map<String, ValueKind> byKey, ZoneId zone, String pack) {
        this(byRole, byKey, zone, pack, ValueAliases.NONE);
    }

    /** A door's kinds with no directions named (every door before build order step 79). */
    public DoorKinds(Map<String, ValueKind> byRole, Map<String, ValueKind> byKey, ZoneId zone, String pack,
                     ValueAliases aliases) {
        this(byRole, byKey, zone, pack, aliases, Set.of());
    }

    /** A door's kinds with no tools that move money named (every door before build order step 101). */
    public DoorKinds(Map<String, ValueKind> byRole, Map<String, ValueKind> byKey, ZoneId zone, String pack,
                     ValueAliases aliases, Set<String> directions) {
        this(byRole, byKey, zone, pack, aliases, directions, Set.of(), Map.of());
    }

    public DoorKinds {
        byRole = byRole == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(byRole));
        byKey = byKey == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(byKey));
        zone = zone == null ? ZoneOffset.UTC : zone;
        aliases = aliases == null ? ValueAliases.NONE : aliases;
        LinkedHashSet<String> ways = new LinkedHashSet<>();
        if (directions != null) {
            for (String d : directions) {
                if (d != null && !d.isBlank()) {
                    ways.add(d.strip());
                }
            }
        }
        directions = Collections.unmodifiableSet(ways);
        moneyTools = moneyTools == null ? Set.of() : Set.copyOf(moneyTools);
        changeTools = changeTools == null ? Map.of() : Map.copyOf(changeTools);
    }

    /** The same kinds with these approved aliases (build order step 78). */
    public DoorKinds withAliases(ValueAliases other) {
        return new DoorKinds(byRole, byKey, zone, pack, other, directions, moneyTools, changeTools);
    }

    /** The same kinds with these ways a change may go (build order step 79). */
    public DoorKinds withDirections(Set<String> ways) {
        return new DoorKinds(byRole, byKey, zone, pack, aliases, ways, moneyTools, changeTools);
    }

    /** The same kinds with these tools that move money (build order step 101). */
    public DoorKinds withMoneyTools(Set<String> tools) {
        return new DoorKinds(byRole, byKey, zone, pack, aliases, directions, tools, changeTools);
    }

    /** The same kinds with the change each of these tools makes. */
    public DoorKinds withChangeTools(Map<String, String> tools) {
        return new DoorKinds(byRole, byKey, zone, pack, aliases, directions, moneyTools, tools);
    }

    /** What the door's config pack calls the change this tool makes; empty when it names none, or more than one. */
    public Optional<String> changeThrough(String publicName) {
        return Optional.ofNullable(publicName == null ? null : changeTools.get(publicName));
    }

    /** Whether the door's config pack has an action in force that moves money through this tool (step 101). */
    public boolean movesMoney(String publicName) {
        return publicName != null && moneyTools.contains(publicName);
    }

    /**
     * The door's own name for the way a change goes, written in any case and with spaces around it (build order step
     * 79): one of the directions the door's config pack names, as the pack writes it. Empty for any other text, so
     * what an agent's call carries is never shown as it wrote it.
     */
    public Optional<String> direction(String written) {
        if (written == null) {
            return Optional.empty();
        }
        String w = written.strip();
        return directions.stream().filter(d -> d.equalsIgnoreCase(w)).findFirst();
    }

    /**
     * The value the door's approved aliases give a name the person typed, for this kind (build order step 78), or
     * empty when none does.
     */
    public Optional<String> alias(String kindKey, String typed) {
        return aliases.valueOf(kindKey, typed);
    }

    /** The same kinds read in another time zone. */
    public DoorKinds inZone(ZoneId other) {
        ZoneId z = other == null ? ZoneOffset.UTC : other;
        return z.equals(zone) ? this
                : new DoorKinds(byRole, byKey, z, pack, aliases, directions, moneyTools, changeTools);
    }

    /** The kind a part of a request is read as. */
    public Optional<ValueKind> of(String role) {
        return Optional.ofNullable(role == null ? null : byRole.get(role));
    }

    /** A kind in force, by its key. */
    public Optional<ValueKind> kind(String key) {
        return Optional.ofNullable(key == null ? null : byKey.get(key));
    }

    /** Whether any part has a kind. */
    public boolean any() {
        return !byRole.isEmpty();
    }

    /**
     * The key a value of a part compares by: its kind's key, or, for a part with no kind, the value as written
     * (trimmed). Null for a value that isn't one of the part's kind.
     */
    public String key(String role, String raw) {
        if (raw == null) {
            return null;
        }
        ValueKind k = byRole.get(role);
        if (k == null) {
            String t = raw.strip();
            return t.isEmpty() ? null : NO_KIND + t;
        }
        return k.read(raw, zone).map(ValueKind.Read::key).orElse(null);
    }

    /** How a value of a part reads, when it is one of the part's kind; empty for a part with no kind. */
    public Optional<ValueKind.Read> read(String role, String raw) {
        ValueKind k = byRole.get(role);
        return k == null ? Optional.empty() : k.read(raw, zone);
    }

    /**
     * How a value the request reader left out reads (build order step 67): as written, the way the reader read it, so a
     * name written in small letters ("Rome") is never taken for the code its capitals spell. Empty for a part with no
     * kind, or a value its kind can't read as written.
     */
    public Optional<ValueKind.Read> readAsWritten(String role, String raw) {
        ValueKind k = role == null ? null : byRole.get(role);
        return k == null || raw == null ? Optional.empty() : k.readAsWritten(raw, zone);
    }

    /** How big a value of a part is ({@link ValueKind#size}); empty for a part with no kind, or one not sized. */
    public Optional<java.math.BigDecimal> size(String role, String raw) {
        ValueKind k = byRole.get(role);
        return k == null || raw == null ? Optional.empty() : k.size(raw, zone);
    }

    /** Whether a value is one of a part's kind: never, for a part with no kind. */
    public boolean valid(String role, String raw) {
        return read(role, raw).isPresent();
    }

    /**
     * Whether two values of a part are the same: by the part's kind, or written exactly the same (trimmed) for a part
     * with no kind. A value that isn't one of the kind matches nothing.
     */
    public boolean same(String role, String a, String b) {
        String x = key(role, a);
        return x != null && x.equals(key(role, b));
    }

    /**
     * Whether two values of a part are of the same type, so that words pointing at one of them ("that order") could
     * mean the other (build order step 113): as the part's kind tells its values apart; a kind that doesn't has one
     * type, and a value it can't tell counts as any type.
     *
     * @param a a value's key, as {@link #key} gives it
     * @param b another's
     */
    public boolean sameType(String role, String a, String b) {
        ValueKind k = byRole.get(role);
        if (k == null) {
            return true;
        }
        Optional<String> x = k.typeOf(a);
        Optional<String> y = k.typeOf(b);
        return x.isEmpty() || y.isEmpty() || x.get().equals(y.get());
    }

    /**
     * The word for one value of a part (build order step 113): its type where the part's kind tells its values apart
     * ("ticket"), else the kind's own word for one ("record").
     */
    public String typeWord(String role, String key) {
        ValueKind k = byRole.get(role);
        return k == null ? "value" : k.typeOf(key).orElseGet(k::one);
    }

    /**
     * The door's own words for its values (build order step 113), in small letters: every kind's
     * ({@link ValueKind#nouns()}). They say what sort of thing is meant ("that ticket"), never which one.
     */
    public Set<String> nouns() {
        Set<String> out = new LinkedHashSet<>();
        byRole.values().forEach(k -> out.addAll(k.nouns()));
        byKey.values().forEach(k -> out.addAll(k.nouns()));
        return out;
    }

    /** Whether a value is one of the words a part's kind has for the person themself ("me"). */
    public boolean isSelf(String role, String raw) {
        ValueKind k = byRole.get(role);
        return k != null && k.isSelf(raw);
    }

    /** How a value of a part is shown: its kind's shown form, or the value as written (trimmed). */
    public String shown(String role, String raw) {
        if (raw == null) {
            return null;
        }
        return read(role, raw).map(ValueKind.Read::shown).orElse(raw.strip());
    }

    /** Marks a key read with no kind, so it can never equal a kind's key. */
    private static final String NO_KIND = "\u0000";
}
