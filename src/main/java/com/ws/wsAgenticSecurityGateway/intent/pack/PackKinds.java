package com.ws.wsAgenticSecurityGateway.intent.pack;

import com.fasterxml.jackson.databind.JsonNode;
import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueAliases;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueKind;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * A config pack's kinds as the gateway reads values with them (build order step 61): each KIND item as a
 * {@link ValueKind}, with whether its values can be told apart in any text, and what people write for it, for the
 * pack's checks.
 */
public final class PackKinds {

    /** The longest fixed start that makes a code stand out. */
    static final int PREFIX_MOST = 10;
    /** A fixed start at least this long makes a code stand out. */
    static final int PREFIX_LEAST = 2;

    private PackKinds() {
    }

    /** A kind item as the gateway reads values with it. Throws when its body isn't a kind this version reads. */
    public static ValueKind kind(String key, String title, JsonNode body) {
        Strong s = strength(body);
        return ValueKind.of(key, title, body, s.strong() ? ValueKind.Strength.STRONG : ValueKind.Strength.WEAK,
                s.why());
    }

    /**
     * The ways a change may go at a door (build order step 79): each direction these action bodies give at least one
     * word for, on an action that changes something, in their order. A direction with no words can't be read, so it
     * isn't one.
     *
     * @param actions the bodies of the actions in force
     */
    public static Set<String> directions(List<JsonNode> actions) {
        Set<String> out = new LinkedHashSet<>();
        for (JsonNode a : actions) {
            if (a == null || !Clause.Effect.CHANGE.name().equals(a.path(PackCatalog.EFFECT).asText(""))) {
                continue;
            }
            JsonNode ways = a.path("directions");
            if (!ways.isObject()) {
                continue;
            }
            ways.fields().forEachRemaining(way -> {
                if (!way.getValue().isArray()) {
                    return;
                }
                for (JsonNode word : way.getValue()) {
                    if (word.isTextual() && !word.asText().isBlank()) {
                        out.add(way.getKey());
                        break;
                    }
                }
            });
        }
        return out;
    }

    /** A kind item as the gateway reads values with it. */
    static ValueKind kind(PackFile.Item item) {
        return kind(item.key(), item.title(), item.body());
    }

    /**
     * A door's kinds, and the kind each part of a request is read as by these request forms: the first form to name a
     * part with a kind decides it (the pack's checks refuse two forms that read one part as different kinds). A form
     * that names a kind not given here reads that part as no kind. In UTC until the door's time zone is put in.
     *
     * @param byKey the kinds in force, by key
     * @param forms the bodies of the request forms in force
     * @param pack  the config pack's name
     */
    public static DoorKinds doorKinds(Map<String, ValueKind> byKey, List<JsonNode> forms, String pack) {
        Map<String, ValueKind> byRole = new LinkedHashMap<>();
        for (JsonNode form : forms) {
            if (form == null) {
                continue;
            }
            for (JsonNode slot : form.path("slots")) {
                String role = slot.path("role").asText(null);
                ValueKind k = byKey.get(slot.path("kind").asText(""));
                if (role != null && k != null) {
                    byRole.putIfAbsent(role, k);
                }
            }
        }
        return new DoorKinds(byRole, byKey, ZoneOffset.UTC, pack);
    }

    /**
     * The aliases these item bodies give (build order step 78): each for one of these kinds whose names may be read as
     * values, and giving a value written as that kind writes it. Any other is left out, so it gives nothing.
     *
     * @param byKey  the kinds in force, by key
     * @param bodies the bodies of the aliases in force
     */
    public static ValueAliases aliases(Map<String, ValueKind> byKey, List<JsonNode> bodies) {
        List<ValueAliases.Alias> out = new java.util.ArrayList<>();
        for (JsonNode b : bodies) {
            ValueAliases.Alias.of(b).ifPresent(a -> {
                ValueKind k = byKey.get(a.kind());
                if (k != null && k.nameMayBeRead() && k.readAsWritten(a.value(), ZoneOffset.UTC).isPresent()) {
                    out.add(a);
                }
            });
        }
        return ValueAliases.of(out);
    }

    /** Whether a kind's values stand out in any text, and why. */
    record Strong(boolean strong, String why) {
    }

    /**
     * Whether a kind's values can be told apart in any text: a fixed pattern (an email address, a date or a time), or a
     * code whose every value has digits and something else, or that always starts with the same two or more
     * characters. Numbers, amounts, choices and codes that could be ordinary words are compared only where a tool
     * names them.
     */
    static Strong strength(JsonNode body) {
        ValueKind.Format format = format(body);
        if (format == null) {
            return new Strong(false, null);
        }
        if (ValueKind.fixedPattern(format)) {
            return new Strong(true, "its pattern is fixed");
        }
        if (format != ValueKind.Format.CODE) {
            return new Strong(false, null);
        }
        try {
            ShapeAutomaton a = ShapeAutomaton.of(text(body, "shape"), body.path("capitals").asBoolean(false));
            ShapeAutomaton.Overlap noDigit = ShapeAutomaton.overlap(a, ShapeAutomaton.ofTrusted("^[^0-9]+$"));
            ShapeAutomaton.Overlap onlyDigits = ShapeAutomaton.overlap(a, ShapeAutomaton.ofTrusted("^[0-9]+$"));
            if (!noDigit.gaveUp() && !onlyDigits.gaveUp() && !noDigit.overlaps() && !onlyDigits.overlaps()) {
                return new Strong(true, "every value has digits and letters or signs");
            }
            String prefix = a.commonPrefix(PREFIX_MOST);
            if (prefix.length() >= PREFIX_LEAST) {
                return new Strong(true, "every value starts with \"" + prefix + "\"");
            }
        } catch (ShapeAutomaton.Unsafe e) {
            return new Strong(false, null); // the pack's checks refuse it
        }
        return new Strong(false, null);
    }

    /**
     * What people write for a kind's values, for the overlap check: a code's shape with its separators, or the written
     * form of one of the gateway's formats. Null when there is nothing to check (a format the version doesn't read).
     *
     * @throws ShapeAutomaton.Unsafe when a code's shape is outside the safe set
     */
    static ShapeAutomaton written(JsonNode body) {
        ValueKind.Format format = format(body);
        if (format == null) {
            return null;
        }
        boolean capitals = body.path("capitals").asBoolean(false);
        if (format == ValueKind.Format.CODE) {
            return ShapeAutomaton.written(text(body, "shape"), capitals, text(body, "separators"));
        }
        String shape = ValueKind.writtenShape(format, null,
                body.path("digitsBeforePointMost").isInt() ? body.path("digitsBeforePointMost").intValue() : null,
                text(body, "currency"), choices(body));
        return shape == null ? null : ShapeAutomaton.ofTrusted(shape, ValueKind.writtenInCapitals(format, capitals));
    }

    static ValueKind.Format format(JsonNode body) {
        if (text(body, "shape") != null) {
            return ValueKind.Format.CODE;
        }
        return ValueKind.Format.of(text(body, "format")).orElse(null);
    }

    static Map<String, List<String>> choices(JsonNode body) {
        JsonNode c = body.path("choices");
        if (!c.isObject()) {
            return null;
        }
        Map<String, List<String>> out = new LinkedHashMap<>();
        for (Iterator<Map.Entry<String, JsonNode>> it = c.fields(); it.hasNext(); ) {
            Map.Entry<String, JsonNode> e = it.next();
            List<String> words = new ArrayList<>();
            e.getValue().forEach(w -> words.add(w.asText()));
            out.put(e.getKey(), words);
        }
        return out;
    }

    private static String text(JsonNode n, String field) {
        JsonNode v = n == null ? null : n.get(field);
        return v != null && v.isTextual() ? v.textValue() : null;
    }
}
