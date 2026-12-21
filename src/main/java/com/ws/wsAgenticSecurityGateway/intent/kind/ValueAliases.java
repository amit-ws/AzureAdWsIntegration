package com.ws.wsAgenticSecurityGateway.intent.kind;

import com.fasterxml.jackson.databind.JsonNode;

import java.text.Normalizer;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * A door's aliases (build order step 78): for each kind of value whose names may be read as values, the names people
 * use and the one value each means, as an admin approved them in the door's config pack. This is reference data: a
 * name the person types becomes a value only when it is listed here, so the value never comes from what the request
 * reader remembers. Each alias's value is also one of its own names, so the value typed in any case finds itself.
 *
 * <p>Names compare as people write them, not character for character: letters in any case, any run of spaces as one,
 * curly and straight apostrophes alike, and signs around the name left out ("Alphabet Inc." is "alphabet inc"). A name
 * typed with a trailing "'s" is also looked up without it.
 */
public final class ValueAliases {

    /** The most names one alias lists. */
    public static final int MAX_NAMES = 12;
    /** The longest a name or a value may be, in characters. */
    public static final int MAX_LENGTH = 60;
    /** A name: letters or digits first and last, with spaces, dots, ampersands, apostrophes and dashes between. */
    public static final Pattern NAME = Pattern.compile("^[\\p{L}\\p{N}](?:[\\p{L}\\p{N} .&'\\u2019-]{0,58}[\\p{L}\\p{N}.])?$");

    private static final Pattern SPACES = Pattern.compile("\\s+");
    private static final Pattern EDGES = Pattern.compile("^[^\\p{L}\\p{N}]+|[^\\p{L}\\p{N}]+$");

    /** No aliases at all. */
    public static final ValueAliases NONE = new ValueAliases(Map.of());

    private final Map<String, Map<String, String>> byKind;

    private ValueAliases(Map<String, Map<String, String>> byKind) {
        Map<String, Map<String, String>> copy = new LinkedHashMap<>();
        byKind.forEach((k, v) -> copy.put(k, Collections.unmodifiableMap(new LinkedHashMap<>(v))));
        this.byKind = Collections.unmodifiableMap(copy);
    }

    /** One approved alias: the kind it is for, the value it means and the names people use for it. */
    public record Alias(String kind, String value, List<String> names) {
        public Alias {
            names = names == null ? List.of() : List.copyOf(names);
        }

        /** The alias an item's body says, or empty when the body isn't one. */
        public static Optional<Alias> of(JsonNode body) {
            if (body == null || !body.path("kind").isTextual() || !body.path("value").isTextual()
                    || !body.path("names").isArray()) {
                return Optional.empty();
            }
            List<String> names = new java.util.ArrayList<>();
            for (JsonNode n : body.path("names")) {
                if (n.isTextual()) {
                    names.add(n.textValue());
                }
            }
            return Optional.of(new Alias(body.path("kind").textValue(), body.path("value").textValue(), names));
        }
    }

    /**
     * The aliases a door has in force, by kind. A name two aliases give different values is left out of both: it
     * means neither, so it is never read as one (the pack's checks refuse such a pack before approval).
     */
    public static ValueAliases of(List<Alias> aliases) {
        Map<String, Map<String, String>> byKind = new LinkedHashMap<>();
        Map<String, java.util.Set<String>> clashing = new LinkedHashMap<>();
        for (Alias a : aliases == null ? List.<Alias>of() : aliases) {
            if (a == null || a.kind() == null || a.value() == null) {
                continue;
            }
            Map<String, String> names = byKind.computeIfAbsent(a.kind(), k -> new LinkedHashMap<>());
            java.util.Set<String> clash = clashing.computeIfAbsent(a.kind(), k -> new java.util.HashSet<>());
            List<String> all = new java.util.ArrayList<>(a.names());
            all.add(a.value());
            for (String n : all) {
                String key = name(n);
                if (key.isEmpty() || clash.contains(key)) {
                    continue;
                }
                String had = names.putIfAbsent(key, a.value());
                if (had != null && !had.equals(a.value())) {
                    names.remove(key);
                    clash.add(key);
                }
            }
        }
        return new ValueAliases(byKind);
    }

    /** A name as it compares: see the class note. Empty for nothing. */
    public static String name(String written) {
        if (written == null) {
            return "";
        }
        String s = Normalizer.normalize(written, Normalizer.Form.NFKC).replace('’', '\'');
        s = SPACES.matcher(s).replaceAll(" ");
        s = EDGES.matcher(s).replaceAll("");
        return s.toLowerCase(Locale.ROOT);
    }

    /** The value an approved alias gives the name the person typed, for this kind, or empty when none does. */
    public Optional<String> valueOf(String kind, String typed) {
        Map<String, String> names = kind == null ? null : byKind.get(kind);
        if (names == null || names.isEmpty()) {
            return Optional.empty();
        }
        String key = name(typed);
        String v = names.get(key);
        if (v == null && key.endsWith("'s")) {
            v = names.get(key.substring(0, key.length() - 2).strip());
        }
        return Optional.ofNullable(v);
    }

    /** The names, as they compare, that give this value for this kind (its own name included), in the pack's order. */
    public java.util.List<String> namesOf(String kind, String value) {
        Map<String, String> names = kind == null ? null : byKind.get(kind);
        if (names == null || value == null) {
            return java.util.List.of();
        }
        java.util.List<String> out = new java.util.ArrayList<>();
        names.forEach((name, v) -> {
            if (v.equals(value)) {
                out.add(name);
            }
        });
        return out;
    }

    /** How many names the kind's aliases list (each value counted as one of its names). */
    public int count(String kind) {
        Map<String, String> names = kind == null ? null : byKind.get(kind);
        return names == null ? 0 : names.size();
    }

    /** The kinds that have aliases. */
    public java.util.Set<String> kinds() {
        return byKind.keySet();
    }

    @Override
    public boolean equals(Object o) {
        return o instanceof ValueAliases other && other.byKind.equals(byKind);
    }

    @Override
    public int hashCode() {
        return byKind.hashCode();
    }
}
