package com.ws.wsAgenticSecurityGateway.intent.pack;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueKind;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

/**
 * What a config pack item says, in plain lines for the admin who approves it (build order step 45). Every line is
 * worked out from the item's content itself, never from text the pack's writer added beside it, so what an admin reads
 * is what they approve. Names of other items (an action, a kind) are shown by their titles.
 */
public final class PackSays {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    /** The gateway's own units, each with the word for one of it (build order step 62). */
    private static final Map<String, String> OWN_ONES = Map.of("values", "value", "calls", "call", "minutes", "minute",
            "seconds", "second", "tokens", "token");

    private PackSays() {
    }

    /**
     * The lines for one item.
     *
     * @param titles the titles of the door's items, by section and key ({@code "KIND/x"})
     */
    public static List<String> lines(PackSection section, String bodyJson, Map<String, String> titles) {
        return lines(section, bodyJson, titles, Map.of());
    }

    /**
     * The lines for one item, with the titles of the door's kinds by their plural, so a limit of 1 reads "1 flight".
     *
     * @param titles     the titles of the door's items, by section and key ({@code "KIND/x"})
     * @param kindTitles the titles of the door's kinds, by the plural they are counted in ({@code "flights"})
     */
    public static List<String> lines(PackSection section, String bodyJson, Map<String, String> titles,
                                     Map<String, String> kindTitles) {
        JsonNode b;
        try {
            b = MAPPER.readTree(bodyJson);
        } catch (Exception e) {
            return List.of("Its content can't be read.");
        }
        List<String> out = new ArrayList<>();
        switch (section) {
            case KIND -> kind(b, out);
            case ACTION -> action(b, out);
            case FORM -> form(b, titles, out);
            case WORDING -> {
                out.add("Reads: " + b.path("text").asText(""));
                if (b.hasNonNull("textOne")) {
                    out.add("When the number is one: " + b.path("textOne").asText());
                }
            }
            case LIMIT -> {
                String unit = b.path("unit").asText("");
                boolean one = b.path("value").isIntegralNumber() && b.path("value").asLong() == 1;
                out.add("At most " + b.path("value").asText("") + " " + (one ? one(unit, kindTitles) : unit) + ".");
            }
            case APPROVAL -> approval(b, titles, out);
            case RELATION -> relation(b, titles, out);
            case SUGGESTION -> {
                out.add("Fills in: " + b.path("text").asText(""));
                if (b.hasNonNull("note")) {
                    out.add("Under its title: " + b.path("note").asText());
                }
                if (b.path("place").isInt()) {
                    out.add("Number " + b.path("place").intValue() + " in the list of suggestions.");
                }
                out.add("Sent word for word, it counts as typed.");
            }
            case EXAMPLE -> example(b, out);
            case ALIAS -> alias(b, titles, out);
            case PLAN -> plan(b, titles, out);
        }
        return List.copyOf(out);
    }

    /**
     * An example request (build order step 77): its words, how it reads, and each value it names with the words that
     * name it; shown to the request reader with the door's form.
     */
    private static void example(JsonNode b, List<String> out) {
        out.add("The request: " + b.path("words").asText(""));
        JsonNode r = b.path("reading");
        String mode = r.path("mode").asText("");
        out.add(switch (mode) {
            case "read" -> "Reads as a request that only reads.";
            case "change" -> "Reads as a request for a change.";
            default -> "Reads as a request whose meaning can't be told.";
        });
        List<String> values = new ArrayList<>();
        for (JsonNode v : r.path("values")) {
            String quote = "\"" + v.path("quote").asText("") + "\"";
            values.add(v.path("role").asText("") + ": " + (v.hasNonNull("value")
                    ? v.path("value").asText() + " (" + quote + ")" : quote));
        }
        if (!values.isEmpty()) {
            out.add("Names " + String.join("; ", values) + ".");
        }
        if (r.path("unnamed").asBoolean(false)) {
            out.add("Refers to values it doesn't name.");
        }
        if (r.path("send").asBoolean(false)) {
            out.add("Asks for something to be sent.");
        }
        out.add("Shown to the request reader with the door's request form.");
    }

    /**
     * The word for one of a limit's unit (build order step 62), so a limit of 1 reads "1 flight", not "1 flights": the
     * gateway's own units' words, and a kind's read from its title ("A flight": "flight", "An email address": "email
     * address"). A unit with no such word reads as one value, which every kind's value is.
     *
     * @param kindTitles the titles of the door's kinds, by the plural they are counted in
     */
    public static String one(String unit, Map<String, String> kindTitles) {
        if (unit == null || unit.isBlank()) {
            return unit;
        }
        String own = OWN_ONES.get(unit);
        if (own != null) {
            return own;
        }
        String one = ValueKind.oneOfTitle(kindTitles == null ? null : kindTitles.get(unit));
        return one == null ? "value" : one;
    }

    private static void kind(JsonNode b, List<String> out) {
        if (b.hasNonNull("shape")) {
            out.add("Written to match the pattern " + b.path("shape").asText() + ".");
        }
        if ("number".equals(b.path("format").asText(null))) {
            out.add("A whole or decimal number" + (b.has("digitsBeforePointMost")
                    ? ", with at most " + b.path("digitsBeforePointMost").asInt() + " digits before the point." : "."));
        }
        if ("email".equals(b.path("format").asText(null))) {
            out.add("An email address.");
        }
        if (b.path("capitals").asBoolean(false)) {
            out.add("Read in capitals.");
        }
        if (b.path("nameMayBeRead").asBoolean(false)) {
            out.add("A name the person writes may be read as its code.");
        }
        if (b.hasNonNull("valueName")) {
            out.add("The request reader writes a value of it as its " + b.path("valueName").asText() + ".");
        }
        if (b.has("types")) {
            List<String> types = new ArrayList<>();
            for (Iterator<Map.Entry<String, JsonNode>> it = b.path("types").fields(); it.hasNext(); ) {
                Map.Entry<String, JsonNode> e = it.next();
                types.add(e.getKey() + " (" + e.getValue().asText() + ")");
            }
            out.add("Its values are told apart by how they begin: " + String.join(", ", types) + ".");
        }
        if (b.has("selfWords")) {
            out.add("Words that mean the person themself: " + words(b.path("selfWords")) + ".");
        }
        if (b.hasNonNull("plural")) {
            out.add("Called " + b.path("plural").asText() + " when there are several.");
        }
    }

    private static void action(JsonNode b, List<String> out) {
        switch (b.path("effect").asText("")) {
            case "READ" -> out.add("Only reads.");
            case "CHANGE" -> out.add("Changes something.");
            case "SEND" -> out.add("Sends something out.");
            default -> out.add("Its effect isn't known.");
        }
        if (b.has("directions")) {
            List<String> ways = new ArrayList<>();
            Iterator<Map.Entry<String, JsonNode>> it = b.path("directions").fields();
            while (it.hasNext()) {
                Map.Entry<String, JsonNode> e = it.next();
                ways.add(e.getKey() + " (" + words(e.getValue()) + ")");
            }
            out.add("Goes one of these ways, told apart by these words: " + String.join("; ", ways) + ".");
        }
        if (b.has("words")) {
            out.add("Words that ask for it: " + words(b.path("words")) + ".");
        }
        if (b.has("notWords")) {
            out.add("Words that don't: " + words(b.path("notWords")) + ".");
        }
    }

    private static void form(JsonNode b, Map<String, String> titles, List<String> out) {
        String part = b.path("part").asText("");
        out.add(switch (part) {
            case "read" -> "The part of a request that reads";
            case "change" -> "The part of a request that changes something";
            case "send" -> "The part of a request that sends something out";
            default -> "A part of a request";
        } + ", through the action " + title(titles, "ACTION", b.path("action").asText("")) + ".");
        for (JsonNode slot : b.path("slots")) {
            // A part's name in plain words: "new-value" is the new value (build order step 84).
            StringBuilder s = new StringBuilder("It keeps the ").append(slot.path("role").asText("").replace('-', ' '));
            if (slot.hasNonNull("kind")) {
                s.append(", ").append(lower(title(titles, "KIND", slot.path("kind").asText(""))));
            }
            s.append(switch (slot.path("rule").asText("")) {
                case "is" -> ", as the request names it";
                case "exactly" -> ", exactly as asked";
                case "as typed" -> ", exactly as typed";
                case "at most" -> ", no more than asked";
                default -> "";
            });
            if (slot.has("most")) {
                s.append(" (at most ").append(slot.path("most").asInt()).append(")");
            }
            s.append('.');
            // Build order step 114: how a plan's card asks for this part.
            String label = slot.path("label").asText("");
            String type = slot.path("type").asText("");
            if (!label.isEmpty() || !type.isEmpty()) {
                s.append(" A plan's card ");
                if (!label.isEmpty()) {
                    s.append("calls it \"").append(label).append('"').append(type.isEmpty() ? "" : " and ");
                }
                if (!type.isEmpty()) {
                    s.append("asks for ").append("aeiou".indexOf(Character.toLowerCase(type.charAt(0))) >= 0 ? "an "
                            : "a ").append(type).append(" there");
                }
                s.append('.');
            }
            out.add(s.toString());
        }
        if (b.has("openWords")) {
            out.add("Words that let it reach values the request doesn't name: " + words(b.path("openWords")) + ".");
        }
        for (JsonNode p : b.path("openPhrases")) {
            out.add("So does \"" + p.path("first").asText("") + "\" followed within "
                    + p.path("wordsBetweenMost").asInt() + " words by one of: " + words(p.path("last")) + ".");
        }
        if (b.has("wideWords")) {
            // Build order step 86: a read about no one value runs only in a request with one of these words.
            out.add("Words that ask for data about no one value: " + words(b.path("wideWords")) + ".");
        }
    }

    private static void approval(JsonNode b, Map<String, String> titles, List<String> out) {
        out.add(title(titles, "ACTION", b.path("action").asText("")) + ": the person is asked "
                + b.path("asks").asText("") + ", and the step waits up to " + b.path("waitMinutes").asInt()
                + " minutes for their answer.");
    }

    /** Build order step 78: the names people use for a value, and the value they mean. */
    private static void alias(JsonNode b, Map<String, String> titles, List<String> out) {
        List<String> names = new ArrayList<>();
        for (JsonNode n : b.path("names")) {
            names.add("\"" + n.asText("") + "\"");
        }
        out.add((names.size() == 1 ? "The name " : "The names ") + String.join(", ", names) + " mean "
                + b.path("value").asText("") + ", as " + lower(title(titles, "KIND", b.path("kind").asText("")))
                + ".");
    }

    /** Build order step 114: the words that ask for a plan, its steps in order, and what its card does. */
    private static void plan(JsonNode b, Map<String, String> titles, List<String> out) {
        out.add("Words that ask for it: " + words(b.path("words")) + ".");
        int n = 0;
        for (JsonNode s : b.path("steps")) {
            out.add(++n + ". " + s.path("text").asText("") + ", through the request form \""
                    + title(titles, "FORM", s.path("form").asText("")) + "\""
                    + (s.path("optional").asBoolean(false) ? "; the person may leave it out." : "."));
        }
        out.add("When a request with these words leaves out something a step needs, nothing runs until the person "
                + "fills in this plan and confirms it.");
    }

    private static void relation(JsonNode b, Map<String, String> titles, List<String> out) {
        JsonNode t = b.path("tool");
        String tool = PackStore.publicName(t.path("protocol").asText(""), t.path("owner").asText(""),
                t.path("key").asText(""));
        out.add("What " + tool + " returns in its field " + b.path("field").asText("") + " counts as "
                + lower(title(titles, "KIND", b.path("returns").asText(""))) + " the request may use.");
    }

    private static String title(Map<String, String> titles, String section, String key) {
        String t = titles.get(section + "/" + key);
        return t != null ? t : key;
    }

    private static String lower(String s) {
        return s.isEmpty() ? s : Character.toLowerCase(s.charAt(0)) + s.substring(1);
    }

    private static String words(JsonNode list) {
        List<String> w = new ArrayList<>();
        list.forEach(n -> w.add(n.asText()));
        return String.join(", ", w);
    }
}
