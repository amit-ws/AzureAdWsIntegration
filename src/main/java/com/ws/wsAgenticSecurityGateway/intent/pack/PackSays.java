package com.ws.wsAgenticSecurityGateway.intent.pack;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * What a config pack item says, in plain lines for the admin who approves it (build order step 45). Every line is
 * worked out from the item's content itself, never from text the pack's writer added beside it, so what an admin reads
 * is what they approve. Names of other items (an action, a kind) are shown by their titles.
 */
public final class PackSays {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    /** The gateway's own units, each with the word for one of it (build order step 62). */
    private static final Map<String, String> OWN_ONES = Map.of("values", "value", "calls", "call", "minutes", "minute");
    /** A kind's title names one of its values: "A flight", "An email address". */
    private static final Pattern ONE_TITLE = Pattern.compile("^(?:A|An) (\\S.*)$");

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
        }
        return List.copyOf(out);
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
        String title = kindTitles == null ? null : kindTitles.get(unit);
        Matcher m = title == null ? null : ONE_TITLE.matcher(title.strip());
        if (m == null || !m.matches()) {
            return "value";
        }
        String rest = m.group(1);
        // An initialism keeps its capitals ("A PNR code"); any other word starts small, as it reads mid-sentence.
        return rest.length() > 1 && Character.isUpperCase(rest.charAt(1)) ? rest
                : Character.toLowerCase(rest.charAt(0)) + rest.substring(1);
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
            StringBuilder s = new StringBuilder("It keeps the ").append(slot.path("role").asText(""));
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
            out.add(s.append('.').toString());
        }
        if (b.has("openWords")) {
            out.add("Words that let it reach values the request doesn't name: " + words(b.path("openWords")) + ".");
        }
        for (JsonNode p : b.path("openPhrases")) {
            out.add("So does \"" + p.path("first").asText("") + "\" followed within "
                    + p.path("wordsBetweenMost").asInt() + " words by one of: " + words(p.path("last")) + ".");
        }
    }

    private static void approval(JsonNode b, Map<String, String> titles, List<String> out) {
        out.add(title(titles, "ACTION", b.path("action").asText("")) + ": the person is asked "
                + b.path("asks").asText("") + ", and the step waits up to " + b.path("waitMinutes").asInt()
                + " minutes for their answer.");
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
