package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.fasterxml.jackson.databind.JsonNode;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;

import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The words a door's config pack gives the request reader (build order step 79): what each of its actions is asked
 * with (the words that ask for a send; each direction's words for a change), the words that open a request to values
 * it doesn't name (a comparison) and, since build order step 86, the words that ask for data about no one value (top
 * movers, the whole market, a departures board). The reader keeps no words of its own, so it reads any business by its
 * pack. A door whose pack names none reads none: no send counts, no direction is read, nothing opens a request and no
 * request asks for data about no one value.
 *
 * <p>Every word matches as a whole word, in any case, a phrase with any spaces between its words. A send word counts
 * next to a hyphen ("e-mail", "re-send"); a word that opens a request, or asks for data about no one value, doesn't
 * ("peer-reviewed" is not "peer"); a direction's word is read between letters only, as the reader always read it.
 */
public final class DoorWords {

    /** The most words between the first word and the last of a phrase that opens a request, as a pack allows. */
    static final int BETWEEN_MOST = com.ws.wsAgenticSecurityGateway.intent.pack.PackFile.OPEN_PHRASE_BETWEEN_MOST;

    /** A door with no words: nothing is a send, a direction or a comparison. */
    public static final DoorWords NONE = new DoorWords(List.of(), List.of());

    private final List<ClauseScanner.ActionWord> actions;
    private final Pattern send;
    private final Map<String, Pattern> directions;
    private final Pattern opens;
    private final Pattern wide;

    /**
     * @param actions the words the door's pack lists for its actions in force
     * @param forms   the bodies of the door's request forms in force, whose words open a request ({@code openWords},
     *                {@code openPhrases}) and ask for data about no one value ({@code wideWords}, build order step 86)
     */
    public DoorWords(List<ClauseScanner.ActionWord> actions, List<JsonNode> forms) {
        this.actions = actions == null ? List.of() : List.copyOf(actions);
        Set<String> sends = new LinkedHashSet<>();
        Map<String, Set<String>> ways = new LinkedHashMap<>();
        for (ClauseScanner.ActionWord w : this.actions) {
            if (w.phrase().isEmpty()) {
                continue;
            }
            if (w.direction() != null && !w.direction().isBlank()) {
                ways.computeIfAbsent(w.direction(), d -> new LinkedHashSet<>()).add(w.phrase());
            } else if (w.effect() == Clause.Effect.SEND) {
                sends.add(w.phrase());
            }
        }
        this.send = pattern(alternatives(sends), "(?<![\\p{L}\\p{N}])", "(?![\\p{L}\\p{N}])");
        Map<String, Pattern> d = new LinkedHashMap<>();
        ways.forEach((way, words) -> d.put(way, pattern(alternatives(words), "(?<!\\p{L})", "(?!\\p{L})")));
        this.directions = Collections.unmodifiableMap(d);

        List<String> open = new ArrayList<>();
        Set<String> openWords = new LinkedHashSet<>();
        Set<String> wideWords = new LinkedHashSet<>();
        for (JsonNode f : forms == null ? List.<JsonNode>of() : forms) {
            if (f == null) {
                continue;
            }
            f.path("openWords").forEach(w -> {
                if (w.isTextual() && !w.asText().isBlank()) {
                    openWords.add(w.asText().strip().toLowerCase(Locale.ROOT));
                }
            });
            f.path("wideWords").forEach(w -> {
                if (w.isTextual() && !w.asText().isBlank()) {
                    wideWords.add(w.asText().strip().toLowerCase(Locale.ROOT));
                }
            });
            for (JsonNode p : f.path("openPhrases")) {
                String phrase = openPhrase(p);
                if (phrase != null) {
                    open.add(phrase);
                }
            }
        }
        open.addAll(0, alternatives(openWords));
        this.opens = pattern(open, "(?<![\\p{L}\\p{N}-])", "(?![\\p{L}\\p{N}-])");
        this.wide = pattern(alternatives(wideWords), "(?<![\\p{L}\\p{N}-])", "(?![\\p{L}\\p{N}-])");
    }

    /** The words the door's pack lists for its actions in force, as the negation part of the reader reads them. */
    public List<ClauseScanner.ActionWord> actions() {
        return actions;
    }

    /** Whether these words ask for a send: one of the door's send words is in them. */
    public boolean asksSend(String words) {
        return send != null && words != null && send.matcher(words).find();
    }

    /** The door's directions for its changes, in its pack's order. */
    public Set<String> directions() {
        return directions.keySet();
    }

    /** The directions whose words are in these words, in the pack's order. */
    public Set<String> directionsIn(String words) {
        Set<String> out = new LinkedHashSet<>();
        if (words != null) {
            directions.forEach((way, p) -> {
                if (p != null && p.matcher(words).find()) {
                    out.add(way);
                }
            });
        }
        return out;
    }

    /** Whether these words open the request to values it doesn't name (a comparison the pack lists). */
    public boolean opens(String words) {
        return opens != null && words != null && opens.matcher(words).find();
    }

    /**
     * Build order step 86: every place these words ask for data about no one value ("today's top movers", "the whole
     * market"), as the pack lists such words, outside every place in {@code taken}, in order: each one's start and end,
     * the longest of the words that start there. Empty when they ask for none.
     *
     * @param taken places in the words no such word may overlap (a value, an amount, a recipient)
     */
    public List<int[]> wide(String words, List<int[]> taken) {
        List<int[]> out = new ArrayList<>();
        if (wide == null || words == null) {
            return out;
        }
        java.util.regex.Matcher m = wide.matcher(words);
        while (m.find()) {
            int start = m.start();
            int end = m.end();
            boolean free = true;
            for (int[] t : taken == null ? List.<int[]>of() : taken) {
                if (t != null && t.length == 2 && start < t[1] && t[0] < end) {
                    free = false;
                    break;
                }
            }
            if (free) {
                out.add(new int[]{start, end});
            }
        }
        return out;
    }

    // ── Patterns ─────────────────────────────────────────────────────────────────────────────────────

    /** Each phrase as a pattern of its words with any spaces between them, longest first. */
    private static List<String> alternatives(Set<String> phrases) {
        List<String> sorted = new ArrayList<>(phrases);
        sorted.sort(Comparator.comparingInt(String::length).reversed().thenComparing(Comparator.naturalOrder()));
        List<String> out = new ArrayList<>(sorted.size());
        for (String p : sorted) {
            String words = words(p);
            if (words != null) {
                out.add(words);
            }
        }
        return out;
    }

    /** A phrase's words as a pattern, with any spaces between them; null for a phrase with no words. */
    private static String words(String phrase) {
        String[] parts = phrase.strip().split("\\s+");
        List<String> quoted = new ArrayList<>(parts.length);
        for (String part : parts) {
            if (!part.isEmpty()) {
                quoted.add(Pattern.quote(part.toLowerCase(Locale.ROOT)));
            }
        }
        return quoted.isEmpty() ? null : String.join("\\s+", quoted);
    }

    /**
     * A phrase that opens a request ({@code {"first": "other", "wordsBetweenMost": 2, "last": [...]}}): its first word,
     * up to that many words, then one of its last words. Null when it isn't complete.
     */
    private static String openPhrase(JsonNode p) {
        String first = p.path("first").isTextual() ? words(p.path("first").asText()) : null;
        Set<String> last = new LinkedHashSet<>();
        p.path("last").forEach(w -> {
            if (w.isTextual() && !w.asText().isBlank()) {
                last.add(w.asText().strip().toLowerCase(Locale.ROOT));
            }
        });
        List<String> ends = alternatives(last);
        if (first == null || ends.isEmpty()) {
            return null;
        }
        int between = Math.max(0, Math.min(BETWEEN_MOST, p.path("wordsBetweenMost").asInt(0)));
        return first + "\\s+(?:[\\p{L}-]+\\s+){0," + between + "}(?:" + String.join("|", ends) + ")";
    }

    private static Pattern pattern(List<String> alternatives, String before, String after) {
        if (alternatives.isEmpty()) {
            return null;
        }
        return Pattern.compile("(?iu)" + before + "(?:" + String.join("|", alternatives) + ")" + after);
    }
}
