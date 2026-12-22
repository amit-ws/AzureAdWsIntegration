package com.ws.wsAgenticSecurityGateway.intent.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.wsAgenticSecurityGateway.intent.wording.Wording;
import com.ws.wsAgenticSecurityGateway.intent.wording.WordingKey;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * A text as people would read it, for an admin editing its wording (build order step 54): each text with sample values
 * filled in, in the door's own words with the edit in place. A request line is shown whole, as every screen shows it;
 * a text used inside other sentences is shown inside one too. The sample values are plain stand-ins ("ABC", "XYZ"),
 * the door's own directions and limit where its config pack has them.
 */
public final class WordingSamples {

    /** One sample: what it shows, and the text. */
    public record Sample(String label, String text) {
    }

    static final String READ = "People read";
    static final String FOR_ONE = "When the number is one";
    static final String IN_A_SENTENCE = "In a sentence";

    private static final String ONE_VALUE = "ABC";
    private static final String OTHER_VALUE = "XYZ";
    /** Names a person might type that no approved alias matches (build order step 78). */
    private static final String ONE_NAME = "Northwind";
    private static final String OTHER_NAME = "Contoso";
    private static final ObjectMapper JSON = new ObjectMapper();

    private WordingSamples() {
    }

    /**
     * @param key        the text being worded
     * @param words      the door's words, with the edit in place
     * @param directions the directions the door's config pack names for its changes, as it names them; may be empty
     * @param room       how many values an open request may look up at the door
     */
    public static List<Sample> of(WordingKey key, Wording words, List<String> directions, long room) {
        Wording w = words != null ? words : Wording.NEUTRAL;
        List<String> ways = directions != null ? directions : List.of();
        String asked = !ways.isEmpty() ? ways.get(0) : "one direction";
        String found = ways.size() > 1 ? ways.get(1) : "another direction";
        long limit = room > 0 ? room : 3;
        List<Sample> out = new ArrayList<>();
        switch (key) {
            case DIRECTION_DIFFERS -> out.add(new Sample(READ, w.text(key, Map.of("found", found, "asked", asked))));
            case QUANTITY_DIFFERS -> out.add(new Sample(READ, w.text(key, Map.of("found", "20", "asked", "10"))));
            case CHANGE_NOT_NAMED -> out.add(new Sample(READ, w.text(key, Map.of("tried", ONE_VALUE,
                    "named", OTHER_VALUE))));
            // Build order step 75: the values from earlier messages, listed as a card lists them.
            case CARD_EARLIER_VALUE -> {
                out.add(new Sample(READ, w.text(key, Map.of("values", ONE_VALUE + " and " + OTHER_VALUE))));
                out.add(new Sample(FOR_ONE, w.text(key, Map.of("values", ONE_VALUE))));
            }
            // Build order step 78: the names the person typed that no approved alias matched, as a card lists them.
            case CARD_UNMATCHED_NAME -> {
                out.add(new Sample(READ, w.text(key, 2, Map.of("names", ONE_NAME + " and " + OTHER_NAME))));
                out.add(new Sample(FOR_ONE, w.text(key, 1, Map.of("names", ONE_NAME))));
            }
            case OPEN_ROOM -> {
                out.add(new Sample(READ, w.text(key, limit, Map.of("limit", limit))));
                out.add(new Sample(FOR_ONE, w.text(key, 1, Map.of("limit", 1))));
            }
            case ADD_TO_REQUEST -> {
                // The values a step reads that the request doesn't name, listed as a step's reason lists them.
                out.add(new Sample(READ, w.text(key, 2, Map.of("tried", ONE_VALUE + ", " + OTHER_VALUE))));
                out.add(new Sample(FOR_ONE, w.text(key, 1, Map.of("tried", ONE_VALUE))));
            }
            // Build order step 86: the row for data about no one value, as the Add card shows it, for a door whose kind
            // gives no word for several of its values.
            case WIDE_DATA -> out.add(new Sample(READ, w.text(key, Map.of("plural", "values"))));
            case NOT_IN_REQUEST -> {
                out.add(new Sample(READ, w.text(key)));
                out.add(new Sample(IN_A_SENTENCE, w.text(WordingKey.CHANGE_NOT_NAMED, Map.of("tried", w.text(key),
                        "named", OTHER_VALUE))));
            }
            case NAMED_NONE -> {
                out.add(new Sample(READ, w.text(key)));
                out.add(new Sample(IN_A_SENTENCE, w.text(WordingKey.CHANGE_NOT_NAMED, Map.of("tried", ONE_VALUE,
                        "named", w.text(key)))));
            }
            case DIRECTION_OTHER -> {
                out.add(new Sample(READ, w.text(key)));
                out.add(new Sample(IN_A_SENTENCE, w.text(WordingKey.DIRECTION_DIFFERS, Map.of("found", w.text(key),
                        "asked", asked))));
            }
            case CALLS -> {
                out.add(new Sample(READ, w.calls()));
                out.add(new Sample(FOR_ONE, w.call()));
                out.add(new Sample(IN_A_SENTENCE, w.text(WordingKey.CARD_MORE_CALLS)));
            }
            case REQUEST_READ -> out.add(line(w, summary(TaskSummary.READ, List.of())));
            case REQUEST_CHANGE -> out.add(line(w, summary(TaskSummary.CHANGE, List.of())));
            case LINE_READ -> out.add(line(w, summary(TaskSummary.READ, List.of(ONE_VALUE, OTHER_VALUE))));
            case LINE_OPEN, LINE_OTHERS -> {
                ObjectNode s = summary(TaskSummary.READ, List.of(ONE_VALUE));
                s.put(TaskSummary.OPEN, true);
                s.put(TaskSummary.OPEN_LIMIT, limit);
                out.add(line(w, s));
                if (key == WordingKey.LINE_OTHERS) {
                    out.add(new Sample(FOR_ONE, line(w, s.deepCopy().put(TaskSummary.OPEN_LIMIT, 1)).text()));
                }
            }
            case LINE_OTHERS_FEW -> {
                ObjectNode s = summary(TaskSummary.READ, List.of(ONE_VALUE));
                s.put(TaskSummary.OPEN, true);
                out.add(line(w, s));
            }
            case LINE_UP_TO -> {
                ObjectNode s = summary(TaskSummary.READ, List.of());
                s.put(TaskSummary.OPEN, true);
                s.put(TaskSummary.OPEN_LIMIT, limit);
                out.add(line(w, s));
                out.add(new Sample(FOR_ONE, line(w, s.deepCopy().put(TaskSummary.OPEN_LIMIT, 1)).text()));
            }
            case LINE_FEW -> {
                ObjectNode s = summary(TaskSummary.READ, List.of());
                s.put(TaskSummary.OPEN, true);
                out.add(line(w, s));
            }
            case LINE_UNREAD -> {
                ObjectNode s = summary(TaskSummary.READ, List.of());
                s.put(TaskSummary.OPEN, true);
                s.put(TaskSummary.FALLBACK, true);
                s.put(TaskSummary.OPEN_LIMIT, limit);
                out.add(line(w, s));
            }
            case LINE_CHANGE -> {
                // Worded straight from the text: a door whose pack names no directions has none to show.
                String direction = RequestLines.direction(firstDirection(ways));
                out.add(new Sample(READ, w.text(key, Map.of("action", (direction.isEmpty() ? "" : direction + " ")
                        + "10 " + ONE_VALUE))));
            }
            case LINE_CHANGE_ON -> out.add(line(w, summary(TaskSummary.CHANGE, List.of(ONE_VALUE))));
            case LINE_COUNT -> {
                ObjectNode s = summary(TaskSummary.READ, List.of());
                s.put(TaskSummary.MORE_NAMED, 2);
                out.add(line(w, s));
                out.add(new Sample(FOR_ONE, line(w, s.deepCopy().put(TaskSummary.MORE_NAMED, 1)).text()));
            }
            case LINE_SEND_YOU, LINE_SEND_NAMED, LINE_SEND_UNNAMED -> {
                ObjectNode s = summary(TaskSummary.READ, List.of(ONE_VALUE));
                s.putObject(TaskSummary.SEND).put(TaskSummary.TO, key == WordingKey.LINE_SEND_YOU ? "you"
                        : key == WordingKey.LINE_SEND_NAMED ? "named" : "unnamed");
                out.add(line(w, s));
            }
            case SAFE_DEFAULTS -> {
                ObjectNode s = summary(TaskSummary.READ, List.of());
                s.put(TaskSummary.OPEN, true);
                s.put(TaskSummary.FALLBACK, true);
                s.put(TaskSummary.OPEN_LIMIT, limit);
                String said = RequestLines.safeDefaults(JSON.convertValue(s, Map.class), w);
                out.add(new Sample(READ, said != null ? said : ""));
            }
            default -> out.add(new Sample(READ, w.text(key)));
        }
        return List.copyOf(out);
    }

    private static Sample line(Wording w, ObjectNode summary) {
        String text = RequestLines.of(summary, w);
        return new Sample(READ, text != null ? text : "");
    }

    private static ObjectNode summary(String kind, List<String> values) {
        ObjectNode s = JSON.createObjectNode();
        s.put(TaskSummary.KIND, kind);
        ArrayNode listed = s.putArray(TaskSummary.NAMED);
        values.forEach(listed::add);
        return s;
    }

    /** The door's first direction that a summary may hold, or null when its pack names none. */
    private static String firstDirection(List<String> ways) {
        for (String d : ways) {
            String up = d == null ? "" : d.toUpperCase(Locale.ROOT);
            if (TaskSummary.DIRECTION_CODE.matcher(up).matches()) {
                return up;
            }
        }
        return null;
    }
}
