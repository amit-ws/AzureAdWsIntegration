package com.ws.wsAgenticSecurityGateway.intent.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.wording.Wording;
import com.ws.wsAgenticSecurityGateway.intent.wording.WordingKey;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * The request in one line (build order step 54), worded by the door the request came through: what kind of request it
 * is, which values it names, how far an open one may go and whether a result is sent, from the safe summary the gateway
 * keeps of the request, in the door's own words (its config pack's, else the gateway's neutral ones). Every screen
 * shows this line as the gateway sends it: the person's request box, their approval cards and My requests, the Runs
 * page, the Audit Log card and a policy test, so a request reads the same everywhere and no screen words it itself.
 *
 * <p>A summary is read as the screens read it since build order step 8: a value of an unexpected shape is left out,
 * never shown, so a recorded summary can only ever add words the door's wording gives. A summary kept before build
 * order step 54 (format 1) gets no line here; the screens word it as they did before.
 */
public final class RequestLines {

    /** At most this many values are listed by name, as a summary lists them; the rest are counted. */
    static final int LISTED_MOST = TaskSummary.LISTED_MOST;

    private static final Pattern CODE = Pattern.compile("[A-Z0-9][A-Z0-9.-]{0,9}");
    private static final Pattern WHOLE = Pattern.compile("[1-9][0-9]{0,8}");
    /** A plan's name, as a config pack gives it: up to 80 characters on one line (build order step 114). */
    private static final Pattern PLAN_NAME = Pattern.compile("[^\\p{C}]{1,80}");
    private static final ObjectMapper JSON = new ObjectMapper();

    private RequestLines() {
    }

    /** The line for a summary, or null when there is no summary. */
    public static String of(Map<String, ?> summary, Wording words) {
        if (summary == null) {
            return null;
        }
        try {
            JsonNode tree = JSON.valueToTree(summary);
            return of(tree, words);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** The line for a summary, or null when the value isn't a summary. */
    public static String of(JsonNode p, Wording words) {
        if (p == null || !p.isObject()) {
            return null;
        }
        String kind = text(p.get(TaskSummary.KIND));
        boolean change = TaskSummary.CHANGE.equals(kind);
        if (!change && !TaskSummary.READ.equals(kind)) {
            return null;
        }
        // Build order step 114: nothing of a request with a plan runs until the person confirms it, so the line is the
        // plan's name; once they have, it is the request as they confirmed it, and its summary names no plan.
        String plan = planName(p.get(TaskSummary.PLAN));
        if (plan != null) {
            return plan + ", with a plan to confirm first";
        }
        Wording w = words != null ? words : Wording.NEUTRAL;
        List<String> codes = new ArrayList<>();
        JsonNode listed = p.get(TaskSummary.NAMED);
        if (listed != null && listed.isArray()) {
            for (JsonNode c : listed) {
                if (codes.size() >= LISTED_MOST) {
                    break;
                }
                if (c.isTextual() && CODE.matcher(c.asText()).matches()) {
                    codes.add(c.asText());
                }
            }
        }
        long more = positive(p.get(TaskSummary.MORE_NAMED));
        String named;
        if (!codes.isEmpty()) {
            List<String> all = new ArrayList<>(codes);
            if (more > 0) {
                all.add(more + " more");
            }
            named = list(all);
        } else {
            named = more > 0 ? w.text(WordingKey.LINE_COUNT, more, Map.of("count", more)) : "";
        }

        String out;
        if (change) {
            String direction = direction(text(p.get(TaskSummary.DIRECTION)));
            String size = whole(p.get(TaskSummary.QUANTITY));
            String most = whole(p.get(TaskSummary.QUANTITY_MOST));
            if (size.isEmpty() && !most.isEmpty()) {
                size = "up to " + most;
            }
            if (!direction.isEmpty()) {
                List<String> parts = new ArrayList<>();
                for (String part : new String[]{direction, size, named}) {
                    if (!part.isEmpty()) {
                        parts.add(part);
                    }
                }
                out = w.text(WordingKey.LINE_CHANGE, Map.of("action", String.join(" ", parts)));
            } else if (!named.isEmpty()) {
                out = w.text(WordingKey.LINE_CHANGE_ON, Map.of("named", named));
            } else {
                out = w.text(WordingKey.REQUEST_CHANGE);
            }
        } else if (isTrue(p.get(TaskSummary.OPEN)) || isTrue(p.get(TaskSummary.FALLBACK))) {
            // The room is the gateway's own number, kept in the summary; none kept reads "a few".
            long room = positive(p.get(TaskSummary.OPEN_LIMIT));
            String what;
            if (!named.isEmpty()) {
                what = room > 0 ? w.text(WordingKey.LINE_OTHERS, room, Map.of("named", named, "limit", room))
                        : w.text(WordingKey.LINE_OTHERS_FEW, Map.of("named", named));
            } else {
                what = room > 0 ? w.text(WordingKey.LINE_UP_TO, room, Map.of("limit", room))
                        : w.text(WordingKey.LINE_FEW);
            }
            out = isTrue(p.get(TaskSummary.FALLBACK)) ? w.text(WordingKey.LINE_UNREAD, Map.of("what", what))
                    : w.text(WordingKey.LINE_OPEN, Map.of("what", what));
        } else {
            out = !named.isEmpty() ? w.text(WordingKey.LINE_READ, Map.of("named", named))
                    : w.text(WordingKey.REQUEST_READ);
        }
        JsonNode send = p.get(TaskSummary.SEND);
        if (send != null && send.isObject()) {
            String to = text(send.get(TaskSummary.TO));
            WordingKey end = "you".equals(to) ? WordingKey.LINE_SEND_YOU
                    : "named".equals(to) ? WordingKey.LINE_SEND_NAMED : WordingKey.LINE_SEND_UNNAMED;
            out = out + ", " + w.text(end);
        }
        return out;
    }

    /** The name of the plan a summary's request waits on (build order step 114); null for none, or for another shape. */
    public static String planName(JsonNode v) {
        return v != null && v.isTextual() && !v.asText().isBlank() && PLAN_NAME.matcher(v.asText()).matches()
                ? v.asText() : null;
    }

    /**
     * What a request that couldn't be read may do (build order step 54), for the request box's note on it, in the
     * door's words: read only, within the room an open request has. Null unless the summary is one the gateway words
     * today and the request fell back to the safe defaults, and null while a plan the person hasn't confirmed stands
     * for the request (build order step 114): then nothing of it runs.
     */
    public static String safeDefaults(Map<String, ?> summary, Wording words) {
        if (summary == null) {
            return null;
        }
        JsonNode p = JSON.valueToTree(summary);
        String kind = text(p.get(TaskSummary.KIND));
        if (!TaskSummary.READ.equals(kind) && !TaskSummary.CHANGE.equals(kind) || !isTrue(p.get(TaskSummary.FALLBACK))
                || planName(p.get(TaskSummary.PLAN)) != null) {
            return null;
        }
        Wording w = words != null ? words : Wording.NEUTRAL;
        long room = positive(p.get(TaskSummary.OPEN_LIMIT));
        String what = room > 0 ? w.text(WordingKey.LINE_UP_TO, room, Map.of("limit", room)) : w.text(WordingKey.LINE_FEW);
        return w.text(WordingKey.SAFE_DEFAULTS, Map.of("what", what));
    }

    /** A change's direction as people read it: the pack's code in lower case ("pay out" for PAY_OUT), or "" for none. */
    static String direction(String code) {
        return code != null && TaskSummary.DIRECTION_CODE.matcher(code).matches()
                ? code.toLowerCase(Locale.ROOT).replace('_', ' ') : "";
    }

    /** "A", "A and B", "A, B and C". */
    static String list(List<String> items) {
        if (items.size() < 2) {
            return String.join("", items);
        }
        return String.join(", ", items.subList(0, items.size() - 1)) + " and " + items.get(items.size() - 1);
    }

    private static String text(JsonNode n) {
        return n != null && n.isTextual() ? n.asText() : null;
    }

    /** A whole number above zero as written, or "" for anything else. */
    private static String whole(JsonNode n) {
        String t = text(n);
        return t != null && WHOLE.matcher(t).matches() ? t : "";
    }

    private static boolean isTrue(JsonNode n) {
        return n != null && n.isBoolean() && n.booleanValue();
    }

    /** A whole number above zero, or 0. */
    private static long positive(JsonNode n) {
        if (n == null || !n.isNumber()) {
            return 0;
        }
        double d = n.asDouble();
        if (d < 1 || d != Math.rint(d) || d > Integer.MAX_VALUE) {
            return 0;
        }
        return (long) d;
    }
}
