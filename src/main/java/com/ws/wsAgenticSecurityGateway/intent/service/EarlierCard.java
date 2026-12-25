package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.EarlierUse;
import com.ws.wsAgenticSecurityGateway.intent.model.EarlierValue;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.wording.Wording;
import com.ws.wsAgenticSecurityGateway.intent.wording.WordingKey;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

/**
 * Build order step 113: what an approval card says about the values its step has only from the person's earlier
 * messages, and what it asks them when their words could mean more than one of those.
 *
 * <p>The question is asked blind. The card lists what the person may mean, never which of them the step uses; what
 * would show it comes apart, for the page to show once the person picked that one. So the person says what they mean
 * instead of agreeing to what the assistant took it to be.
 *
 * <p>Plain code: no Spring, no state. Holds a request's values: never logged.
 */
final class EarlierCard {

    /** Why a card can't be approved when the request it belongs to can't be read. */
    static final String UNREADABLE = "What this action uses from your earlier messages can't be read right now, so it "
            + "can't be run from here.";
    /** An answer that picks something the card doesn't list. */
    static final String PICK_UNKNOWN = "That isn't one of the choices on this card. Nothing was run.";

    private EarlierCard() {
    }

    /**
     * The request's list of earlier values, when every place its step's hold names is in it; null when one isn't or the
     * request can't be read, so what the card can't show is never approved.
     */
    static List<EarlierValue> valuesOf(EarlierUse use, TaskEnvelope task) {
        if (use == null || task == null || task.task() == null) {
            return null;
        }
        List<EarlierValue> all = task.task().earlierValues();
        Stream<Integer> places = use.used().stream().map(EarlierUse.Used::place);
        if (use.pick() != null) {
            places = Stream.concat(places, use.pick().options().stream());
        }
        return places.allMatch(i -> i < all.size()) ? all : null;
    }

    /**
     * What a card says about its values that came from earlier messages, a line for each way one got there: who an
     * earlier message asked to send to, values the person named then (in the words of their app), values an answer
     * brought back then, and values an answer brought back now for one they named then.
     */
    static List<String> lines(List<EarlierValue> earlier, List<EarlierUse.Used> used, Wording w) {
        List<String> out = new ArrayList<>();
        List<String> named = new ArrayList<>();
        Map<String, List<String>> then = new LinkedHashMap<>();
        Map<String, List<String>> now = new LinkedHashMap<>();
        for (EarlierUse.Used u : used) {
            EarlierValue e = earlier.get(u.place());
            if (e.recipient()) {
                out.add("Your message doesn't say who to send this to. An earlier message of yours asked to send to "
                        + e.value() + ". Check this is who you mean.");
            } else if (u.as() != null) {
                once(now.computeIfAbsent(e.value(), k -> new ArrayList<>()), u.as());
            } else if (e.typed()) {
                once(named, e.value());
            } else {
                once(then.computeIfAbsent(e.through(), k -> new ArrayList<>()), e.value());
            }
        }
        if (!named.isEmpty()) {
            out.add(w.text(WordingKey.CARD_EARLIER_VALUE, Map.of("values", ApprovalService.joined(named))));
        }
        then.forEach((from, values) -> out.add(ApprovalService.joined(values) + " came back when you asked about "
                + from + " in an earlier message. Check this is what you mean."));
        now.forEach((from, values) -> out.add(ApprovalService.joined(values) + " came back for " + from
                + ", which you named in an earlier message, not in this one. Check this is what you mean."));
        return out;
    }

    /**
     * The same lines for a card whose hold doesn't say what its step uses from earlier messages (a look-up, values to
     * add, a step held before build order step 113): for each of the card's own values the request has only from them,
     * in the card's order. None when the request can't be read or has none of them.
     */
    static List<String> lines(TaskEnvelope task, List<String> cardValues, DoorKinds kinds, Wording w) {
        if (task == null || task.task() == null || cardValues == null) {
            return List.of();
        }
        List<EarlierValue> earlier = task.task().earlierValues();
        DoorKinds k = kinds != null ? kinds : DoorKinds.NONE;
        List<EarlierUse.Used> used = new ArrayList<>();
        for (String v : cardValues) {
            for (int i = 0; v != null && i < earlier.size(); i++) {
                if (!earlier.get(i).recipient() && k.same(DoorKinds.TARGET, v, earlier.get(i).value())) {
                    used.add(new EarlierUse.Used(i, null));
                    break;
                }
            }
        }
        return lines(earlier, used, w);
    }

    /**
     * The card's question, as the page shows it: what it asks and why, everything the person may mean with how each got
     * there and when its message was sent, the one the step uses, and what to show once they picked that one.
     *
     * @param then what shows the step's own value (its inputs, what it does, what the card says about its values)
     */
    static Map<String, Object> question(EarlierUse.Pick ask, List<EarlierValue> earlier, Map<String, Object> then) {
        List<Map<String, Object>> options = new ArrayList<>();
        for (int i : ask.options()) {
            EarlierValue e = earlier.get(i);
            Map<String, Object> option = new LinkedHashMap<>();
            option.put("value", e.value());
            option.put("note", e.recipient() ? "An earlier message of yours asked to send to them"
                    : e.typed() ? "You named it in an earlier message" : "It came back when you asked about "
                    + e.through());
            option.put("at", Instant.ofEpochSecond(e.at()).toString());
            options.add(option);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("question", (ask.word() == null ? "Who" : "Which " + ask.word()) + " do you mean?");
        out.put("why", ask.word() == null ? "Your message doesn't say who, and more than one fits."
                : "Your message doesn't say which, and more than one fits.");
        out.put("options", options);
        out.put("held", earlier.get(ask.held()).value());
        out.put("then", then);
        return out;
    }

    /** What the person is told when they approve without picking. */
    static String needed(EarlierUse.Pick ask) {
        return "Pick " + (ask.word() == null ? "who" : "which " + ask.word()) + " you mean first. Nothing was run.";
    }

    /** The place of the choice the person picked: written the same, or the same value by its kind; -1 for none. */
    static int placeOf(EarlierUse.Pick ask, List<EarlierValue> earlier, String picked, DoorKinds kinds) {
        String p = picked == null ? "" : picked.strip();
        if (p.isEmpty() || p.length() > ApprovalService.MAX_RETYPED) {
            return -1;
        }
        for (int i : ask.options()) {
            if (p.equals(earlier.get(i).value())) {
                return i;
            }
        }
        String part = ask.role() == null ? DoorKinds.TARGET : DoorKinds.RECIPIENT;
        for (int i : ask.options()) {
            if (kinds.same(part, p, earlier.get(i).value())) {
                return i;
            }
        }
        return -1;
    }

    /** What the person is told when they meant another one than the step used: it won't run, and how to go on. */
    static String another(String used, String meant) {
        return "This was for " + used + ", so it won't run. Send your request again and name " + meant + ".";
    }

    /**
     * What the person picked on a card whose step used another value, for their app to offer asking again with it; null
     * for any other card, and when the request can't be read.
     */
    static String meant(StoredHold hold, TaskEnvelope task) {
        int place = hold != null ? hold.pickedOther() : -1;
        if (place < 0 || task == null || task.task() == null || place >= task.task().earlierValues().size()) {
            return null;
        }
        return task.task().earlierValues().get(place).value();
    }

    private static void once(List<String> list, String value) {
        if (!list.contains(value)) {
            list.add(value);
        }
    }
}
