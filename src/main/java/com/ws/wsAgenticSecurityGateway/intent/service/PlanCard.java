package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.capture.PlanReader;
import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueKind;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.PlanAnswer;
import com.ws.wsAgenticSecurityGateway.intent.model.PlanState;
import com.ws.wsAgenticSecurityGateway.intent.model.RequestPlan;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

/**
 * What a request's plan says (build order step 114): on its card, with what the person fills in; in the request's own
 * box once they confirmed it, with what they filled in; and where the plan stands, in one set of words for every screen.
 * What the person typed is shown only to them and to the admins who may read the request itself, never in a record.
 */
final class PlanCard {

    /** The answers a plan's card takes, for a screen that sent another. */
    static final String USE_PLAN = "Answer this one with Confirm or Not now.";
    /** Confirm without what the card asks for. */
    static final String FILL_IN = "Fill in the plan on its card first. Nothing was confirmed.";
    /** Confirm with something that can't be read, when it is about more than one place. */
    static final String LOOK_AGAIN = "Some of this needs another look. Nothing was confirmed yet.";
    static final String CONFIRMED = "Confirmed. Go on with it in your chat.";
    static final String NOT_NOW = "Not confirmed. Nothing will run for this request.";
    /** Not now outside On: the request is over, but steps aren't checked, so they still run. */
    static final String NOT_NOW_CHECKS_OFF = "Not confirmed. Task checks are off right now, so steps the assistant "
            + "takes for this request still run.";
    static final String ALREADY_CONFIRMED = "You already confirmed this plan.";
    static final String ALREADY_DECLINED = "You already chose not to go ahead with this plan.";
    static final String TOO_LATE = "This plan wasn't confirmed in time, so nothing ran. Send your message again if you "
            + "still want it.";
    static final String RECORD_CHANGED = "The record of this request's plan couldn't be verified, so it can't be "
            + "confirmed and nothing runs. Send your message again to start a new request.";
    static final String UNREADABLE = "This request can't be read right now, so its plan can't be confirmed.";
    /** After the reason a plan can't be confirmed: what its card can still be answered with. */
    static final String STILL_NOT_NOW = "You can still choose Not now.";
    /** The request's box, while a confirmed plan waits for the person to go on with it in the chat. */
    static final String GO_ON_NOTE = "You confirmed the plan. Go on, and the assistant carries it out with what you "
            + "filled in.";

    /** Where a plan stands, as every screen's status word. */
    static final String STATUS_CONFIRMED = "confirmed";

    private PlanCard() {
    }

    // ── The card ─────────────────────────────────────────────────────

    /**
     * The plan as its card asks for it: each step with its line, whether it may be left out, and its boxes, each with
     * what it is called, whether it must be filled in, how many values it takes, the choices of a list to pick from,
     * and what the message already says.
     */
    static Map<String, Object> toFill(RequestPlan plan, DoorKinds kinds) {
        List<Map<String, Object>> steps = new ArrayList<>();
        for (RequestPlan.Step s : plan.steps()) {
            List<Map<String, Object>> fields = new ArrayList<>();
            for (RequestPlan.Field f : s.fields()) {
                Map<String, String> options = options(f, kinds);
                Map<String, Object> box = new LinkedHashMap<>();
                box.put("label", f.label());
                box.put("required", f.required());
                box.put("most", f.most());
                box.put("options", options.isEmpty() ? null : options.entrySet().stream()
                        .map(o -> Map.of("value", o.getKey(), "label", o.getValue())).toList());
                box.put("value", String.join(", ", f.values()));
                fields.add(box);
            }
            Map<String, Object> step = new LinkedHashMap<>();
            step.put("text", s.text());
            step.put("optional", s.optional());
            step.put("fields", fields);
            steps.add(step);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("title", plan.title());
        out.put("steps", steps);
        return out;
    }

    /** What the card says is wrong, by its place in the plan (from 0), for the page to show beside each box. */
    static List<Map<String, Object>> problems(List<PlanReader.Problem> found) {
        List<Map<String, Object>> out = new ArrayList<>();
        for (PlanReader.Problem p : found) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("step", p.step());
            m.put("field", p.field());
            m.put("text", p.text());
            out.add(m);
        }
        return out;
    }

    /** What the person is told when their answer can't be read: the one thing wrong, or that several are. */
    static String problem(List<PlanReader.Problem> found) {
        return found.size() == 1 && found.get(0).step() == null ? found.get(0).text() : LOOK_AGAIN;
    }

    // ── What they confirmed ──────────────────────────────────────────────────

    /**
     * The plan as the request's box shows it: where it stands and, once the person confirmed it, each step with what
     * they filled in (a box they left empty isn't listed) and the ones they left out. Null for a request with no plan,
     * and until a step asked for it.
     */
    static Map<String, Object> view(RequestPlan plan, PlanState state, DoorKinds kinds) {
        if (plan == null || state == null || state.at() == PlanState.At.NONE || state.at() == PlanState.At.NOT_ASKED) {
            return null;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("at", at(state));
        out.put("title", plan.title());
        out.put("steps", state.confirmed() ? confirmed(plan, state.answer(), kinds) : null);
        out.put("going", state.confirmed() ? state.going() : null);
        return out;
    }

    /** Where a plan that was asked for stands, in one word for the screens. */
    private static String at(PlanState state) {
        return switch (state.at()) {
            case WAITING -> "waiting";
            case CONFIRMED -> STATUS_CONFIRMED;
            case DECLINED -> "declined";
            case CHANGED -> "changed";
            default -> "ended";
        };
    }

    /**
     * The plan as an admin's run report shows it: where it stands, when the person confirmed it, and each of its steps
     * with whether they kept it. Never what they filled in. Null for a request with no plan, and until a step asked for
     * it.
     */
    static Map<String, Object> report(RequestPlan plan, PlanState state) {
        if (plan == null || state == null || state.at() == PlanState.At.NONE || state.at() == PlanState.At.NOT_ASKED) {
            return null;
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("at", at(state));
        out.put("title", plan.title());
        out.put("text", switch (state.at()) {
            case WAITING -> "Waiting for the person to confirm it.";
            case CONFIRMED -> state.going() ? "The person confirmed it, and the request went on with it."
                    : "The person confirmed it. The request hasn't gone on with it yet.";
            case DECLINED -> "The person chose not to go ahead with it.";
            case CHANGED -> "Its record was changed outside the gateway, so it confirms nothing.";
            default -> "It wasn't confirmed before its card closed.";
        });
        out.put("confirmedAt", state.confirmed() ? Instant.ofEpochSecond(state.answer().at()).toString() : null);
        List<Map<String, Object>> steps = new ArrayList<>();
        for (int i = 0; i < plan.steps().size(); i++) {
            Map<String, Object> step = new LinkedHashMap<>();
            step.put("text", plan.steps().get(i).text());
            step.put("kept", state.confirmed() ? state.answer().steps().get(i).kept() : null);
            steps.add(step);
        }
        out.put("steps", steps);
        return out;
    }

    /** What the record of a confirmed plan says: how many steps were kept and left out, and how many values they hold. */
    static Map<String, Object> counts(PlanAnswer answer) {
        long kept = answer.steps().stream().filter(PlanAnswer.Step::kept).count();
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("stepsKept", kept);
        out.put("stepsLeftOut", answer.steps().size() - kept);
        out.put("valuesFilledIn", answer.steps().stream().flatMap(s -> s.fields().stream())
                .mapToLong(f -> f.values().size()).sum());
        return out;
    }

    /** Each step of a confirmed plan: its line, whether the person kept it, and what they filled in. */
    static List<Map<String, Object>> confirmed(RequestPlan plan, PlanAnswer answer, DoorKinds kinds) {
        List<Map<String, Object>> steps = new ArrayList<>();
        for (int i = 0; i < plan.steps().size(); i++) {
            RequestPlan.Step s = plan.steps().get(i);
            PlanAnswer.Step a = answer.steps().get(i);
            List<Map<String, Object>> fields = new ArrayList<>();
            for (int j = 0; a.kept() && j < s.fields().size(); j++) {
                RequestPlan.Field f = s.fields().get(j);
                List<String> values = a.fields().get(j).values();
                if (values.isEmpty()) {
                    continue;
                }
                Map<String, String> options = options(f, kinds);
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("label", f.label());
                m.put("values", values.stream().map(v -> options.getOrDefault(v, v)).toList());
                fields.add(m);
            }
            Map<String, Object> step = new LinkedHashMap<>();
            step.put("text", s.text());
            step.put("kept", a.kept());
            step.put("fields", fields);
            steps.add(step);
        }
        return steps;
    }

    /**
     * What a box lets the person choose from, by the value it sends, each as people read it: the ways an action goes,
     * or the choices of its kind of value. Empty for a box they type in.
     */
    static Map<String, String> options(RequestPlan.Field f, DoorKinds kinds) {
        Map<String, String> out = new LinkedHashMap<>();
        if (f.kind() == null) {
            f.ways().forEach(w -> out.put(w, plain(w)));
            return out;
        }
        Optional<ValueKind> kind = kinds == null ? Optional.empty() : kinds.kind(f.kind());
        kind.map(ValueKind::choices).ifPresent(c -> c.forEach((name, words) ->
                out.put(name, words.isEmpty() ? plain(name) : capital(words.get(0)))));
        return out;
    }

    /** A config pack's code as people read it: "Write off" for WRITE_OFF. */
    static String plain(String code) {
        return capital(code.toLowerCase(Locale.ROOT).replace('_', ' ').strip());
    }

    private static String capital(String words) {
        return words.isEmpty() ? words : words.substring(0, 1).toUpperCase(Locale.ROOT) + words.substring(1);
    }

    // ── Where it stands ──────────────────────────────────────────────────

    /** Where a plan stands as a short label; null for a card that was withdrawn, whose label says by what. */
    static String label(StoredHold h, Instant now) {
        return switch (h.status()) {
            case PENDING -> h.pendingAt(now) ? "Waiting for you" : "Expired";
            case APPROVED, EXECUTING, DONE, FAILED, OUTCOME_UNKNOWN -> "Confirmed";
            case REJECTED -> "Not confirmed";
            case EXPIRED -> "Expired";
            case CANCELLED -> null;
        };
    }

    /** What each answer does, while it waits; what to do now, once nobody answered in time; null otherwise. */
    static String meaning(StoredHold h, Instant now) {
        if (h.pendingAt(now)) {
            return "Once you confirm it, your request can go ahead with what you fill in. Anything in it that changes "
                    + "or sends something still shows you its own card first. Not now means nothing runs.";
        }
        return h.status() == HoldStatus.PENDING || h.status() == HoldStatus.EXPIRED
                ? "Nobody answered in time, so nothing ran. Send your message again if you still want it." : null;
    }

    /** Where a plan stands, told to the person; null for a card that was withdrawn. */
    static String message(StoredHold h, Instant now) {
        return switch (h.status()) {
            case PENDING -> h.pendingAt(now) ? "Waiting for your answer." : "Nobody answered in time. Nothing ran.";
            case APPROVED -> "You confirmed it. Nothing has run yet.";
            case EXECUTING, DONE, FAILED, OUTCOME_UNKNOWN -> "You confirmed it, and your request went on with it.";
            case REJECTED -> "You chose not to go ahead. Nothing ran.";
            case EXPIRED -> "Nobody answered in time. Nothing ran.";
            case CANCELLED -> null;
        };
    }

    /** Where a plan stands, told to an admin; null for a card that was withdrawn. Never what the person filled in. */
    static String adminMessage(StoredHold h, Instant now) {
        return switch (h.status()) {
            case PENDING -> h.pendingAt(now) ? "Waiting for the person." : "Nobody answered in time.";
            case APPROVED -> "The person confirmed the plan. Nothing has run yet.";
            case EXECUTING, DONE, FAILED, OUTCOME_UNKNOWN -> "The person confirmed the plan, and the request went on "
                    + "with it.";
            case REJECTED -> "The person chose not to go ahead with the plan.";
            case EXPIRED -> "Nobody answered in time.";
            case CANCELLED -> null;
        };
    }
}
