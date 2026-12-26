package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueKind;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.EarlierValue;
import com.ws.wsAgenticSecurityGateway.intent.model.Money;
import com.ws.wsAgenticSecurityGateway.intent.model.RequestPlan;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;
import com.ws.wsAgenticSecurityGateway.intent.pack.DoorPlans;

import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;

/**
 * Decides whether a message needs a plan card before anything runs, and what the card starts with (build order step
 * 114). Plain code over what the door's config pack says and what was read of the message: no AI decides what a goal
 * allows. A message gets one when
 * <ul>
 *   <li>it asks for a goal the pack has a plan for ("handle this return") and leaves out something one of the plan's
 *   steps can't be done without; or</li>
 *   <li>it asks for several different things, one of them a change that names nothing it can act on ("refund the
 *   customer and let them know"), and nothing said earlier in the conversation could be what it means.</li>
 * </ul>
 * A message that already says everything gets none and works as it always did.
 */
public final class PlanMaker {

    private static final ClauseScanner SCANNER = ClauseScanner.english();

    private PlanMaker() {
    }

    /**
     * The plan the person must confirm for this message, or null when it needs none.
     *
     * @param door      the door's plans and forms in force
     * @param typed     only what the person typed, never pasted text
     * @param spec      what was read of the message
     * @param kinds     the door's kinds of value
     * @param namedMost the most values one request may name at the door; 0 for no limit of its own
     */
    public static RequestPlan planFor(DoorPlans door, String typed, TaskSpec spec, DoorKinds kinds, int namedMost) {
        if (door == null || spec == null) {
            return null;
        }
        DoorKinds k = kinds == null ? DoorKinds.NONE : kinds;
        DoorPlans.Plan goal = door.askedFor(typed);
        return goal != null && asked(goal, typed, k) ? ofGoal(door, goal, spec, k, namedMost)
                : ofParts(door, spec, k, namedMost);
    }

    /**
     * Whether the message asks for the goal to be done: not only asks about it ("did we handle this return?"), and
     * doesn't rule it out ("don't handle this return yet"). Read the way the message's actions are, with the goal's
     * words as the action. Words that couldn't be read that way ask for it: the card then asks, and runs nothing.
     */
    private static boolean asked(DoorPlans.Plan goal, String typed, DoorKinds kinds) {
        List<ClauseScanner.ActionWord> words = goal.phrases().stream()
                .map(p -> new ClauseScanner.ActionWord(p, Clause.Effect.CHANGE, null, goal.key())).toList();
        ClauseScanner.Result r = SCANNER.scan(typed, List.of(), words, null, kinds.zone());
        return r.failed() || !r.onlyNegatedEffects().contains(Clause.Effect.CHANGE)
                && r.moodOf(Clause.Effect.CHANGE) != Clause.Mood.QUESTION;
    }

    /**
     * The plan for a goal the pack names. A step the message rules out altogether is left out of it. What the message
     * asks for beside the goal is added as a step the person may leave out, so the card shows everything the request
     * would do. Null when the message already gives every step what it can't be done without.
     */
    private static RequestPlan ofGoal(DoorPlans door, DoorPlans.Plan goal, TaskSpec spec, DoorKinds kinds,
                                      int namedMost) {
        List<RequestPlan.Step> steps = new ArrayList<>();
        Set<String> parts = new LinkedHashSet<>();
        for (DoorPlans.Step s : goal.steps()) {
            if (!ruledOut(spec, effect(s.part()))) {
                steps.add(step(s, s.optional(), spec, kinds, namedMost));
            }
            parts.add(s.part());
        }
        if (steps.stream().allMatch(s -> s.optional() || s.filled())) {
            return null;
        }
        for (String part : List.of(RequestPlan.CHANGE, RequestPlan.SEND)) {
            DoorPlans.Step own = door.steps().get(part);
            if (own != null && !parts.contains(part) && !spec.asked(effect(part)).isEmpty()) {
                steps.add(step(own, true, spec, kinds, namedMost));
            }
        }
        return new RequestPlan(goal.key(), goal.title(), steps);
    }

    /**
     * The plan made of the message's own parts: its change, and its send when it asks for one. Null unless the message
     * was read, asks for its one change beside something else, and names nothing the change could act on, here or
     * earlier in the conversation. Every step may be left out, as long as one stays.
     */
    private static RequestPlan ofParts(DoorPlans door, TaskSpec spec, DoorKinds kinds, int namedMost) {
        DoorPlans.Step form = door.steps().get(RequestPlan.CHANGE);
        if (form == null || spec.capture() == null || spec.capture().method() == CaptureMethod.FALLBACK
                || spec.asked(Clause.Effect.CHANGE).size() != 1
                || !spec.sendAsked() && spec.asked(Clause.Effect.READ).isEmpty()) {
            return null;
        }
        RequestPlan.Step change = step(form, true, spec, kinds, namedMost);
        RequestPlan.Field about = change.fields().stream().filter(f -> DoorKinds.TARGET.equals(f.role())).findFirst()
                .orElse(null);
        if (about == null || !about.required() || !about.values().isEmpty()) {
            return null;
        }
        if (spec.leavesOpen() && spec.earlierTargets().stream().map(EarlierValue::value)
                .anyMatch(v -> fitting(about.kind(), about.type(), v, kinds) != null)) {
            return null; // what was said earlier may be meant: the change's own card restates it or asks which one
        }
        List<RequestPlan.Step> steps = new ArrayList<>(List.of(change));
        DoorPlans.Step send = door.steps().get(RequestPlan.SEND);
        if (spec.sendAsked() && send != null) {
            steps.add(step(send, true, spec, kinds, namedMost));
        }
        return new RequestPlan(null, null, steps);
    }

    /** Whether the message asks for no such thing at all to be done ("don't refund anything"). */
    private static boolean ruledOut(TaskSpec spec, Clause.Effect effect) {
        return spec.notToDo().stream().anyMatch(c -> c.effect() == effect && c.direction() == null
                && (c.targets() == null || c.targets().isEmpty()));
    }

    /** The part of a request a step is, as the request's parts name it; null for one no request has. */
    private static Clause.Effect effect(String part) {
        return new RequestPlan.Step(part, null, null, false, null).effect();
    }

    /** One step, starting with what the message names for it. */
    private static RequestPlan.Step step(DoorPlans.Step s, boolean optional, TaskSpec spec, DoorKinds kinds,
                                         int namedMost) {
        List<RequestPlan.Field> fields = new ArrayList<>();
        for (DoorPlans.Field f : s.fields()) {
            int most = namedMost >= 1 ? Math.min(f.most(), namedMost) : f.most();
            List<String> values = named(effect(s.part()), f, spec, kinds);
            fields.add(new RequestPlan.Field(f.role(), f.kind(), f.required(), most, f.label(), f.type(), f.ways(),
                    values.size() <= most ? values : values.subList(0, most)));
        }
        return new RequestPlan.Step(s.part(), s.action(), s.text(), optional, fields);
    }

    /**
     * The values the message names for one field, as their kind shows them, each once: from its parts of the step's own
     * effect. What a step is about may also come from the message's other parts: for a read, when no part asks for one
     * of its own, and for a field that takes one type of value, when its own parts name none of that type.
     */
    private static List<String> named(Clause.Effect effect, DoorPlans.Field f, TaskSpec spec, DoorKinds kinds) {
        List<Clause> own = spec.asked(effect);
        Set<String> out = new LinkedHashSet<>();
        switch (f.role()) {
            case DoorKinds.TARGET -> {
                own.forEach(c -> fitting(f, c.targets(), kinds, out));
                if (out.isEmpty() && (effect == Clause.Effect.READ || f.type() != null)) {
                    fitting(f, spec.targets(), kinds, out);
                }
            }
            case DoorKinds.QUANTITY -> own.forEach(c -> add(f, c.quantity(), kinds, out));
            case DoorKinds.AUDIENCE -> own.forEach(c -> add(f, c.audience(), kinds, out));
            case DoorKinds.NEW_VALUE -> own.stream().filter(c -> c.newValues() != null)
                    .flatMap(c -> c.newValues().stream()).filter(v -> v != null)
                    .forEach(v -> add(f, new TaskSlot(v.value(), v.start(), v.end()), kinds, out));
            case DoorKinds.RECIPIENT -> own.stream().filter(c -> c.recipients() != null)
                    .flatMap(c -> c.recipients().stream()).filter(r -> r != null && r.value() != null)
                    .forEach(r -> out.add(r.value()));
            case DoorKinds.AMOUNT -> {
                List<Money> limits = spec.ceilings() == null ? List.of() : spec.ceilings().stream()
                        .filter(m -> m != null && m.op() != Money.Op.FULL && m.problem() == null).toList();
                if (limits.size() == 1) {
                    out.add(limits.get(0).shown());
                }
            }
            default -> own.stream().map(Clause::direction).filter(d -> d != null && d.value() != null)
                    .forEach(d -> f.ways().stream().filter(w -> w.equalsIgnoreCase(d.value().strip())).forEach(out::add));
        }
        // Two values for a field that takes one leave it open: the person says which.
        return f.most() == 1 && out.size() > 1 ? List.of() : List.copyOf(out);
    }

    private static void fitting(DoorPlans.Field f, List<TaskTarget> targets, DoorKinds kinds, Set<String> out) {
        for (TaskTarget t : targets == null ? List.<TaskTarget>of() : targets) {
            String shown = t == null ? null : fitting(f.kind(), f.type(), t.value(), kinds);
            if (shown != null) {
                out.add(shown);
            }
        }
    }

    private static void add(DoorPlans.Field f, TaskSlot slot, DoorKinds kinds, Set<String> out) {
        String shown = slot == null ? null : fitting(f.kind(), f.type(), slot.value(), kinds);
        if (shown != null) {
            out.add(shown);
        }
    }

    /** A value as its kind shows it, when it is one of the kind and of the type asked for (any, for null); else null. */
    static String fitting(String kindKey, String type, String value, DoorKinds kinds) {
        ValueKind kind = kinds.kind(kindKey).orElse(null);
        if (kind == null || value == null) {
            return null;
        }
        Optional<ValueKind.Read> read = kind.readAsWritten(value, kinds.zone());
        return read.isPresent() && (type == null || type.equals(kind.typeOf(read.get().key()).orElse(null)))
                ? read.get().shown() : null;
    }
}
