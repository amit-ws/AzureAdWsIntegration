package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.Money;
import com.ws.wsAgenticSecurityGateway.intent.model.RequestPlan;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.pack.DoorPlans;

import java.util.List;

/**
 * Tells whether a request already says everything its changes and sends need (build order step 115). Plain code over
 * the door's request forms and what was read of the message. A look-up of something such a request doesn't name is most
 * likely extra, so the gateway leaves it out the first time instead of asking the person about it, and asks when the
 * same call is made again: what a send says may still have to be looked up. Every other request asks straight away.
 */
public final class CompleteRequest {

    private CompleteRequest() {
    }

    /**
     * Whether the request says it all: it asks for a change or a send, none of them is only asked about or hangs on a
     * condition, nothing in it is left open, each of its changes names what its form asks for, and one of its sends
     * does (the words left over beside a send are kept as a part of their own).
     *
     * <p>An amount left open is something to look up, so such a request doesn't say it all. A way, a reason or a group
     * left open isn't: only the person can say it, on the step's own card. A request that only reads never does: what
     * it may look up is the whole of what it asks for.
     *
     * @param door      the door's request forms in force
     * @param spec      what was read of the message, or what the person confirmed on its plan card
     * @param kinds     the door's kinds of value
     * @param confirmed whether the person filled in and confirmed the request's plan
     */
    public static boolean saysAll(DoorPlans door, TaskSpec spec, DoorKinds kinds, boolean confirmed) {
        if (door == null || spec == null || spec.clauses() == null || spec.capture() == null
                || spec.capture().method() == CaptureMethod.FALLBACK || leavesOpen(spec, confirmed)) {
            return false;
        }
        List<Clause> changes = spec.asked(Clause.Effect.CHANGE);
        List<Clause> sends = spec.asked(Clause.Effect.SEND);
        if (changes.isEmpty() && sends.isEmpty() || spec.clauses().stream()
                .anyMatch(c -> c != null && c.effect() != Clause.Effect.READ && c.notPlain())) {
            return false;
        }
        DoorKinds k = kinds == null ? DoorKinds.NONE : kinds;
        DoorPlans.Step change = door.steps().get(RequestPlan.CHANGE);
        DoorPlans.Step send = door.steps().get(RequestPlan.SEND);
        return (changes.isEmpty() || change != null && changes.stream().allMatch(c -> names(change, c, k))
                && (!asksAmount(change) || amounts(spec) >= changes.size()))
                && (sends.isEmpty() || send != null && sends.stream().anyMatch(c -> names(send, c, k)));
    }

    /**
     * Whether the request may still be about something it doesn't name. What a message leaves open, the plan the person
     * confirmed settles, and what may be looked up too when one of its steps says it.
     */
    private static boolean leavesOpen(TaskSpec spec, boolean confirmed) {
        return spec.mayOffer() && !(confirmed && (spec.asked(Clause.Effect.READ).isEmpty() || spec.plan() != null
                && spec.plan().steps().stream().anyMatch(s -> RequestPlan.READ.equals(s.part()))));
    }

    /** Whether a part names everything of its own the form asks for, at least what it is about or who gets it. */
    private static boolean names(DoorPlans.Step form, Clause part, DoorKinds kinds) {
        boolean any = false;
        for (DoorPlans.Field f : form.fields()) {
            boolean named;
            switch (f.role()) {
                case DoorKinds.TARGET -> named = part.targets() != null && part.targets().stream()
                        .anyMatch(t -> t != null && fits(f, t.value(), kinds));
                case DoorKinds.RECIPIENT -> named = part.recipients() != null && part.recipients().stream()
                        .anyMatch(r -> r != null && r.value() != null);
                case DoorKinds.QUANTITY -> named = part.quantity() != null && fits(f, part.quantity().value(), kinds);
                case DoorKinds.NEW_VALUE -> named = part.newValues() != null && part.newValues().stream()
                        .anyMatch(v -> v != null && fits(f, v.value(), kinds));
                default -> {
                    continue; // an amount is the whole request's; a way, a reason or a group is the person's to say
                }
            }
            if (!named) {
                return false;
            }
            any |= DoorKinds.TARGET.equals(f.role()) || DoorKinds.RECIPIENT.equals(f.role());
        }
        return any;
    }

    private static boolean fits(DoorPlans.Field f, String value, DoorKinds kinds) {
        return PlanMaker.fitting(f.kind(), f.type(), value, kinds) != null;
    }

    private static boolean asksAmount(DoorPlans.Step form) {
        return form.fields().stream().anyMatch(f -> DoorKinds.AMOUNT.equals(f.role()));
    }

    /** How many amounts of money the request names. "In full" names none: how much it is must be looked up. */
    private static long amounts(TaskSpec spec) {
        return spec.ceilings() == null ? 0 : spec.ceilings().stream()
                .filter(m -> m != null && m.op() != Money.Op.FULL && m.problem() == null).count();
    }
}
