package com.ws.wsAgenticSecurityGateway.intent.model;

import java.util.List;
import java.util.UUID;

/**
 * What happened when a step needed a person's approval (intent-authZ MVP, piece 8), or when an allowed tool call was
 * found to already have a hold. Whatever the outcome, the step itself is never run here; {@link #waiting()} says
 * whether a card is really waiting for the person (reply -33020) or the step was simply refused (reply -33003).
 *
 * @param result  what happened
 * @param holdId  the hold the person sees, or null
 * @param waiting whether a card is waiting for the person
 * @param detail  the reply's plain-words detail for the agent, or null for the unchanged intent-off reply
 * @param adds    the values the step waits on the person to add (build order step 69), for its records; empty for
 *                every other outcome
 */
public record HoldOutcome(Result result, UUID holdId, boolean waiting, String detail, List<AddItem> adds) {

    public HoldOutcome {
        adds = adds == null ? List.of() : List.copyOf(adds);
    }

    /** An outcome with no values to add. */
    public HoldOutcome(Result result, UUID holdId, boolean waiting, String detail) {
        this(result, holdId, waiting, detail, List.of());
    }

    /**
     * A value a step waits on the person to add (build order step 69), for the step's records: its card, the value as
     * the door's kind shows it, and whether this step asked for it (false: an earlier step did).
     */
    public record AddItem(UUID holdId, String value, boolean asked) {
    }

    public enum Result {
        /** The step is in Off: today's reply, nothing stored. */
        OFF,
        /** A new hold for this exact call. */
        HELD,
        /** This exact call is already waiting: the same hold. */
        SAME,
        /** The task's "continue?" question was raised. */
        BUDGET_ASKED,
        /** A "continue?" question is already waiting; this step was refused without a new card. */
        BUDGET_WAITING,
        /** This exact call was already approved and handled. */
        ALREADY_HANDLED,
        /** The person declined this exact call. */
        DECLINED,
        /** Nobody approved this exact call in time. */
        EXPIRED,
        /** The request was stopped. */
        CANCELLED,
        /** This kind of step can't be held in the MVP (agent-to-agent, prompt, resource). */
        NOT_HOLDABLE,
        /** Too many actions in this request are already waiting. */
        CAP_REACHED,
        /** This request has already asked the person about too many actions in all. */
        HOLD_LIMIT,
        /** The call is too large to hold. */
        TOO_LARGE,
        /** The step has no valid task to hold it against. */
        NO_TASK,
        /** A blocking fact is true for this step: no approval can lift it. */
        DENY_FACT,
        /** The hold couldn't be stored. */
        NOT_HELD,
        /** An allowed call couldn't be checked against the person's earlier answers about it. */
        NOT_CHECKED,
        /**
         * The person was asked to add values the step reads that the request doesn't name (build order step 69): a new
         * card, which keeps this step's tool call when it is the first to ask for one of them.
         */
        ADD_ASKED,
        /** Every value the step needs added is already waiting for the person: the same card, nothing new kept. */
        ADD_WAITING,
        /** The person chose not to add a value the step uses. */
        ADD_DECLINED,
        /** Nobody added a value the step uses in time, or it was withdrawn. */
        ADD_EXPIRED,
        /** The request has already asked the person to add as many values as it may. */
        ADD_LIMIT,
        /**
         * Every value the step needed added was added while it was checked: nothing is kept, and the step can be tried
         * again now.
         */
        ADD_RETRY,
        /**
         * The request's record of the person's answers about values to add doesn't check out (build order step 70): no
         * value it doesn't name is used, and none is offered to the person again.
         */
        ADD_RECORD_CHANGED,
        /**
         * Build order step 71: this exact call was approved and ran, and the person is finishing the answer with it:
         * the agent that asked for it gets the call's kept answer, once, and nothing is sent again.
         */
        SERVED,
        /**
         * Build order step 89: a change or send caused by work the person approved on a card (its {@code holdId}),
         * which allows one such step, and an earlier one made it: this one wasn't sent.
         */
        APPROVED_CHANGE_MADE,
        /**
         * Build order step 89: a step caused by work the person approved on a card (its {@code holdId}) needed a card
         * of its own: approved work can't ask the person again, so it wasn't run.
         */
        APPROVED_RUN_NO_ASK,
        /**
         * Build order step 91: the step needed the person's yes, but it goes with the asking agent's own sign-in to the
         * service, which a step run after an approval can't use (it runs outside the agent's session): refused with
         * that reason, never shown as a card that can't run.
         */
        OWN_CREDENTIALS,
        /**
         * Build order step 114: the request has a plan the person hasn't confirmed, and this step asked them to: a new
         * card for the request, which keeps no step.
         */
        PLAN_ASKED,
        /** Build order step 114: the request's plan already waits for the person: the same card. */
        PLAN_WAITING,
        /** Build order step 114: the person chose not to go ahead with the request's plan, so none of it runs. */
        PLAN_DECLINED,
        /** Build order step 114: nobody confirmed the request's plan in time, or its card was withdrawn. */
        PLAN_EXPIRED,
        /** Build order step 114: the plan was confirmed while this step was checked: it can be tried again now. */
        PLAN_RETRY,
        /** Build order step 114: the record of the request's plan doesn't check out, so none of the request runs. */
        PLAN_RECORD_CHANGED
    }

    /** Build order step 71: the call's kept answer was handed to the agent finishing the answer; nothing was sent. */
    public static HoldOutcome served(UUID holdId) {
        return new HoldOutcome(Result.SERVED, holdId, false, null);
    }

    /** Whether the step got the kept answer of a call the person approved (build order step 71). */
    public boolean served() {
        return result == Result.SERVED;
    }

    /** Intent off: the unchanged reply. */
    public static HoldOutcome off() {
        return new HoldOutcome(Result.OFF, null, true, null);
    }

    /** An allowed call couldn't be checked against the person's earlier answers about it, so it was refused. */
    public static HoldOutcome notChecked() {
        return new HoldOutcome(Result.NOT_CHECKED, null, false,
                "This action couldn't be checked against the person's earlier answers about it, so it was not run.");
    }

    /** The step couldn't be held, so it was refused. */
    public static HoldOutcome notHeld() {
        return new HoldOutcome(Result.NOT_HELD, null, false,
                "This action needs a person's approval but couldn't be held for it, so it was not run.");
    }
}
