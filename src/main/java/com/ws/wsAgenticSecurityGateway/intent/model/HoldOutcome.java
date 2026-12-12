package com.ws.wsAgenticSecurityGateway.intent.model;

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
 */
public record HoldOutcome(Result result, UUID holdId, boolean waiting, String detail) {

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
        NOT_CHECKED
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
