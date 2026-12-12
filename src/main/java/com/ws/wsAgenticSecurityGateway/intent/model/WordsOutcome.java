package com.ws.wsAgenticSecurityGateway.intent.model;

import java.util.UUID;

/**
 * What the front door did with the person's words on one call (intent-authZ MVP, piece 5). It never decides anything:
 * later checks turn "no task" and "words from the wrong place" into answers.
 *
 * @param outcome what happened
 * @param detail  a short reason or the capture outcome (never the words)
 * @param taskId  the task, when one was created or reused
 */
public record WordsOutcome(Outcome outcome, String detail, UUID taskId) {

    /** What happened. */
    public enum Outcome {
        /** No words on this call (an agent's call, or a person's call without words). */
        NONE,
        /** First call of the turn: the words were captured and the task stored. */
        CREATED,
        /** A later call of the turn: the turn's task was reused. */
        REUSED,
        /** Words arrived from somewhere other than the console's own sign-in. */
        WRONG_PLACE,
        /** The gateway isn't in sign-in mode, so there is no person to own a task. */
        NO_AUTH,
        /** The words couldn't be used (too long, malformed, half there), or the store refused the task. */
        REFUSED,
        /** No tenant was resolved for the call. */
        NO_TENANT,
        /** The turn already has a task for different words. */
        CONFLICT,
        /** Something failed while looking up, capturing or storing the task. */
        STORE_ERROR,
        /**
         * The message's request already ran a step while task checks were off (M0b), so it can't go on now that they
         * are on: no task is used for it, and the person sends the message again.
         */
        STARTED_OFF
    }

    public static WordsOutcome of(Outcome outcome, String detail) {
        return new WordsOutcome(outcome, detail, null);
    }
}
