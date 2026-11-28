package com.ws.wsAgenticSecurityGateway.intent.model;

import java.util.UUID;

/**
 * What the gateway found when it looked for the person's task sealed into the caller's token, on one call
 * (intent-authZ MVP, piece 6). It never decides anything: later checks turn a missing or bad seal into an answer.
 *
 * @param outcome what happened
 * @param detail  a short reason (never a claim value)
 * @param taskId  the sealed task's id, when one could be read
 */
public record SealOutcome(Outcome outcome, String detail, UUID taskId) {

    /** What happened. */
    public enum Outcome {
        /** The caller's token isn't one the gateway issued, and carries no task reference (the person's own sign-in). */
        NONE,
        /** A task reference was read from the gateway's own token and carried onto this call. */
        CARRIED,
        /** The gateway's own token carries no task reference (minted with intent off, or the step before had none). */
        MISSING,
        /** The gateway's own token carries a task reference that isn't exactly {id, s256}, or it couldn't be read. */
        MALFORMED,
        /** A task reference on a token the gateway didn't issue: ignored. */
        FOREIGN,
        /** The token was issued for another tenant than this call's: not carried. */
        WRONG_TENANT
    }

    public static SealOutcome of(Outcome outcome, String detail) {
        return new SealOutcome(outcome, detail, null);
    }
}
