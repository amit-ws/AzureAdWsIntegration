package com.ws.wsAgenticSecurityGateway.orchestration.model;

/**
 * What happened when an approved call was run (intent-authZ MVP, piece 9).
 *
 * @param outcome       how far it got
 * @param code          a short code for the records (never shown to the person), or null
 * @param reason        what happened, in plain words for the person (no ids, rule names or internals)
 * @param tryAgain      whether the same answer may work in a moment (the service wasn't connected); nothing changed
 * @param result        the tool's result when it was sent and came back (ok or the tool's own error), else null
 * @param correlationId the run's correlation id (joins its records), or null when it never started
 * @param traceId       the run's trace id (the held step's), or null when it never started
 */
public record ApprovedRun(Outcome outcome, String code, String reason, boolean tryAgain, CapabilityResult result,
                          String correlationId, String traceId) {

    public enum Outcome {
        /** A re-check refused it before it was claimed: nothing was sent and the hold still waits. */
        NOT_RUN,
        /** The claim was lost or refused (another answer won, the request was busy or stopped): nothing was sent. */
        NOT_CLAIMED,
        /** It ran once and the service answered without an error. */
        DONE,
        /** Approved, but it didn't go through: not sent (token or connection), or the service reported an error. */
        FAILED,
        /** It may have run: the service gave no clear answer. */
        OUTCOME_UNKNOWN
    }

    /** Whether the hold was claimed for this run (only then is it finished as DONE, FAILED or OUTCOME_UNKNOWN). */
    public boolean claimed() {
        return outcome == Outcome.DONE || outcome == Outcome.FAILED || outcome == Outcome.OUTCOME_UNKNOWN;
    }

    public static ApprovedRun notRun(String code, String reason, boolean tryAgain, String correlationId,
                                     String traceId) {
        return new ApprovedRun(Outcome.NOT_RUN, code, reason, tryAgain, null, correlationId, traceId);
    }

    public static ApprovedRun notClaimed(String correlationId, String traceId) {
        return new ApprovedRun(Outcome.NOT_CLAIMED, "NOT_CLAIMED", null, false, null, correlationId, traceId);
    }
}
