package com.ws.wsAgenticSecurityGateway.intent.model;

/** Where a hold is in its life (intent-authZ MVP, piece 8; piece 9 drives the approve and run steps). */
public enum HoldStatus {
    /** Waiting for the person. */
    PENDING,
    /** Approved and running now (only one approval can get here). */
    EXECUTING,
    /** Ran, or (for a "continue?" with no call) the person continued. */
    DONE,
    /**
     * Approved, but it didn't go through: not sent (no delegation token, the server not connected), or the service
     * reported an error. For a "continue?" whose waiting call can't run, the person continued and the call wasn't run.
     */
    FAILED,
    /** The gateway stopped mid-run, or the service gave no clear answer: whether it ran is unknown. */
    OUTCOME_UNKNOWN,
    /** The person declined. */
    REJECTED,
    /** Nobody answered in time. */
    EXPIRED,
    /** The request was stopped while this was waiting. */
    CANCELLED;

    /** Statuses a hold can finish in after running. */
    public boolean isRunResult() {
        return this == DONE || this == FAILED || this == OUTCOME_UNKNOWN;
    }
}
