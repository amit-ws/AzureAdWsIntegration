package com.ws.wsAgenticSecurityGateway.intent.model;

/** Where a hold is in its life (intent-authZ MVP, piece 8; piece 9 drives the approve and run steps). */
public enum HoldStatus {
    /** Waiting for the person. */
    PENDING,
    /** Approved and running now (only one approval can get here). */
    EXECUTING,
    /**
     * A value the person added to the request (build order step 69, ADD holds only): it counts as named for the
     * request's reads from now on. A waiting call the row carries runs once every value it needs is added (then
     * EXECUTING); until then, or when one of them isn't added, it stays here. Since build order step 114 also a plan
     * the person confirmed (PLAN holds), until the first step goes on with it (then DONE).
     */
    APPROVED,
    /**
     * Ran, or (for a "continue?" with no call) the person continued, or (for a plan) the request went on with what
     * they confirmed.
     */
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

    /**
     * Whether an ADD hold in this status means the person added its value (build order step 69): approved, and
     * whatever its waiting call did since. For a PLAN hold, that they confirmed the plan (build order step 114).
     */
    public boolean isAdded() {
        return this == APPROVED || this == EXECUTING || isRunResult();
    }
}
