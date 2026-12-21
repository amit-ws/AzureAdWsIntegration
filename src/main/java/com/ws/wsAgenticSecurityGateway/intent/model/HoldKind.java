package com.ws.wsAgenticSecurityGateway.intent.model;

/** What a hold is (intent-authZ MVP, piece 8). */
public enum HoldKind {
    /** One exact tool call, held for the person's approval; it runs once if they approve. */
    CALL,
    /** The task's one "needs more lookups, continue?" question; it may carry the tool call that went over. */
    BUDGET,
    /**
     * One value a step reads that the request doesn't name, waiting for the person to add it to the request (build
     * order step 69): one row per value per request, grouped on one card. The row of the first new value a step asks
     * for may carry that step's tool call, which runs once when every value it needs is added. It carries no call
     * identity, so a step the person's answer allows later is never refused as already handled.
     */
    ADD
}
