package com.ws.wsAgenticSecurityGateway.intent.model;

/** What a hold is (intent-authZ MVP, piece 8). */
public enum HoldKind {
    /** One exact tool call, held for the person's approval; it runs once if they approve. */
    CALL,
    /** The task's one "needs more lookups, continue?" question; it may carry the tool call that went over. */
    BUDGET
}
