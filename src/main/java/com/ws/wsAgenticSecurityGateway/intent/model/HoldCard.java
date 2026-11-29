package com.ws.wsAgenticSecurityGateway.intent.model;

/** Why the person is asked: the card the approvals panel shows (intent-authZ MVP, piece 8). First match wins. */
public enum HoldCard {
    /** A tool nobody has reviewed (no label, or a label that doesn't match the tool). */
    UNLABELLED,
    /** An order while the request was research-only. */
    CHANGE_IN_RESEARCH,
    /** An order in a trade request (there is no confirm card in the MVP). */
    CHANGE_NOT_CONFIRMED,
    /** A send. */
    SEND,
    /** The request has used its allowance of steps: continue? */
    BUDGET,
    /** An administrator's own approval rule, with no task fact behind it. */
    POLICY
}
