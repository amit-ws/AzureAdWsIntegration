package com.ws.wsAgenticSecurityGateway.intent.model;

/** The result of verifying a stored hold's bytes (intent-authZ MVP, piece 8). */
public record HoldCheck(Result result, StoredHold hold) {

    public enum Result {
        /** The stored bytes are intact and belong to this hold. */
        VALID,
        /** No such hold. */
        NONE,
        /** The stored bytes were changed, or don't belong to this hold. */
        EDITED
    }

    public boolean isValid() {
        return result == Result.VALID;
    }

    public static HoldCheck of(Result result) {
        return new HoldCheck(result, null);
    }
}
