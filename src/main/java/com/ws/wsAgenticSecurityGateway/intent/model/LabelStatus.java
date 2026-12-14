package com.ws.wsAgenticSecurityGateway.intent.model;

/**
 * Where a stored label stands (engine M3). Only an approved label decides anything; STALE is approved and flagged.
 */
public enum LabelStatus {

    /** Written (from a reference pack; later also by the drafter), not approved: it decides nothing. */
    DRAFT,

    /** Approved by a person or, in development only, by the automatic development setup: it decides steps. */
    APPROVED,

    /** Approved, but its tool has changed since: flagged only, it still decides until the tool is reviewed again. */
    STALE,

    /** No longer in use: it decides nothing and is kept with its history. */
    RETIRED;

    /** Whether a label in this state decides steps. */
    public boolean applies() {
        return this == APPROVED || this == STALE;
    }

    /** The state with this name, or null for anything else. */
    public static LabelStatus of(String name) {
        if (name == null) {
            return null;
        }
        for (LabelStatus s : values()) {
            if (s.name().equals(name)) {
                return s;
            }
        }
        return null;
    }
}
