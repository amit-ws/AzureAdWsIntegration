package com.ws.wsAgenticSecurityGateway.intent.model;

/**
 * Where a stored label stands (engine M3). Only an approved label decides anything; STALE is approved and flagged,
 * and decides only while its tool's wording alone changed.
 */
public enum LabelStatus {

    /** Written (from a reference pack; later also by the drafter), not approved: it decides nothing. */
    DRAFT,

    /** Approved by a person or, in development only, by the automatic development setup: it decides steps. */
    APPROVED,

    /**
     * Approved, but its tool has changed since. While only the tool's wording changed it is flagged and still decides;
     * once the tool changed beyond wording, or the change can't be told, it decides nothing until approved again
     * (build order step 41).
     */
    STALE,

    /** No longer in use: it decides nothing and is kept with its history. */
    RETIRED;

    /**
     * Whether a label in this state was approved: Approved, or Stale (approved for another version of its tool). Whether
     * it decides steps is {@link StoredLabel#decides()}: a Stale label decides only while its tool's wording alone
     * changed (build order step 41).
     */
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
