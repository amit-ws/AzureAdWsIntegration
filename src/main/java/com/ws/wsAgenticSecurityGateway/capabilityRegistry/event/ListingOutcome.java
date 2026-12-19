package com.ws.wsAgenticSecurityGateway.capabilityRegistry.event;

/**
 * How the listing of one kind ended.
 *
 * @param status what happened
 * @param count  the items listed, for COMPLETED; 0 otherwise
 */
public record ListingOutcome(Status status, int count) {

    public enum Status {
        /** The list call returned. */
        COMPLETED,
        /** The kind isn't offered: not advertised, or the server answered "not supported". A completed empty listing. */
        NOT_OFFERED,
        /** That kind's call threw. */
        FAILED,
        /** Not attempted, because an earlier call in the same listing ended it. */
        NOT_RUN,
        /** An agent's card couldn't be fetched. */
        FETCH_FAILED,
        /** An agent's card was fetched but couldn't be read. */
        UNREADABLE,
        /** The listing was skipped, for example a card that names a member twice. */
        SKIPPED,
        /** An agent's card was read but failed its signature check, so the gateway didn't take it (engine Step 40). */
        REJECTED
    }

    public static final ListingOutcome NOT_OFFERED = new ListingOutcome(Status.NOT_OFFERED, 0);
    public static final ListingOutcome FAILED = new ListingOutcome(Status.FAILED, 0);
    public static final ListingOutcome NOT_RUN = new ListingOutcome(Status.NOT_RUN, 0);

    public static ListingOutcome completed(int count) {
        return new ListingOutcome(Status.COMPLETED, count);
    }

    /** Whether the listing is complete for this kind, so its rows missing from it are gone (an empty one included). */
    public boolean isComplete() {
        return status == Status.COMPLETED || status == Status.NOT_OFFERED;
    }

    /** "COMPLETED:133" or "NOT_OFFERED", as the sync record keeps it. */
    public String text() {
        return status == Status.COMPLETED ? status + ":" + count : status.name();
    }
}
