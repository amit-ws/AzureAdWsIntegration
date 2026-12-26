package com.ws.wsAgenticSecurityGateway.intent.model;

import java.time.Instant;
import java.util.UUID;

/**
 * Where a request's plan stands (build order step 114), read from its card each time the request is read, never
 * remembered.
 *
 * @param at        where it stands
 * @param cardId    the card that asks for it; null before one was made
 * @param expiresAt when that card stops waiting; null before one was made
 * @param answer    what the person confirmed; null unless {@link At#CONFIRMED}
 * @param going     whether a step has gone on with the confirmed plan; false until then
 */
public record PlanState(At at, UUID cardId, Instant expiresAt, PlanAnswer answer, boolean going) {

    /** Where a plan stands. */
    public enum At {
        /** The request needs none. */
        NONE,
        /** No step asked for it yet. */
        NOT_ASKED,
        /** Its card waits for the person. */
        WAITING,
        /** The person confirmed it: the request is what they confirmed. */
        CONFIRMED,
        /** The person chose not to go ahead. */
        DECLINED,
        /** Its card stopped waiting, or was withdrawn, before the person answered. */
        ENDED,
        /** Its card doesn't check out against its seal: it confirms nothing. */
        CHANGED
    }

    /** A request that needs no plan. */
    public static final PlanState NONE = new PlanState(At.NONE, null, null, null, false);
    /** A request whose plan no step asked for yet. */
    public static final PlanState NOT_ASKED = new PlanState(At.NOT_ASKED, null, null, null, false);

    public PlanState {
        if (at == null || (at == At.CONFIRMED) != (answer != null)) {
            throw new IllegalArgumentException("A confirmed plan, and only one, has an answer");
        }
    }

    /** Whether the request may run no step yet, or none at all: it has a plan the person hasn't confirmed. */
    public boolean open() {
        return at != At.NONE && at != At.CONFIRMED;
    }

    /** Whether the person can still confirm it: no card was made yet, or it waits. */
    public boolean waits() {
        return at == At.NOT_ASKED || at == At.WAITING;
    }

    public boolean confirmed() {
        return at == At.CONFIRMED;
    }
}
