package com.ws.wsAgenticSecurityGateway.intent.model;

import java.time.Instant;
import java.util.UUID;

/**
 * A hold as read back (intent-authZ MVP, piece 8). From a lookup, the fields are the row's plain copies and
 * {@link #envelope()} is null. From {@code HoldStore.verify}, every field except {@link #status()} comes from the
 * verified, sealed bytes (the plain copies must match them), and {@link #envelope()} is set. {@link #statusReason()} is
 * always read from the row, like the status: why the hold is in its state (a code such as {@code intent-off}, or a
 * phrase), or null.
 */
public record StoredHold(
        UUID id,
        HoldKind kind,
        HoldCard card,
        HoldStatus status,
        UUID taskId,
        String callMac,
        String publicName,
        String tenant,
        Instant expiresAt,
        HoldEnvelope envelope,
        String statusReason) {

    /** Why a card was withdrawn because its request took a step while task checks were off (M0b). */
    public static final String WITHDRAWN_INTENT_OFF = "intent-off";

    /** Why a card was withdrawn because a gateway admin withdrew that one card (build order step 13). */
    public static final String WITHDRAWN_BY_ADMIN = "admin-withdrawn";

    /**
     * Build order step 72: why an open-ended card (a "continue?" question or values to add) was closed: the person's
     * newer message in the same conversation ended its request, so it is no longer needed.
     */
    public static final String WITHDRAWN_NO_LONGER_NEEDED = "no-longer-needed";

    /**
     * Build order step 72: why an exact-action card was withdrawn: the person's newer request in the same conversation
     * has a card for the same action and target, which replaces it.
     */
    public static final String WITHDRAWN_REPLACED = "replaced";

    /**
     * Build order step 113: how the reason of a card the person said no to begins when they meant another value of their
     * earlier messages than its step used: these words, then the place of the one they meant in the request's own list
     * of them (never the value).
     */
    private static final String PICKED_OTHER = "picked-other:";

    /** The reason to close a card with when the person meant the earlier value at this place instead (step 113). */
    public static String pickedOther(int place) {
        return PICKED_OTHER + place;
    }

    /** A hold whose reason for its status isn't known (or doesn't matter to the caller). */
    public StoredHold(UUID id, HoldKind kind, HoldCard card, HoldStatus status, UUID taskId, String callMac,
                      String publicName, String tenant, Instant expiresAt, HoldEnvelope envelope) {
        this(id, kind, card, status, taskId, callMac, publicName, tenant, expiresAt, envelope, null);
    }

    /** Whether the hold was withdrawn because its request took a step while task checks were off. */
    public boolean withdrawnForIntentOff() {
        return status == HoldStatus.CANCELLED && WITHDRAWN_INTENT_OFF.equals(statusReason);
    }

    /**
     * Build order step 113: the place, in the request's list of earlier values, of the one the person meant instead of the
     * one the held step used; -1 for a card that wasn't closed that way.
     */
    public int pickedOther() {
        if (status != HoldStatus.REJECTED || statusReason == null || !statusReason.startsWith(PICKED_OTHER)) {
            return -1;
        }
        String place = statusReason.substring(PICKED_OTHER.length());
        return place.matches("[0-9]{1,3}") ? Integer.parseInt(place) : -1;
    }

    /** Whether the hold is waiting and not yet past its expiry. */
    public boolean pendingAt(Instant now) {
        return status == HoldStatus.PENDING && expiresAt != null && now.isBefore(expiresAt);
    }
}
