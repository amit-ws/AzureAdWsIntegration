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

    /** A hold whose reason for its status isn't known (or doesn't matter to the caller). */
    public StoredHold(UUID id, HoldKind kind, HoldCard card, HoldStatus status, UUID taskId, String callMac,
                      String publicName, String tenant, Instant expiresAt, HoldEnvelope envelope) {
        this(id, kind, card, status, taskId, callMac, publicName, tenant, expiresAt, envelope, null);
    }

    /** Whether the hold was withdrawn because its request took a step while task checks were off. */
    public boolean withdrawnForIntentOff() {
        return status == HoldStatus.CANCELLED && WITHDRAWN_INTENT_OFF.equals(statusReason);
    }

    /** Whether the hold is waiting and not yet past its expiry. */
    public boolean pendingAt(Instant now) {
        return status == HoldStatus.PENDING && expiresAt != null && now.isBefore(expiresAt);
    }
}
