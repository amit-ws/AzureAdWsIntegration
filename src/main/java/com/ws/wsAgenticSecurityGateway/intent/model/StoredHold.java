package com.ws.wsAgenticSecurityGateway.intent.model;

import java.time.Instant;
import java.util.UUID;

/**
 * A hold as read back (intent-authZ MVP, piece 8). From a lookup, the fields are the row's plain copies and
 * {@link #envelope()} is null. From {@code HoldStore.verify}, every field except {@link #status()} comes from the
 * verified, sealed bytes (the plain copies must match them), and {@link #envelope()} is set.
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
        HoldEnvelope envelope) {

    /** Whether the hold is waiting and not yet past its expiry. */
    public boolean pendingAt(Instant now) {
        return status == HoldStatus.PENDING && expiresAt != null && now.isBefore(expiresAt);
    }
}
