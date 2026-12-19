package com.ws.wsAgenticSecurityGateway.capabilityRegistry.event;

import java.time.Instant;

/**
 * A tool server or an agent left the gateway, so everything it declared is marked removed. Published by an admin's
 * delete, and by the nightly check for one whose settings no longer exist (a removal lost to a failed write, a stop or
 * a crash, engine plan Step 40); never by a disconnect, an update or a failed fetch (those leave the records as they
 * are).
 *
 * @param tenant    the tenant the owner belonged to
 * @param protocol  MCP or A2A
 * @param owner     the server's or agent's configured name
 * @param sequence  the removal's place among the listings of this process (ListingSequence), compared in memory only
 * @param removedAt when it was removed
 * @param trigger   what removed it: ADMIN_REMOVE or NIGHTLY_REMOVE
 */
public record CapabilityOwnerRemovedEvent(String tenant, String protocol, String owner, long sequence,
                                          Instant removedAt, CapabilitySyncEvent.Trigger trigger) {

    public CapabilityOwnerRemovedEvent {
        trigger = trigger == null ? CapabilitySyncEvent.Trigger.ADMIN_REMOVE : trigger;
    }

    /** An admin's removal. */
    public CapabilityOwnerRemovedEvent(String tenant, String protocol, String owner, long sequence,
                                       Instant removedAt) {
        this(tenant, protocol, owner, sequence, removedAt, CapabilitySyncEvent.Trigger.ADMIN_REMOVE);
    }
}
