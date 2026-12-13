package com.ws.wsAgenticSecurityGateway.capabilityRegistry.event;

import java.time.Instant;

/**
 * An admin removed a tool server or an agent from the gateway, so everything it declared is marked removed. Published
 * only by the admin's delete, never by a disconnect, an update or a failed fetch (those leave the records as they are).
 *
 * @param tenant    the tenant the owner belonged to
 * @param protocol  MCP or A2A
 * @param owner     the server's or agent's configured name
 * @param sequence  the removal's place among the listings of this process (ListingSequence), compared in memory only
 * @param removedAt when the admin removed it
 */
public record CapabilityOwnerRemovedEvent(String tenant, String protocol, String owner, long sequence,
                                          Instant removedAt) {
}
