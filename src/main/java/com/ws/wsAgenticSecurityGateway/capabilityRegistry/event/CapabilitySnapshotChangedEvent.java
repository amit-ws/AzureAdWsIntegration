package com.ws.wsAgenticSecurityGateway.capabilityRegistry.event;

import java.util.UUID;

/**
 * What an owner declares changed in the kept records: something new, changed, back, gone, removed or moved. Published
 * after the records are committed, once per listing or removal that wrote at least one change.
 *
 * @param tenant   the tenant the owner belongs to
 * @param protocol MCP or A2A
 * @param owner    the server's or agent's configured name
 * @param syncId   the kept listing (or removal) that made the changes
 * @param changes  how many changes it wrote
 */
public record CapabilitySnapshotChangedEvent(String tenant, String protocol, String owner, UUID syncId, int changes) {
}
