package com.ws.wsAgenticSecurityGateway.capabilityRegistry.event;

/**
 * What agents should be shown for some tool may have changed although the tools themselves didn't (engine plan, build
 * order step 41): a label was approved, changed or flagged, or a tool's answers started or stopped matching its
 * declared output shape. The doors work out each tool's listing again and re-list only the ones whose listing changed.
 *
 * @param reason why, for the log
 * @param tenant the tenant whose labels or checks changed, or null for any
 */
public record ToolListingChangedEvent(String reason, String tenant) {
}
