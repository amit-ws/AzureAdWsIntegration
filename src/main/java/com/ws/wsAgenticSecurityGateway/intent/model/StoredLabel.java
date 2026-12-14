package com.ws.wsAgenticSecurityGateway.intent.model;

import java.time.Instant;
import java.util.UUID;

/**
 * One label as a tenant's label store holds it (engine M3): the role label the checks read, bound to the server or
 * agent it belongs to and the tool's own name there, with its version, where it stands and who approved it.
 *
 * @param id          the label's id
 * @param tenant      the tenant it belongs to
 * @param protocol    MCP or A2A
 * @param owner       the server's or agent's configured name
 * @param key         the tool's or skill's own name at that server or agent
 * @param version     the label's version: 1 when written, one more each time its content changes
 * @param status      where it stands
 * @param riskTier    how much its tool or skill can do
 * @param label       what the checks read: what it does and which inputs carry each role
 * @param pinFormat   the format of {@code pin}
 * @param pin         the fingerprint of the tool version the label was written for
 * @param source      where it came from (a reference pack, as "pack:{id}/{version}")
 * @param approvedBy  who approved it, or null while it is a draft
 * @param approvedAt  when it was approved, or null
 * @param reason      why it stands where it stands (the approval's reason, or a draft's note)
 */
public record StoredLabel(UUID id, String tenant, String protocol, String owner, String key, int version,
                          LabelStatus status, LabelRiskTier riskTier, ToolLabel label, String pinFormat, String pin,
                          String source, String approvedBy, Instant approvedAt, String reason) {

    /** The name the gateway publishes the tool or skill under. */
    public String publicName() {
        return label == null ? null : label.name();
    }
}
