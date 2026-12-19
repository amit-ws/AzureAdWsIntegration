package com.ws.wsAgenticSecurityGateway.intent.model;

import java.time.Instant;
import java.util.UUID;

/**
 * One label as a tenant's label store holds it (engine M3): the role label the checks read, bound to the server or
 * agent it belongs to, the tool's own name there and the address it was reviewed at (build order step 35), with its
 * version, where it stands and who approved it. It decides a step only at that address: a server repointed elsewhere
 * goes back to review, and a same-named server somewhere else inherits nothing.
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
 * @param endpointS256   the fingerprint of the address of the server or agent the label was reviewed at
 * @param endpointOrigin that address's scheme://host[:port], for display (never the address itself)
 * @param inputsChanged  the tool or skill changed since approval and its inputs changed too: it counts as not reviewed
 *                       until approved again (engine plan Step 40), so the label decides nothing meanwhile
 */
public record StoredLabel(UUID id, String tenant, String protocol, String owner, String key, int version,
                          LabelStatus status, LabelRiskTier riskTier, ToolLabel label, String pinFormat, String pin,
                          String source, String approvedBy, Instant approvedAt, String reason,
                          String endpointS256, String endpointOrigin, boolean inputsChanged) {

    /** A label whose inputs are not flagged as changed. */
    public StoredLabel(UUID id, String tenant, String protocol, String owner, String key, int version,
                       LabelStatus status, LabelRiskTier riskTier, ToolLabel label, String pinFormat, String pin,
                       String source, String approvedBy, Instant approvedAt, String reason,
                       String endpointS256, String endpointOrigin) {
        this(id, tenant, protocol, owner, key, version, status, riskTier, label, pinFormat, pin, source, approvedBy,
                approvedAt, reason, endpointS256, endpointOrigin, false);
    }

    /** The name the gateway publishes the tool or skill under. */
    public String publicName() {
        return label == null ? null : label.name();
    }

    /**
     * Whether the label is bound to this address: both known and equal. An unknown address on either side never
     * matches, so a label can't apply where nobody can tell where the step goes.
     */
    public boolean boundTo(String address) {
        return endpointS256 != null && endpointS256.equals(address);
    }
}
