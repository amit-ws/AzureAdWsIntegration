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
 * @param changeKind     while Stale, how the tool or skill differs from the version the label was approved for
 *                       (engine plan, build order step 41): WORDING (the label still decides), INPUT_ADDED (build
 *                       order step 83: it only gained optional inputs; the label still decides, and a call that uses
 *                       a new input asks the person), CHANGED or UNCLEAR (it
 *                       decides nothing: the tool counts as unknown until approved again); null in any other state, and
 *                       on a Stale label not compared yet (it decides nothing until it is)
 * @param changedParts   while Stale, which parts differ, comma-separated, when that can be told; else null
 */
public record StoredLabel(UUID id, String tenant, String protocol, String owner, String key, int version,
                          LabelStatus status, LabelRiskTier riskTier, ToolLabel label, String pinFormat, String pin,
                          String source, String approvedBy, Instant approvedAt, String reason,
                          String endpointS256, String endpointOrigin, String changeKind, String changedParts) {

    /** While Stale: only the tool's wording changed (the label still decides). */
    public static final String WORDING = "WORDING";
    /**
     * While Stale: the tool only gained optional inputs (build order step 83). The label still decides; a call that
     * uses a new input asks the person, since the label gives it no role.
     */
    public static final String INPUT_ADDED = "INPUT_ADDED";
    /** While Stale: the tool changed beyond wording (the label decides nothing). */
    public static final String CHANGED = "CHANGED";
    /** While Stale: whether it changed beyond wording can't be told (as CHANGED). */
    public static final String UNCLEAR = "UNCLEAR";

    /** A label that is not Stale, or whose change isn't recorded. */
    public StoredLabel(UUID id, String tenant, String protocol, String owner, String key, int version,
                       LabelStatus status, LabelRiskTier riskTier, ToolLabel label, String pinFormat, String pin,
                       String source, String approvedBy, Instant approvedAt, String reason,
                       String endpointS256, String endpointOrigin) {
        this(id, tenant, protocol, owner, key, version, status, riskTier, label, pinFormat, pin, source, approvedBy,
                approvedAt, reason, endpointS256, endpointOrigin, null, null);
    }

    /**
     * Whether the label decides steps: Approved, or Stale with only its tool's wording changed (build order step 41)
     * or only optional inputs added (build order step 83). A Stale label whose tool changed otherwise, or not compared
     * yet, decides nothing.
     */
    public boolean decides() {
        return status == LabelStatus.APPROVED || (status == LabelStatus.STALE && stillDecides(changeKind));
    }

    /** Whether a Stale label with this change still decides: only wording changed, or only optional inputs added. */
    public static boolean stillDecides(String changeKind) {
        return WORDING.equals(changeKind) || INPUT_ADDED.equals(changeKind);
    }

    /**
     * Whether the label was approved for a version of its tool that differs now beyond wording, or can't be compared:
     * Stale and not deciding. Its tool counts as unknown until someone approves it again.
     */
    public boolean changedSinceApproval() {
        return status == LabelStatus.STALE && !stillDecides(changeKind);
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
