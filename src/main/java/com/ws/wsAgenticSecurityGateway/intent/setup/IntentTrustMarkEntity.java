package com.ws.wsAgenticSecurityGateway.intent.setup;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;
import java.util.UUID;

/**
 * A mark an admin and a second admin set on an agent or a server (build order step 39; engine plan section 6, "Who may
 * approve setup changes"), bound to the address it was set for:
 *
 * <ul>
 *   <li>{@link #GATEWAY_ONLY}: the agent acts only through the gateway, so work handed to it runs without a card,
 *       since the gateway checks every step it takes. Until then a handover to it is refused.</li>
 *   <li>{@link #TRUSTED_SERVER}: what the server says about its tools can be trusted, so drafts its own words agree on
 *       are sure, and its reads can be approved together.</li>
 * </ul>
 *
 * Setting one is a loosening, so it waits for a second admin; taking one away needs one admin and applies at once. A
 * mark applies only while its agent or server is at the address it was set for: one that moved needs the mark again.
 * Rows are never deleted: a mark taken away keeps who set it, who approved it, who took it away, when and why, so it can
 * be shown to an auditor. Times are UTC.
 */
@Entity
@Table(name = "intent_trust_mark", schema = "ws_agentic_security",
        uniqueConstraints = @UniqueConstraint(name = "uk_intent_trust_mark_active",
                columnNames = {"ws_tenant_name", "kind", "protocol", "owner_name", "active_slot"}),
        indexes = @Index(name = "ix_intent_trust_mark_owner",
                columnList = "ws_tenant_name, kind, protocol, owner_name"))
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class IntentTrustMarkEntity {

    /** An agent that acts only through the gateway. */
    public static final String GATEWAY_ONLY = "GATEWAY_ONLY";
    /** A server whose own words about its tools are trusted. */
    public static final String TRUSTED_SERVER = "TRUSTED_SERVER";

    /** Set, and applying wherever its agent or server is still at the address it was set for. */
    public static final String ACTIVE = "ACTIVE";
    /** Taken away by an admin, or set again for a new address. */
    public static final String REMOVED = "REMOVED";

    @Id
    private UUID id;

    @Column(name = "ws_tenant_name", nullable = false)
    private String wsTenantName;

    /** {@link #GATEWAY_ONLY} or {@link #TRUSTED_SERVER}. */
    @Column(name = "kind", nullable = false, length = 32)
    private String kind;

    /** The agent's or server's protocol and name, as the gateway keeps what it declares (A2A or MCP). */
    @Column(name = "protocol", nullable = false, length = 16)
    private String protocol;
    @Column(name = "owner_name", nullable = false, length = 256)
    private String ownerName;

    /** The fingerprint of the address it was set for: it applies only there. */
    @Column(name = "endpoint_s256", nullable = false, length = 64)
    private String endpointS256;

    @Column(name = "status", nullable = false, length = 16)
    private String status;

    /** 1 while active, null once taken away: the unique key then allows one active mark per agent or server. */
    @Column(name = "active_slot")
    private Integer activeSlot;

    /** Why, in the asking admin's words. */
    @Column(name = "reason", length = 500)
    private String reason;

    /** The admin who asked, as the records show them, and their account. */
    @Column(name = "requested_by", nullable = false)
    private String requestedBy;
    @Column(name = "requested_by_sub")
    private String requestedBySub;

    /** The second admin who approved it, and their account (the automatic development setup has none). */
    @Column(name = "approved_by", nullable = false)
    private String approvedBy;
    @Column(name = "approved_by_sub")
    private String approvedBySub;

    /** The second admin's note, if any. */
    @Column(name = "approval_note", length = 500)
    private String approvalNote;

    @Column(name = "set_at", nullable = false)
    private LocalDateTime setAt;

    /** The waiting change that set it; null when the automatic development setup set it. */
    @Column(name = "change_id")
    private UUID changeId;

    /** Who took it away, when and why (or that it was set again for a new address). */
    @Column(name = "removed_by")
    private String removedBy;
    @Column(name = "removed_by_sub")
    private String removedBySub;
    @Column(name = "removed_at")
    private LocalDateTime removedAt;
    @Column(name = "removed_reason", length = 500)
    private String removedReason;
}
