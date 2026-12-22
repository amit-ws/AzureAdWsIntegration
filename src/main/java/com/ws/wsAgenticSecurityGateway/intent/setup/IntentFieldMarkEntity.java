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
 * A field of a tool's answer that an admin and a second admin marked as written by the system, not the customer (build
 * order step 96; engine plan M17). Until then every field counts as written by the customer, who can put anything in
 * it. A mark is bound to the answer shape the tool declared when it was asked for: one whose shape changed needs the
 * mark again. Setting one is a loosening, so it waits for a second admin; taking one away needs one admin and applies
 * at once. Rows are never deleted: a mark taken away keeps who set it, who approved it, who took it away, when and why.
 * Times are UTC.
 */
@Entity
@Table(name = "intent_field_mark", schema = "ws_agentic_security",
        uniqueConstraints = @UniqueConstraint(name = "uk_intent_field_mark_active",
                columnNames = {"ws_tenant_name", "protocol", "owner_name", "tool_key", "field_path", "active_slot"}),
        indexes = @Index(name = "ix_intent_field_mark_owner", columnList = "ws_tenant_name, protocol, owner_name"))
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class IntentFieldMarkEntity {

    /** Set, and applying while its tool declares the shape it was set for. */
    public static final String ACTIVE = "ACTIVE";
    /** Taken away by an admin, or set again for a new shape. */
    public static final String REMOVED = "REMOVED";

    @Id
    private UUID id;

    @Column(name = "ws_tenant_name", nullable = false)
    private String wsTenantName;

    /** The server's protocol and name, as the gateway keeps what it declares. */
    @Column(name = "protocol", nullable = false, length = 16)
    private String protocol;
    @Column(name = "owner_name", nullable = false, length = 256)
    private String ownerName;

    /** The tool, by the name its server gives it. */
    @Column(name = "tool_key", nullable = false, length = 512)
    private String toolKey;

    /** The field's place in the answer: names joined by dots, with [] for each list it is inside. */
    @Column(name = "field_path", nullable = false, length = 512)
    private String fieldPath;

    /** The digest of the answer shape it was set for: it applies only while the tool declares that shape. */
    @Column(name = "shape_s256", nullable = false, length = 64)
    private String shapeS256;

    @Column(name = "status", nullable = false, length = 16)
    private String status;

    /** 1 while active, null once taken away: the unique key then allows one active mark per field. */
    @Column(name = "active_slot")
    private Integer activeSlot;

    /** Why, in the asking admin's words. */
    @Column(name = "reason", length = 500)
    private String reason;

    @Column(name = "requested_by", nullable = false)
    private String requestedBy;
    @Column(name = "requested_by_sub")
    private String requestedBySub;

    @Column(name = "approved_by", nullable = false)
    private String approvedBy;
    @Column(name = "approved_by_sub")
    private String approvedBySub;

    @Column(name = "approval_note", length = 500)
    private String approvalNote;

    @Column(name = "set_at", nullable = false)
    private LocalDateTime setAt;

    /** The waiting change that set it. */
    @Column(name = "change_id")
    private UUID changeId;

    @Column(name = "removed_by")
    private String removedBy;
    @Column(name = "removed_by_sub")
    private String removedBySub;
    @Column(name = "removed_at")
    private LocalDateTime removedAt;
    @Column(name = "removed_reason", length = 500)
    private String removedReason;
}
