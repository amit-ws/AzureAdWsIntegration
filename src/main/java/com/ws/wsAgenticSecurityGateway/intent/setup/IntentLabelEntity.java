package com.ws.wsAgenticSecurityGateway.intent.setup;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import jakarta.persistence.Version;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;
import java.util.UUID;

/**
 * One label of one tenant (engine M3): what a tool or skill does and which of its inputs carry each role, bound to the
 * server or agent it belongs to, the tool's own name there and the address it was reviewed at (the registration key,
 * build order step 35), with the tool version it was written for, where it stands and who approved it. One row per
 * registration key and tenant: a server repointed to another address gets labels of its own there, and its labels at
 * the old address stay as they were (they decide again only if it comes back). The row holds the label's current
 * version, and every version and every change of state is kept in {@code intent_review_event}. A row is never removed:
 * a label no longer used is RETIRED. Times are UTC. The table is created by Hibernate {@code ddl-auto: update}; the
 * gateway checks at startup that its unique key exists and includes the address.
 */
@Entity
@Table(name = "intent_label", schema = "ws_agentic_security",
        uniqueConstraints = @UniqueConstraint(name = "uk_intent_label_key",
                columnNames = {"ws_tenant_name", "protocol", "owner_name", "kind", "upstream_key_s256",
                        "endpoint_s256"}),
        indexes = @Index(name = "ix_intent_label_status", columnList = "ws_tenant_name, status"))
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class IntentLabelEntity {

    @Id
    private UUID id;

    @Column(name = "ws_tenant_name", nullable = false)
    private String wsTenantName;

    /** MCP or A2A. */
    @Column(name = "protocol", nullable = false, length = 16)
    private String protocol;

    /** The server's or agent's configured name. */
    @Column(name = "owner_name", nullable = false)
    private String ownerName;

    /** TOOL or SKILL. */
    @Column(name = "kind", nullable = false, length = 32)
    private String kind;

    /** The tool's or skill's own name at its server or agent. */
    @Column(name = "upstream_key", nullable = false, columnDefinition = "text")
    private String upstreamKey;

    @Column(name = "upstream_key_s256", nullable = false, length = 43)
    private String upstreamKeyS256;

    /** The name the gateway publishes it under. */
    @Column(name = "published_name", nullable = false, length = 512)
    private String publishedName;

    /** 1 when written; one more each time the label's content changes. */
    @Column(name = "version", nullable = false)
    private int version;

    /** DRAFT, APPROVED, STALE or RETIRED. */
    @Column(name = "status", nullable = false, length = 16)
    private String status;

    /** READ, WRITE, SEND or (a skill) HANDOVER. */
    @Column(name = "effect", nullable = false, length = 16)
    private String effect;

    @Column(name = "target_arg")
    private String targetArg;

    @Column(name = "target_is_list", nullable = false)
    private boolean targetIsList;

    @Column(name = "side_arg")
    private String sideArg;

    @Column(name = "quantity_arg")
    private String quantityArg;

    @Column(name = "recipient_arg")
    private String recipientArg;

    @Column(name = "outside_content", nullable = false)
    private boolean outsideContent;

    /** NONE, LOW, MEDIUM or HIGH. */
    @Column(name = "risk_tier", nullable = false, length = 16)
    private String riskTier;

    /** For people: what the tool is and where the label's evidence came from. */
    @Column(name = "note", columnDefinition = "text")
    private String note;

    /** The digest of the label's content in its standard form (what the checks read, its risk tier and note). */
    @Column(name = "label_s256", nullable = false, length = 43)
    private String labelS256;

    @Column(name = "pin_format", nullable = false, length = 64)
    private String pinFormat;

    /** The fingerprint of the tool version the label was written for. */
    @Column(name = "pin", nullable = false, length = 43)
    private String pin;

    /**
     * The address the label was reviewed at, as a digest (never the address): part of the registration key, so never
     * empty. A tool whose address can't be read gets no label.
     */
    @Column(name = "endpoint_s256", nullable = false, length = 43)
    private String endpointS256;

    @Column(name = "endpoint_origin", length = 512)
    private String endpointOrigin;

    /** Where the label came from: a reference pack, as "pack:{id}/{version}". */
    @Column(name = "source", nullable = false, length = 64)
    private String source;

    /** Who approved the current version, or null while it is a draft. */
    @Column(name = "approved_by")
    private String approvedBy;

    /** SYSTEM (the automatic development setup) or ADMIN. */
    @Column(name = "approved_by_kind", length = 16)
    private String approvedByKind;

    @Column(name = "approved_at")
    private LocalDateTime approvedAt;

    /**
     * For a version a second admin approved (build order step 38): the admin who asked for it, while
     * {@link #approvedBy} approved it. Null when one admin approved it.
     */
    @Column(name = "requested_by")
    private String requestedBy;

    /** Why the label stands where it stands: the approval's reason, or a draft's note. */
    @Column(name = "reason", columnDefinition = "text")
    private String reason;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt;

    @Column(name = "updated_at", nullable = false)
    private LocalDateTime updatedAt;

    @Column(name = "status_changed_at", nullable = false)
    private LocalDateTime statusChangedAt;

    /** How many entries its history has. */
    @Column(name = "history_count", nullable = false)
    private int historyCount;

    /**
     * While the label is Stale, how its tool differs from the version it was approved for (engine plan, build order
     * step 41): WORDING (only wording: the label still decides, and agents get the approved wording), INPUT_ADDED
     * (build order step 83: it only gained optional inputs, so the label still decides, and a call that uses a new
     * input asks the person), CHANGED (the
     * label decides nothing: the tool counts as unknown, a change and a send, until someone approves it again) or
     * UNCLEAR (that can't be told: as CHANGED). Null in any other state, and on a Stale label not compared yet, which
     * decides nothing until it is. Replaces the inputs-only flag of Step 40.
     */
    @Column(name = "change_kind", length = 16)
    private String changeKind;

    /** While Stale, which parts of the tool differ (comma-separated member names), when they can be told. */
    @Column(name = "changed_parts", length = 256)
    private String changedParts;

    /**
     * Build order step 83: what the tool's other inputs are for and the one value of each pinned input, as canonical
     * JSON ({@code {"inputs":{name:role},"pinned":{name:value}}}), or null when the label gives its other inputs no
     * roles. Part of the label's content, so its digest covers it.
     */
    @Column(name = "input_roles", columnDefinition = "text")
    private String inputRoles;

    /** Optimistic lock: two changes to one label never both apply. */
    @Version
    @Column(name = "row_version", nullable = false)
    private long rowVersion;
}
