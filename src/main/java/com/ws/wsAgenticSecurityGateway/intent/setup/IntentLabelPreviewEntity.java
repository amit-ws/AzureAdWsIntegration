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
 * A label tried in preview (build order step 42): the label an open draft proposes, as drafted or with an admin's
 * changes, worked out for every step through its tool while the label in force (or, with none, the rules for a tool
 * nobody reviewed) still decides. It decides nothing; what it would have done is kept per step. One running preview
 * per tool or skill per address at most; an ended one stays, with why it ended. Times are UTC. The table is created by
 * Hibernate {@code ddl-auto: update}.
 */
@Entity
@Table(name = "intent_label_preview", schema = "ws_agentic_security",
        uniqueConstraints = @UniqueConstraint(name = "uk_intent_label_preview_running",
                columnNames = {"ws_tenant_name", "protocol", "owner_name", "kind", "upstream_key_s256",
                        "endpoint_s256", "open_slot"}),
        indexes = @Index(name = "ix_intent_label_preview_status", columnList = "ws_tenant_name, status"))
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class IntentLabelPreviewEntity {

    /** RUNNING: worked out for every step through its tool. ENDED: no longer, with why. */
    public static final String RUNNING = "RUNNING";
    public static final String ENDED = "ENDED";

    /** Why a preview ended, beside the reasons its draft closed for (approved, edited, rejected, and the rest). */
    public static final String STOPPED = "STOPPED";
    public static final String EXPIRED = "EXPIRED";
    public static final String REPLACED = "REPLACED";

    @Id
    private UUID id;

    @Column(name = "ws_tenant_name", nullable = false)
    private String wsTenantName;

    /** The open draft whose label is tried. */
    @Column(name = "draft_id", nullable = false)
    private UUID draftId;

    /** MCP or A2A. */
    @Column(name = "protocol", nullable = false, length = 16)
    private String protocol;

    @Column(name = "owner_name", nullable = false)
    private String ownerName;

    /** TOOL or SKILL. */
    @Column(name = "kind", nullable = false, length = 32)
    private String kind;

    @Column(name = "upstream_key", nullable = false, columnDefinition = "text")
    private String upstreamKey;

    @Column(name = "upstream_key_s256", nullable = false, length = 43)
    private String upstreamKeyS256;

    @Column(name = "published_name", length = 512)
    private String publishedName;

    /** The address its draft was written for: it applies only while the server or agent is reached there. */
    @Column(name = "endpoint_s256", nullable = false, length = 43)
    private String endpointS256;

    /** The version of the tool its draft was written for. */
    @Column(name = "pin", nullable = false, length = 43)
    private String pin;

    // The label tried, in the same terms as a label's.

    @Column(name = "effect", length = 16)
    private String effect;

    @Column(name = "target_arg")
    private String targetArg;

    @Column(name = "target_is_list", nullable = false)
    private boolean targetIsList;

    @Column(name = "action_arg")
    private String actionArg;

    @Column(name = "quantity_arg")
    private String quantityArg;

    @Column(name = "recipient_arg")
    private String recipientArg;

    /** Build order step 83: what the tool's other inputs are for in the previewed label (see the label's own). */
    @Column(name = "input_roles", columnDefinition = "text")
    private String inputRoles;

    @Column(name = "outside_content", nullable = false)
    private boolean outsideContent;

    @Column(name = "risk_tier", nullable = false, length = 16)
    private String riskTier;

    /** Whether the admin changed the drafted label before trying it. */
    @Column(name = "edited", nullable = false)
    private boolean edited;

    /** RUNNING or ENDED. */
    @Column(name = "status", nullable = false, length = 16)
    private String status;

    /** 1 while running, null once ended: one running preview per tool per address. */
    @Column(name = "open_slot")
    private Integer openSlot;

    @Column(name = "started_at", nullable = false)
    private LocalDateTime startedAt;

    @Column(name = "started_by", nullable = false)
    private String startedBy;

    @Column(name = "started_by_sub")
    private String startedBySub;

    /** When it stops being worked out by itself. */
    @Column(name = "ends_at", nullable = false)
    private LocalDateTime endsAt;

    @Column(name = "ended_at")
    private LocalDateTime endedAt;

    /** STOPPED, EXPIRED, REPLACED, or why its draft closed (APPROVED, EDITED, REJECTED, REVIEWED, ...). */
    @Column(name = "ended_why", length = 16)
    private String endedWhy;

    @Column(name = "ended_by")
    private String endedBy;
}
