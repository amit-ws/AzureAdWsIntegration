package com.ws.wsAgenticSecurityGateway.intent.pack;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;
import java.util.UUID;

/**
 * One item of a door's config pack as stored (build order step 45): one row per tenant, door, section and key. The row
 * is what decides; every change to it is also written to its history ({@link IntentPackEventEntity}). Statuses are the
 * plain strings DRAFT, APPROVED and RETIRED. Whether an approved item is in force is worked out from the labels it is
 * bound to each time it is read; the {@code suspended*} columns record the last state the gateway's upkeep saw, so
 * the history says when an item stopped deciding and why. Times are UTC. Table auto-created by Hibernate
 * {@code ddl-auto: update}; its key is checked at startup.
 */
@Entity
@Table(name = "intent_pack_item", schema = "ws_agentic_security",
        uniqueConstraints = @UniqueConstraint(name = "uk_intent_pack_item_door_key",
                columnNames = {"ws_tenant_name", "door_client_id", "section", "item_key"}))
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class IntentPackItemEntity {

    public static final String DRAFT = "DRAFT";
    public static final String APPROVED = "APPROVED";
    public static final String RETIRED = "RETIRED";

    @Id
    private UUID id;

    @Column(name = "ws_tenant_name", nullable = false, length = 255)
    private String wsTenantName;

    /** The app id of the door the item belongs to. */
    @Column(name = "door_client_id", nullable = false, length = 128)
    private String doorClientId;

    @Column(name = "pack_name", nullable = false, length = 32)
    private String packName;

    @Column(name = "pack_version", nullable = false)
    private Integer packVersion;

    /** KIND, ACTION, FORM, WORDING, LIMIT, APPROVAL or RELATION. */
    @Column(name = "section", nullable = false, length = 16)
    private String section;

    @Column(name = "item_key", nullable = false, length = 48)
    private String itemKey;

    @Column(name = "title", nullable = false, length = 80)
    private String title;

    /** What the item says, as canonical JSON. */
    @Column(name = "body", nullable = false, columnDefinition = "text")
    private String body;

    @Column(name = "body_s256", nullable = false, length = 43)
    private String bodyS256;

    /** The labels the item relies on, as the pack file names them (JSON list). */
    @Column(name = "needs", nullable = false, columnDefinition = "text")
    private String needs;

    /** Each label the item relies on as it decided when the item was approved (JSON list); null for a draft. */
    @Column(name = "bound", columnDefinition = "text")
    private String bound;

    @Column(name = "status", nullable = false, length = 10)
    private String status;

    /** 1 when installed; one more for each change. */
    @Column(name = "version", nullable = false)
    private Long version;

    /** Where it came from: {@code pack:<name>/<version>}. */
    @Column(name = "source", nullable = false, length = 80)
    private String source;

    @Column(name = "changed_at", nullable = false)
    private LocalDateTime changedAt;

    /** The admin's subject, or "system". */
    @Column(name = "changed_by", nullable = false, length = 255)
    private String changedBy;

    @Column(name = "changed_by_name", length = 255)
    private String changedByName;

    @Column(name = "reason", nullable = false, length = 500)
    private String reason;

    @Column(name = "approved_at")
    private LocalDateTime approvedAt;

    @Column(name = "approved_by", length = 255)
    private String approvedBy;

    @Column(name = "approved_by_name", length = 255)
    private String approvedByName;

    /** Why the item stopped deciding, as the upkeep last saw it; null while it is in force (or not approved). */
    @Column(name = "suspended_cause", length = 32)
    private String suspendedCause;

    @Column(name = "suspended_since")
    private LocalDateTime suspendedSince;

    /** Which labels made it stop, for people (no ids). */
    @Column(name = "suspended_detail", length = 300)
    private String suspendedDetail;

    // ── An edit of a text in force, waiting for an admin to approve it (build order step 54). The text in force keeps
    //    showing until then. Null when no edit waits. ──────────────────────────────────────────────────────────────

    /** The edited body, as the item's body would read once the edit is approved. */
    @Column(name = "proposed_body", columnDefinition = "text")
    private String proposedBody;

    @Column(name = "proposed_body_s256", length = 43)
    private String proposedBodyS256;

    @Column(name = "proposed_at")
    private LocalDateTime proposedAt;

    @Column(name = "proposed_by", length = 255)
    private String proposedBy;

    @Column(name = "proposed_by_name", length = 255)
    private String proposedByName;

    @Column(name = "proposed_reason", length = 500)
    private String proposedReason;

    /** Whether an edit of the text in force waits for approval. */
    public boolean hasProposal() {
        return proposedBody != null;
    }
}
