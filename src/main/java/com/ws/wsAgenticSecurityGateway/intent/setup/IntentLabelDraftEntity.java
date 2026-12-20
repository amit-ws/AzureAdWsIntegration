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
 * A label the gateway drafted for one version of one tool or skill at one server or agent address (build order step
 * 36). Kept apart from the labels on purpose: a draft decides nothing, and an approved or stale label keeps deciding
 * until an admin approves what replaces it (build order step 37). One open draft per tool or skill per address at
 * most; a closed one stays, with why it closed. Times are UTC. The table is created by Hibernate
 * {@code ddl-auto: update}.
 */
@Entity
@Table(name = "intent_label_draft", schema = "ws_agentic_security",
        uniqueConstraints = @UniqueConstraint(name = "uk_intent_label_draft_open",
                columnNames = {"ws_tenant_name", "protocol", "owner_name", "kind", "upstream_key_s256",
                        "endpoint_s256", "open_slot"}),
        indexes = @Index(name = "ix_intent_label_draft_status",
                columnList = "ws_tenant_name, status, protocol, owner_name"))
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class IntentLabelDraftEntity {

    /** OPEN: waiting for a person. CLOSED: the tool was reviewed another way, drafted again, or isn't listed. */
    public static final String OPEN = "OPEN";
    public static final String CLOSED = "CLOSED";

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

    @Column(name = "upstream_key", nullable = false, columnDefinition = "text")
    private String upstreamKey;

    @Column(name = "upstream_key_s256", nullable = false, length = 43)
    private String upstreamKeyS256;

    /** The name the gateway publishes it under, or null. */
    @Column(name = "published_name", length = 512)
    private String publishedName;

    /** The address it was drafted for (build order step 35): a label applies only there. */
    @Column(name = "endpoint_s256", nullable = false, length = 43)
    private String endpointS256;

    @Column(name = "endpoint_origin", length = 512)
    private String endpointOrigin;

    /** The kept declaration it was drafted from. */
    @Column(name = "snapshot_id", nullable = false)
    private UUID snapshotId;

    @Column(name = "pin_format", nullable = false, length = 64)
    private String pinFormat;

    /** The version it was drafted for. */
    @Column(name = "pin", nullable = false, length = 43)
    private String pin;

    /**
     * NEW (no label at this address), CHANGED (a label approved for another version), NOT_REVIEWED, or AGAIN (build
     * order step 43: an admin asked for it to be drafted again while a label approved for this version decides).
     */
    @Column(name = "why", nullable = false, length = 16)
    private String why;

    /** The label at this address when it was drafted, if any, and its version then. */
    @Column(name = "label_id")
    private UUID labelId;

    @Column(name = "label_version")
    private Integer labelVersion;

    /** READ, WRITE, SEND or (a skill) HANDOVER; null when nothing it declares says. */
    @Column(name = "effect", length = 16)
    private String effect;

    @Column(name = "target_arg")
    private String targetArg;

    @Column(name = "target_is_list", nullable = false)
    private boolean targetIsList;

    /** Which way a change goes (labels v2's action role). */
    @Column(name = "action_arg")
    private String actionArg;

    @Column(name = "quantity_arg")
    private String quantityArg;

    @Column(name = "recipient_arg")
    private String recipientArg;

    @Column(name = "outside_content", nullable = false)
    private boolean outsideContent;

    @Column(name = "risk_tier", nullable = false, length = 16)
    private String riskTier;

    /** Comma-separated: DELETE, MONEY, PRIVILEGE, CONTACT. */
    @Column(name = "flags", length = 128)
    private String flags;

    /** HIGH, MEDIUM or LOW. */
    @Column(name = "confidence", nullable = false, length = 16)
    private String confidence;

    @Column(name = "roles_json", nullable = false, columnDefinition = "text")
    private String rolesJson;

    @Column(name = "evidence_json", nullable = false, columnDefinition = "text")
    private String evidenceJson;

    @Column(name = "questions_json", nullable = false, columnDefinition = "text")
    private String questionsJson;

    @Column(name = "question_count", nullable = false)
    private int questionCount;

    /** The config pack whose label for this exact version was read, or null. */
    @Column(name = "reference_source", length = 64)
    private String referenceSource;

    /** The drafter's version: a newer drafter writes its drafts again. */
    @Column(name = "drafter_version", nullable = false)
    private int drafterVersion;

    @Column(name = "status", nullable = false, length = 16)
    private String status;

    /** 1 while open, null once closed: the unique key then allows one open draft per tool per address. */
    @Column(name = "open_slot")
    private Integer openSlot;

    /**
     * Once closed: REVIEWED (a label was approved for this version another way), REDRAFTED, NOT_LISTED, or an admin's
     * review on the Intent setup page (build order step 37): APPROVED (as drafted), EDITED (approved with changes) or
     * REJECTED.
     */
    @Column(name = "closed_why", length = 16)
    private String closedWhy;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt;

    @Column(name = "closed_at")
    private LocalDateTime closedAt;

    /**
     * The note the draft starts with (build order step 43): its reference's (an imported label, a config pack's label
     * or, drafted again, the label in force), otherwise the note of the label at this address, so a review never drops
     * a note unseen. Approving it still holds the note to the review rules.
     */
    @Column(name = "note", columnDefinition = "text")
    private String note;

    /**
     * The admin who asked for it with "Draft again" (build order step 43), as the records show them, and their account;
     * null when the gateway drafted it on its own.
     */
    @Column(name = "asked_by")
    private String askedBy;
    @Column(name = "asked_by_sub")
    private String askedBySub;

    /** The admin who approved or rejected it (build order step 37), as the records show them, and their account. */
    @Column(name = "reviewed_by")
    private String reviewedBy;
    @Column(name = "reviewed_by_sub")
    private String reviewedBySub;

    /** Why, in the admin's words: required when approving it loosens a label, optional otherwise. */
    @Column(name = "review_reason", length = 500)
    private String reviewReason;

    /** The label and the version of it the review approved (APPROVED or EDITED). */
    @Column(name = "reviewed_label_id")
    private UUID reviewedLabelId;
    @Column(name = "reviewed_label_version")
    private Integer reviewedLabelVersion;

    /** When an admin put a rejected draft back for review, and who: from then on the rejection holds nothing back. */
    @Column(name = "reopened_at")
    private LocalDateTime reopenedAt;
    @Column(name = "reopened_by")
    private String reopenedBy;

    /**
     * What the gateway's local model suggested for what this draft leaves blank (build order step 42), kept beside the
     * draft as evidence only: it never changes the draft's content, how sure it is, its questions or whether it can be
     * approved with others. Null until asked; then SUGGESTED (a suggestion passed every check), NOTHING (it had none),
     * DROPPED (every answer failed a check) or FAILED (no usable answer after the last try).
     */
    @Column(name = "model_state", length = 16)
    private String modelState;

    /** How many times the model was asked about this draft. */
    @Column(name = "model_tries")
    private Integer modelTries;

    @Column(name = "model_asked_at")
    private LocalDateTime modelAskedAt;

    /** The checked suggestions, what was dropped and why, the model and the prompt's version, as JSON. */
    @Column(name = "model_json", columnDefinition = "text")
    private String modelJson;
}
