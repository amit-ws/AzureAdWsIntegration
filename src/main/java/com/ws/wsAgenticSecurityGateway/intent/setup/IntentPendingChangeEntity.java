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
 * A setup change one admin asked for that waits for a second admin (build order step 38; engine plan section 6, "Who
 * may approve setup changes"): loosening a label for a tool that moves money, sends, changes privileges or hands work
 * to another agent, or setting a mark on an agent or a server (build order step 39). Nothing it
 * asks for applies until another admin approves it; the asker can withdraw it, another admin can decline it, and it
 * expires after {@link #WAIT_DAYS} days. The row is kept once decided, with who asked, who decided, when and why, so
 * the change can be shown to an auditor. Built as one waiting-change inbox the later two-admin rules reuse, each with
 * its own {@link #kind}. Times are UTC.
 */
@Entity
@Table(name = "intent_pending_change", schema = "ws_agentic_security",
        uniqueConstraints = @UniqueConstraint(name = "uk_intent_pending_change_waiting",
                columnNames = {"ws_tenant_name", "kind", "subject_id", "waiting_slot"}),
        indexes = @Index(name = "ix_intent_pending_change_status",
                columnList = "ws_tenant_name, status, requested_at"))
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class IntentPendingChangeEntity {

    /** Approving a label draft that loosens a label for a tool that moves money, sends or changes privileges. */
    public static final String LABEL_LOOSEN = "LABEL_LOOSEN";
    /** Marking an agent as acting only through the gateway (build order step 39). */
    public static final String MARK_GATEWAY_ONLY = "MARK_GATEWAY_ONLY";
    /** Marking a server as trusted (build order step 39). */
    public static final String MARK_TRUSTED_SERVER = "MARK_TRUSTED_SERVER";
    /** Marking a field of a tool's answer as written by the system, not the customer (build order step 96). */
    public static final String MARK_SYSTEM_FIELD = "MARK_SYSTEM_FIELD";

    /** Waiting for a second admin. */
    public static final String WAITING = "WAITING";
    /** A second admin approved it, and it applied. */
    public static final String APPROVED = "APPROVED";
    /** A second admin declined it; nothing changed. */
    public static final String DECLINED = "DECLINED";
    /** The admin who asked took it back; nothing changed. */
    public static final String WITHDRAWN = "WITHDRAWN";
    /** Nobody approved it in time; nothing changed. */
    public static final String EXPIRED = "EXPIRED";
    /** What it was asked for changed first (the draft was reviewed another way, the label or the tool moved). */
    public static final String STALE = "STALE";

    /** How long a change waits for a second admin. */
    public static final int WAIT_DAYS = 7;

    @Id
    private UUID id;

    @Column(name = "ws_tenant_name", nullable = false)
    private String wsTenantName;

    /** What kind of change: {@link #LABEL_LOOSEN}, {@link #MARK_GATEWAY_ONLY}, {@link #MARK_TRUSTED_SERVER} or
     * {@link #MARK_SYSTEM_FIELD}. */
    @Column(name = "kind", nullable = false, length = 32)
    private String kind;

    /**
     * What it changes: for {@link #LABEL_LOOSEN}, the label draft's id; for a mark, a fixed id for the agent or server
     * (TrustMarks.subjectOf), so one change waits per agent or server.
     */
    @Column(name = "subject_id", nullable = false)
    private UUID subjectId;

    /**
     * The change exactly as asked (for a label, the approval as sent: the label, the version seen and the reason; for a
     * mark, the agent or server and the address it was asked for).
     */
    @Column(name = "request_json", nullable = false, columnDefinition = "text")
    private String requestJson;

    /** What the second admin is asked to approve, in plain words, as the gateway assessed it when it was asked. */
    @Column(name = "summary_json", nullable = false, columnDefinition = "text")
    private String summaryJson;

    @Column(name = "status", nullable = false, length = 16)
    private String status;

    /** 1 while waiting, null once decided: the unique key then allows one waiting change per subject. */
    @Column(name = "waiting_slot")
    private Integer waitingSlot;

    /** The admin who asked, as the records show them, and their account. */
    @Column(name = "requested_by", nullable = false)
    private String requestedBy;
    @Column(name = "requested_by_sub", nullable = false)
    private String requestedBySub;

    /** Why, in the asking admin's words. */
    @Column(name = "reason", length = 500)
    private String reason;

    @Column(name = "requested_at", nullable = false)
    private LocalDateTime requestedAt;

    @Column(name = "expires_at", nullable = false)
    private LocalDateTime expiresAt;

    /** The admin who approved, declined or withdrew it, and their account; null when it expired or went stale. */
    @Column(name = "decided_by")
    private String decidedBy;
    @Column(name = "decided_by_sub")
    private String decidedBySub;

    @Column(name = "decided_at")
    private LocalDateTime decidedAt;

    /** The deciding admin's note (required to decline), or what changed first for a stale one. */
    @Column(name = "decision_note", length = 500)
    private String decisionNote;

    /** For an approved label change: the label and its version that applied. */
    @Column(name = "applied_label_id")
    private UUID appliedLabelId;
    @Column(name = "applied_label_version")
    private Integer appliedLabelVersion;
}
