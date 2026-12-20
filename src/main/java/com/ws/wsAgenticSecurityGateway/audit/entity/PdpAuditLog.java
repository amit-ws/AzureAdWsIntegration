package com.ws.wsAgenticSecurityGateway.audit.entity;

import com.fasterxml.jackson.databind.JsonNode;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditSeverity;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus;
import com.ws.wsAgenticSecurityGateway.audit.converter.JsonNodeColumnConverter;
import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.hibernate.annotations.CreationTimestamp;

import java.time.LocalDateTime;
import java.util.UUID;

@Entity
@Table(name = "pdp_audit_log", schema = "ws_agentic_security",
        indexes = {
                @Index(name = "idx_pdp_correlation_id", columnList = "correlation_id"),
                @Index(name = "idx_pdp_event_type", columnList = "event_type"),
                @Index(name = "idx_pdp_subject", columnList = "pdp_subject"),
                @Index(name = "idx_pdp_resource", columnList = "pdp_resource"),
                @Index(name = "idx_pdp_decision", columnList = "pdp_decision"),
                @Index(name = "idx_pdp_policy", columnList = "pdp_policy_id"),
                @Index(name = "idx_pdp_timestamp", columnList = "timestamp"),
                @Index(name = "idx_pdp_status", columnList = "status"),
                @Index(name = "idx_pdp_audit_run", columnList = "run_id"),
                // build order step 17: an admin's activity totals read one tenant's decisions between two times
                @Index(name = "idx_pdp_tenant_time", columnList = "ws_tenant_name, timestamp")
        })
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class PdpAuditLog {

    @Id
    @GeneratedValue(generator = "UUID")
    private UUID id;

    @Column(name = "ws_tenant_name", nullable = false)
    private String wsTenantName;

    @Enumerated(EnumType.STRING)
    @Column(name = "event_type", nullable = false, length = 60)
    private AuditEventType eventType;

    @Enumerated(EnumType.STRING)
    @Column(name = "status", nullable = false, length = 20)
    private AuditStatus status;

    @Enumerated(EnumType.STRING)
    @Column(name = "severity", nullable = false, length = 10)
    @Builder.Default
    private AuditSeverity severity = AuditSeverity.INFO;

    @Column(name = "correlation_id", nullable = false, length = 64)
    private String correlationId;

    @Column(name = "pdp_subject", nullable = false, length = 256)
    private String pdpSubject;

    @Column(name = "pdp_resource", nullable = false, length = 256)
    private String pdpResource;

    @Column(name = "pdp_action", nullable = false, length = 128)
    private String pdpAction;

    /** A call's inputs are hidden here (build order step 58), and on every admin page that shows it. */
    @com.fasterxml.jackson.databind.annotation.JsonSerialize(
            using = com.ws.wsAgenticSecurityGateway.audit.service.HiddenInputsSerializer.class)
    @Convert(converter = JsonNodeColumnConverter.class)
    @Column(name = "pdp_context", columnDefinition = "JSONB")
    private JsonNode pdpContext;

    @Column(name = "pdp_decision", length = 20)
    private String pdpDecision;

    /**
     * The deciding policy for this decision — the matched policy id(s) (comma-joined) that allowed/denied, or a
     * synthetic marker when no rule matched ({@code DEFAULT_DENY} / {@code NO_POLICIES} / {@code EVAL_ERROR}).
     * Never null for a rendered decision. Indexed ({@code idx_pdp_policy}) — this is the queryable answer to
     * "which policy decided / why was this denied", across every hop.
     */
    @Column(name = "pdp_policy_id", length = 512)
    private String pdpPolicyId;

    /** Human-readable reason for the decision (e.g. "Permitted by policy: [...]", "No matching permit policy (default deny)"). */
    @Column(name = "pdp_reason", length = 1024)
    private String pdpReason;

    @Column(name = "error_code")
    private Integer errorCode;

    @Column(name = "error_message", columnDefinition = "TEXT")
    private String errorMessage;

    @Column(name = "duration_ms")
    private Long durationMs;

    /**
     * The intent state the step that wrote this row ran in (OFF, WATCH or ON), or null when the row isn't part of a
     * step (a door refusal, an admin change) or was written before the gateway recorded states.
     */
    @Column(name = "intent_mode", length = 8)
    private String intentMode;

    /** The version of the tenant's intent setting that state was read at (0 for the gateway's starting value). */
    @Column(name = "mode_version")
    private Long modeVersion;

    /** Where the step's state came from: the stored setting, the starting value, an approved card, or the safe side. */
    @Column(name = "mode_source", length = 16)
    private String modeSource;

    /**
     * The app id of the door the step came through (build order step 44): its own setting decided the step when the
     * source is DOOR; otherwise the door followed the tenant's setting. None when it came through no door.
     */
    @Column(name = "intent_door", length = 128)
    private String intentDoor;

    /** The person's request (run) this row belongs to, when the gateway knows it. */
    @Column(name = "run_id")
    private UUID runId;

    /**
     * What the step does, by its label (build order step 17): READ, WRITE (changes something), SEND, or UNKNOWN for a
     * tool or skill nobody reviewed. Set on every row a step writes, in every intent state, so Off and Watch only
     * record it too; null on rows outside a step and on rows written before the gateway recorded it. Recorded only:
     * no decision reads it.
     */
    @Column(name = "step_effect", length = 8)
    private String stepEffect;

    /**
     * The label that decided the step (build order step 35): its id and its version at that moment, so a later
     * reader can tell which review of the tool a step was decided with. Null when no label applied (a tool nobody
     * reviewed, a prompt or a resource), on rows outside a step, and on rows written before the gateway recorded it.
     * Recorded only: no decision reads it.
     */
    @Column(name = "label_id")
    private UUID labelId;

    @Column(name = "label_version")
    private Integer labelVersion;

    // Watch only (M0b): what On would have done with this step. Never enforced and never shown to the person; set only
    // on the decision row of a step that ran in Watch only, null on every other row.

    /** On's decision: ALLOW, DENY or REQUIRE_APPROVAL, or ERROR when the second check failed. */
    @Column(name = "would_decision", length = 20)
    private String wouldDecision;

    /** The rule ids (or the engine's marker) behind On's decision, or "once-only check" for an earlier answer. */
    @Column(name = "would_policy_id", length = 512)
    private String wouldPolicyId;

    /** On's reason, in the engine's words. */
    @Column(name = "would_reason", length = 1024)
    private String wouldReason;

    /** How long Watch only added to the step, in microseconds: applying the request's facts plus the second check. */
    @Column(name = "would_duration_us")
    private Integer wouldDurationUs;

    /** What On's hold would have made of it (for example HELD, NOT_HOLDABLE, or ALREADY_HANDLED), or null. */
    @Column(name = "would_hold", length = 20)
    private String wouldHold;

    /** The card On would have shown (for example SEND or POLICY), or null. */
    @Column(name = "would_card", length = 32)
    private String wouldCard;

    @CreationTimestamp
    @Column(name = "timestamp", nullable = false, updatable = false)
    private LocalDateTime timestamp;

    @Column(name = "schema_version", nullable = false, length = 10)
    @Builder.Default
    private String schemaVersion = "1.0";
}
