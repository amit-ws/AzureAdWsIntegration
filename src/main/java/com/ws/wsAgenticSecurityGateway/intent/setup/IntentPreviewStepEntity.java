package com.ws.wsAgenticSecurityGateway.intent.setup;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;
import java.util.UUID;

/**
 * One step through a tool whose label was in preview (build order step 42): what decided it, and what the label in
 * preview would have done. Never enforced and never shown to the person. Times are UTC. The table is created by
 * Hibernate {@code ddl-auto: update}.
 */
@Entity
@Table(name = "intent_preview_step", schema = "ws_agentic_security",
        indexes = {
                @Index(name = "ix_intent_preview_step_preview", columnList = "preview_id, at"),
                @Index(name = "ix_intent_preview_step_correlation", columnList = "ws_tenant_name, correlation_id")
        })
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class IntentPreviewStepEntity {

    /** How a step went, or would have gone. */
    public static final String ALLOWED = "ALLOWED";
    public static final String ASKED = "ASKED";
    public static final String BLOCKED = "BLOCKED";
    /** The preview's check itself failed: counted apart, never as a decision. */
    public static final String ERROR = "ERROR";

    @Id
    private UUID id;

    @Column(name = "ws_tenant_name", nullable = false)
    private String wsTenantName;

    @Column(name = "preview_id", nullable = false)
    private UUID previewId;

    @Column(name = "at", nullable = false)
    private LocalDateTime at;

    @Column(name = "correlation_id", length = 128)
    private String correlationId;

    /** The person's request the step belongs to, when it has one. */
    @Column(name = "run_id")
    private UUID runId;

    /** ON or WATCH: in Watch only both sides are what On would have done. */
    @Column(name = "mode", nullable = false, length = 8)
    private String mode;

    /** ALLOWED, ASKED or BLOCKED: what the label in force (or none) decided. */
    @Column(name = "decided", nullable = false, length = 8)
    private String decided;

    @Column(name = "decided_by", length = 512)
    private String decidedBy;

    /** ALLOWED, ASKED, BLOCKED or ERROR: what the label in preview would have done. */
    @Column(name = "would", nullable = false, length = 8)
    private String would;

    @Column(name = "would_by", length = 512)
    private String wouldBy;

    @Column(name = "would_reason", length = 1024)
    private String wouldReason;

    @Column(name = "differs", nullable = false)
    private boolean differs;

    /** How long working out the preview added to the step, in microseconds. */
    @Column(name = "duration_us")
    private Integer durationUs;
}
