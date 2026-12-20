package com.ws.wsAgenticSecurityGateway.intent.setup;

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
 * How a tool's answers compared with the output shape it declares (engine M2, design section 4 and 5.9), one row per
 * tool version (its pin): a new version starts a new row, and old rows stay as history. Recorded only; nothing is
 * refused because of it. Only tools that declare an output shape get a row, and nothing from an answer is kept, only
 * counts, times and the last fixed reason. Times are UTC.
 */
@Entity
@Table(name = "intent_capability_result_check", schema = "ws_agentic_security",
        uniqueConstraints = @UniqueConstraint(name = IntentCapabilityResultCheckEntity.PIN_KEY,
                columnNames = {"ws_tenant_name", "protocol", "owner_name", "upstream_key_s256", "pin"}))
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class IntentCapabilityResultCheckEntity {

    /** The unique key the additive write relies on. */
    public static final String PIN_KEY = "uk_intent_capability_result_check_pin";

    @Id
    private UUID id;

    @Column(name = "ws_tenant_name", nullable = false)
    private String wsTenantName;

    @Column(name = "protocol", nullable = false, length = 16)
    private String protocol;

    @Column(name = "owner_name", nullable = false)
    private String ownerName;

    /** s256 of the tool's name, as on the kept declaration's row. */
    @Column(name = "upstream_key_s256", nullable = false, length = 43)
    private String upstreamKeyS256;

    /** The tool version's pin, as on the kept declaration's row. */
    @Column(name = "pin", nullable = false, length = 43)
    private String pin;

    /** Every answer counted, whatever its outcome. */
    @Column(name = "results", nullable = false)
    private long results;

    /** Structured answers that match the declared shape. */
    @Column(name = "conforming", nullable = false)
    private long conforming;

    /** Successful answers with no structured part. */
    @Column(name = "missing_structured", nullable = false)
    private long missingStructured;

    /** Structured answers that don't match the declared shape. */
    @Column(name = "nonconforming", nullable = false)
    private long nonconforming;

    /** Answers that couldn't be checked: too large, or a shape this check doesn't read safely. */
    @Column(name = "unchecked", nullable = false)
    private long unchecked;

    /** Answers the tool flagged as its own error; the shape applies to successful answers only. */
    @Column(name = "tool_errors", nullable = false)
    private long toolErrors;

    @Column(name = "first_at", nullable = false)
    private LocalDateTime firstAt;

    @Column(name = "last_at", nullable = false)
    private LocalDateTime lastAt;

    @Column(name = "last_conforming_at")
    private LocalDateTime lastConformingAt;

    /** The last answer that didn't match, had no structured part, couldn't be checked or was a tool error. */
    @Column(name = "last_problem_at")
    private LocalDateTime lastProblemAt;

    /**
     * The last answer's outcome: CONFORMING, NO_STRUCTURED_RESULT, NOT_CONFORMING, TOOL_ERROR, SCHEMA_NOT_CHECKABLE
     * or RESULT_TOO_LARGE.
     */
    @Column(name = "last_reason", nullable = false, length = 32)
    private String lastReason;

    /**
     * Whether every answer of this version so far matched its declared output shape, at least one: none without a
     * structured part, none that didn't match, none that couldn't be checked (build order step 41). Answers the tool
     * flagged as its errors don't count either way. Once false it stays false for this version: counts only grow.
     */
    public boolean allMatched() {
        return conforming >= 1 && missingStructured == 0 && nonconforming == 0 && unchecked == 0;
    }
}
