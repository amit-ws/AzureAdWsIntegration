package com.ws.wsAgenticSecurityGateway.audit.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.LocalDateTime;
import java.util.UUID;

/**
 * How many records the gateway meant to write in one minute, for one tenant, and couldn't, and why (engine plan, build
 * order step 56). Times are UTC. One row per minute, tenant and reason; a later loss in the same minute adds to it.
 */
@Entity
@Table(name = "audit_write_gap", schema = "ws_agentic_security",
        uniqueConstraints = @UniqueConstraint(name = AuditWriteGapEntity.ONE_PER_MINUTE,
                columnNames = {"ws_tenant_name", "gap_minute", "reason"}))
@Getter
@Setter
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class AuditWriteGapEntity {

    /** The unique key the counts are added under. */
    public static final String ONE_PER_MINUTE = "uk_audit_write_gap_minute";

    @Id
    @Column(name = "id", nullable = false)
    private UUID id;

    @Column(name = "ws_tenant_name", nullable = false, length = 255)
    private String wsTenantName;

    /** The minute the losses fell in (UTC). */
    @Column(name = "gap_minute", nullable = false)
    private LocalDateTime gapMinute;

    /** Why the records were lost: one of the gap tracker's reasons. */
    @Column(name = "reason", nullable = false, length = 32)
    private String reason;

    @Column(name = "lost_count", nullable = false)
    private long lostCount;

    /** The first and the last loss counted in the minute (UTC). */
    @Column(name = "first_at", nullable = false)
    private LocalDateTime firstAt;

    @Column(name = "last_at", nullable = false)
    private LocalDateTime lastAt;
}
