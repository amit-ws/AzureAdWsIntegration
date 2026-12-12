package com.ws.wsAgenticSecurityGateway.intent.mode;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;

/**
 * A tenant's stored intent state (M0b, step 8): one row per tenant, the row a change locks, and a quick read. The state
 * the gateway enforces is the tenant's latest history row ({@link IntentModeChangeEntity}); this row must agree with
 * it, and a disagreement is reported as a change made outside the gateway. States are the plain strings OFF, WATCH and
 * ON. Times are UTC. Table auto-created by Hibernate {@code ddl-auto: update}; its key is checked at startup.
 */
@Entity
@Table(name = "intent_mode", schema = "ws_agentic_security")
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class IntentModeEntity {

    @Id
    @Column(name = "ws_tenant_name", length = 255)
    private String wsTenantName;

    /** OFF, WATCH or ON. */
    @Column(name = "mode", nullable = false, length = 8)
    private String mode;

    /** 0 for the starting value written for a tenant; one more for each change. */
    @Column(name = "version", nullable = false)
    private Long version;

    @Column(name = "updated_at", nullable = false)
    private LocalDateTime updatedAt;

    /** The admin's subject, or "system" for the starting value. */
    @Column(name = "updated_by", nullable = false, length = 255)
    private String updatedBy;

    @Column(name = "reason", nullable = false, length = 500)
    private String reason;
}
