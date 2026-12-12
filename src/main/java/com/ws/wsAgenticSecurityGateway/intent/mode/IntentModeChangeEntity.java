package com.ws.wsAgenticSecurityGateway.intent.mode;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;
import jakarta.persistence.Transient;
import jakarta.persistence.UniqueConstraint;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import org.hibernate.annotations.Immutable;
import org.springframework.data.domain.Persistable;

import java.time.LocalDateTime;
import java.util.UUID;

/**
 * One entry in a tenant's intent state history (M0b, step 8), never changed or removed once written: the starting
 * value written for a tenant (SEED) or an admin's change (ADMIN). The tenant's latest entry is the state the gateway
 * enforces. Each version appears once per tenant. Times are UTC.
 */
@Entity
@Immutable
@Table(name = "intent_mode_change", schema = "ws_agentic_security",
        uniqueConstraints = @UniqueConstraint(name = "uk_intent_mode_change_version",
                columnNames = {"ws_tenant_name", "to_version"}),
        indexes = @Index(name = "idx_intent_mode_change_tenant_time",
                columnList = "ws_tenant_name, changed_at, id"))
@Getter
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class IntentModeChangeEntity implements Persistable<UUID> {

    @Id
    private UUID id;

    @Column(name = "ws_tenant_name", nullable = false, length = 255)
    private String wsTenantName;

    /** SEED or ADMIN. */
    @Column(name = "kind", nullable = false, length = 8)
    private String kind;

    /** The state before; none for SEED. */
    @Column(name = "from_mode", length = 8)
    private String fromMode;

    @Column(name = "to_mode", nullable = false, length = 8)
    private String toMode;

    @Column(name = "to_version", nullable = false)
    private Long toVersion;

    @Column(name = "changed_at", nullable = false)
    private LocalDateTime changedAt;

    /** The admin's subject, or "system". */
    @Column(name = "changed_by", nullable = false, length = 255)
    private String changedBy;

    /** The admin's user name, for people reading the history. */
    @Column(name = "changed_by_name", length = 255)
    private String changedByName;

    @Column(name = "reason", nullable = false, length = 500)
    private String reason;

    @Column(name = "request_id", length = 64)
    private String requestId;

    /** Always new: history is only ever added to. */
    @Override
    @Transient
    public boolean isNew() {
        return true;
    }
}
