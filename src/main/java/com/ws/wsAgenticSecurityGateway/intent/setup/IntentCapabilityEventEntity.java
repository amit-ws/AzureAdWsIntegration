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
 * One change to a kept item, appended and never changed (engine M2, design section 4): NEW, CHANGED (its pin),
 * REDECLARED (only what is recorded beside the pin), RETURNED, GONE, REMOVED or MOVED (its owner's address).
 * Times are UTC.
 */
@Entity
@Table(name = "intent_capability_event", schema = "ws_agentic_security",
        indexes = {
                @Index(name = "ix_intent_capability_event_tenant", columnList = "ws_tenant_name, occurred_at"),
                @Index(name = "ix_intent_capability_event_snapshot", columnList = "snapshot_id")})
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class IntentCapabilityEventEntity {

    @Id
    private UUID id;

    @Column(name = "snapshot_id", nullable = false)
    private UUID snapshotId;

    @Column(name = "ws_tenant_name", nullable = false)
    private String wsTenantName;

    @Column(name = "protocol", nullable = false, length = 16)
    private String protocol;

    @Column(name = "owner_name", nullable = false)
    private String ownerName;

    @Column(name = "kind", nullable = false, length = 32)
    private String kind;

    @Column(name = "upstream_key_s256", nullable = false, length = 43)
    private String upstreamKeyS256;

    @Column(name = "event_type", nullable = false, length = 32)
    private String eventType;

    @Column(name = "from_status", length = 16)
    private String fromStatus;

    @Column(name = "to_status", length = 16)
    private String toStatus;

    @Column(name = "from_pin", length = 43)
    private String fromPin;

    @Column(name = "to_pin", length = 43)
    private String toPin;

    /**
     * The declared digest before and after (plan step 27): which kept version each side of a comparison is, also when
     * two versions share a pin. Null on events written before step 27 and, for the before side, on NEW.
     */
    @Column(name = "from_declared_s256", length = 43)
    private String fromDeclaredS256;

    @Column(name = "to_declared_s256", length = 43)
    private String toDeclaredS256;

    /** The top-level members whose standard form differs, joined by commas (CHANGED, and RETURNED with a new pin). */
    @Column(name = "changed_members", columnDefinition = "text")
    private String changedMembers;

    @Column(name = "sync_id", nullable = false)
    private UUID syncId;

    @Column(name = "occurred_at", nullable = false)
    private LocalDateTime occurredAt;
}
