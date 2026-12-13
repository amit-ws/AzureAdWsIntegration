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
 * One item a tool server or agent declares (a tool, prompt, resource, resource template or skill), plus one row for
 * the server and one for the agent's card, with its current pin and status (engine M2, design section 4). Status:
 * ACTIVE (listed by the last complete listing of its kind), GONE (missing from one) or REMOVED (its owner was removed
 * by an admin). A row never goes away: a returning item keeps its first-seen time. Times are UTC. The table is created
 * by Hibernate {@code ddl-auto: update}; the gateway checks its unique key at startup while the setup is on.
 */
@Entity
@Table(name = "intent_capability_snapshot", schema = "ws_agentic_security",
        uniqueConstraints = @UniqueConstraint(name = "uk_intent_capability_snapshot_key",
                columnNames = {"ws_tenant_name", "protocol", "owner_name", "kind", "upstream_key_s256"}),
        indexes = {
                @Index(name = "ix_intent_capability_snapshot_owner",
                        columnList = "ws_tenant_name, protocol, owner_name, status"),
                @Index(name = "ix_intent_capability_snapshot_pin", columnList = "pin")})
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class IntentCapabilitySnapshotEntity {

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

    /** TOOL, PROMPT, RESOURCE, RESOURCE_TEMPLATE, SERVER, SKILL or CARD. */
    @Column(name = "kind", nullable = false, length = 32)
    private String kind;

    /** The item's own key upstream (a name, a uri, a uriTemplate, "server" or "card"). */
    @Column(name = "upstream_key", nullable = false, columnDefinition = "text")
    private String upstreamKey;

    @Column(name = "upstream_key_s256", nullable = false, length = 43)
    private String upstreamKeyS256;

    /** The name the gateway publishes it under, or null. */
    @Column(name = "published_name", length = 512)
    private String publishedName;

    @Column(name = "pin_format", nullable = false, length = 64)
    private String pinFormat;

    @Column(name = "pin", nullable = false, length = 43)
    private String pin;

    /** The digest of the definition and what is recorded beside it; equals the pin when nothing is. */
    @Column(name = "declared_s256", nullable = false, length = 43)
    private String declaredS256;

    @Column(name = "status", nullable = false, length = 16)
    private String status;

    @Column(name = "endpoint_s256", length = 43)
    private String endpointS256;

    @Column(name = "endpoint_origin", length = 512)
    private String endpointOrigin;

    @Column(name = "first_seen_at", nullable = false)
    private LocalDateTime firstSeenAt;

    @Column(name = "last_seen_at", nullable = false)
    private LocalDateTime lastSeenAt;

    /** When the pin last changed (null until it has). */
    @Column(name = "last_changed_at")
    private LocalDateTime lastChangedAt;

    @Column(name = "status_changed_at", nullable = false)
    private LocalDateTime statusChangedAt;

    @Column(name = "previous_pin", length = 43)
    private String previousPin;

    @Column(name = "change_count", nullable = false)
    private int changeCount;

    @Column(name = "last_sync_id", nullable = false)
    private UUID lastSyncId;
}
