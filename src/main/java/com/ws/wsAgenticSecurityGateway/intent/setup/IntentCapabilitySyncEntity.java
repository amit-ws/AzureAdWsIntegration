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
 * One listing kept, skipped as late, or one admin removal (engine M2, design section 4): what caused it, how each
 * kind's listing ended, and how many items it found new, changed, back, gone or unchanged. Never names an address
 * beyond its origin. Times are UTC.
 */
@Entity
@Table(name = "intent_capability_sync", schema = "ws_agentic_security",
        indexes = @Index(name = "ix_intent_capability_sync_owner",
                columnList = "ws_tenant_name, protocol, owner_name, applied_at"))
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class IntentCapabilitySyncEntity {

    @Id
    private UUID id;

    @Column(name = "ws_tenant_name", nullable = false)
    private String wsTenantName;

    @Column(name = "protocol", nullable = false, length = 16)
    private String protocol;

    @Column(name = "owner_name", nullable = false)
    private String ownerName;

    /** What made the listing: one of {@code CapabilitySyncEvent.Trigger} (NIGHTLY_REMOVE and ADMIN_REMOVE are removals). */
    @Column(name = "trigger", nullable = false, length = 32)
    private String trigger;

    /** The listing's place in its process, for diagnosis only: never read back. */
    @Column(name = "listing_seq", nullable = false)
    private long listingSeq;

    @Column(name = "listed_at", nullable = false)
    private LocalDateTime listedAt;

    @Column(name = "applied_at", nullable = false)
    private LocalDateTime appliedAt;

    /** How each kind's listing ended, for example "TOOL=COMPLETED:133;PROMPT=NOT_OFFERED". */
    @Column(name = "outcomes", columnDefinition = "text")
    private String outcomes;

    @Column(name = "new_count", nullable = false)
    private int newCount;

    @Column(name = "changed_count", nullable = false)
    private int changedCount;

    @Column(name = "redeclared_count", nullable = false)
    private int redeclaredCount;

    @Column(name = "returned_count", nullable = false)
    private int returnedCount;

    @Column(name = "gone_count", nullable = false)
    private int goneCount;

    @Column(name = "removed_count", nullable = false)
    private int removedCount;

    @Column(name = "unchanged_count", nullable = false)
    private int unchangedCount;

    /** Items that couldn't be fingerprinted; their rows were left as they were. */
    @Column(name = "skipped_count", nullable = false)
    private int skippedCount;

    @Column(name = "endpoint_s256", length = 43)
    private String endpointS256;

    @Column(name = "endpoint_origin", length = 512)
    private String endpointOrigin;

    /** The protocol version agreed at connect (MCP). */
    @Column(name = "agreed_version", length = 64)
    private String agreedVersion;

    /** The protocol version the card declares (A2A). */
    @Column(name = "declared_version", length = 64)
    private String declaredVersion;

    @Column(name = "signature_status", length = 64)
    private String signatureStatus;

    /** False for a listing skipped because a newer one was already kept. */
    @Column(name = "applied", nullable = false)
    private boolean applied;

    /** Fixed plain phrases joined by "; ". */
    @Column(name = "notes", columnDefinition = "text")
    private String notes;
}
