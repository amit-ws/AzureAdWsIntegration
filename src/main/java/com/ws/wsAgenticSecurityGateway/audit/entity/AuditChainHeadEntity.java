package com.ws.wsAgenticSecurityGateway.audit.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.AllArgsConstructor;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.LocalDateTime;

/**
 * The end of a tenant's chain of decision and approval records (engine plan, build order step 57): the last entry's
 * place and seal, sealed itself, so taking the newest entries out shows unless the end is put back to an earlier one
 * (which a saved report's checkpoint catches). One row per tenant, locked while an entry is added, so entries follow
 * the order their records were committed in. Times are UTC. Made and read through {@code RecordChain}.
 */
@Entity
@Table(name = "audit_chain_head", schema = "ws_agentic_security")
@Getter
@Setter
@NoArgsConstructor
@AllArgsConstructor
public class AuditChainHeadEntity {

    @Id
    @Column(name = "tenant", nullable = false, length = 255)
    private String tenant;

    @Column(name = "last_seq", nullable = false)
    private long lastSeq;

    @Column(name = "last_mac", nullable = false, length = 43)
    private String lastMac;

    /** The data key whose chain key sealed the end; empty before the first entry. */
    @Column(name = "key_id", length = 40)
    private String keyId;

    /** HMAC-SHA256 over the tenant, the last place and the last seal; empty before the first entry. */
    @Column(name = "head_mac", nullable = false, length = 43)
    private String headMac;

    /** When the first entry was added: where the chain starts. */
    @Column(name = "started_at")
    private LocalDateTime startedAt;

    @Column(name = "updated_at", nullable = false)
    private LocalDateTime updatedAt;
}
