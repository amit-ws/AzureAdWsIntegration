package com.ws.wsAgenticSecurityGateway.audit.evidence;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.LocalDateTime;

/**
 * One of a tenant's report-signing keys (engine plan, build order step 57): an ES256 (P-256) key that signs the run
 * report files the gateway saves, kept apart from the keys that sign tokens, since a token key's life is short and
 * report files must stay checkable for years. The private part is stored only encrypted with the tenant's data key and
 * is erased when the key is retired; the public part is kept for good, so every file the key signed can still be
 * checked. One ACTIVE key per tenant: {@code active_slot} is 1 on it and empty on every other, and the pair is unique.
 * Times are UTC.
 */
@Entity
@Table(name = "gateway_evidence_key", schema = "ws_agentic_security",
        uniqueConstraints = @UniqueConstraint(name = EvidenceKeyEntity.ONE_ACTIVE,
                columnNames = {"ws_tenant_name", "active_slot"}),
        indexes = @Index(name = "idx_gateway_evidence_key_tenant", columnList = "ws_tenant_name, created_at"))
@Getter
@Setter
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class EvidenceKeyEntity {

    /** The unique key that allows one ACTIVE key per tenant. */
    public static final String ONE_ACTIVE = "uk_gateway_evidence_key_active";

    public static final String ACTIVE = "ACTIVE";
    public static final String RETIRED = "RETIRED";

    /** The key's id, named by every file it signs: "ek-", the day it was made, and 8 random characters. */
    @Id
    @Column(name = "id", nullable = false, length = 40)
    private String id;

    @Column(name = "ws_tenant_name", nullable = false, length = 255)
    private String wsTenantName;

    @Column(name = "alg", nullable = false, length = 16)
    private String alg;

    @Column(name = "status", nullable = false, length = 16)
    private String status;

    /** 1 on the tenant's ACTIVE key, empty otherwise (unique with the tenant). */
    @Column(name = "active_slot")
    private Integer activeSlot;

    /** The public key as a JSON Web Key; kept for good. */
    @Column(name = "public_jwk", nullable = false, columnDefinition = "text")
    private String publicJwk;

    /** The private key, encrypted with the tenant's data key; empty once the key is retired. */
    @Column(name = "private_sealed", columnDefinition = "text")
    private String privateSealed;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt;

    @Column(name = "created_by", length = 255)
    private String createdBy;

    /** Why it was made: the tenant's first key, or the reason given for a rotation. */
    @Column(name = "reason", length = 500)
    private String reason;

    @Column(name = "retired_at")
    private LocalDateTime retiredAt;

    @Column(name = "retired_by", length = 255)
    private String retiredBy;

    /**
     * The gateway's seal over the key's id, tenant, algorithm, public part and when it was made, with a key made from
     * the tenant's data key: a key added to the table outside the gateway has no seal that matches, so it checks
     * nothing and isn't published.
     */
    @Column(name = "key_seal", length = 43)
    private String keySeal;

    /** The tenant data key {@link #keySeal} was made with. */
    @Column(name = "key_seal_key_id", length = 40)
    private String keySealKeyId;
}
