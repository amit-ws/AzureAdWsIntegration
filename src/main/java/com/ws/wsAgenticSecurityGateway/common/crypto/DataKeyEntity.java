package com.ws.wsAgenticSecurityGateway.common.crypto;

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
 * One of a tenant's data keys (engine plan, build order step 55), stored only wrapped by the customer's root key. The
 * ACTIVE key encrypts and seals what's new; a RETIRED key still opens and checks what it sealed. One ACTIVE key per
 * tenant: {@code active_slot} is 1 on it and empty on every other, and the pair is unique.
 */
@Entity
@Table(name = "gateway_data_key", schema = "ws_agentic_security",
        uniqueConstraints = @UniqueConstraint(name = DataKeyEntity.ONE_ACTIVE,
                columnNames = {"ws_tenant_name", "active_slot"}),
        indexes = @Index(name = "idx_gateway_data_key_tenant", columnList = "ws_tenant_name, created_at"))
@Getter
@Setter
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class DataKeyEntity {

    /** The unique key that allows one ACTIVE key per tenant. */
    public static final String ONE_ACTIVE = "uk_gateway_data_key_active";

    public static final String ACTIVE = "ACTIVE";
    public static final String RETIRED = "RETIRED";

    /** The key's id, named by everything it encrypts or seals: "dk-", the day it was made, and 8 random characters. */
    @Id
    @Column(name = "id", nullable = false, length = 40)
    private String id;

    @Column(name = "ws_tenant_name", nullable = false, length = 255)
    private String wsTenantName;

    @Column(name = "status", nullable = false, length = 16)
    private String status;

    /** 1 on the tenant's ACTIVE key, empty otherwise (unique with the tenant). */
    @Column(name = "active_slot")
    private Integer activeSlot;

    /** The key as the root wrapped it; never the key itself. */
    @Column(name = "wrapped", nullable = false, columnDefinition = "text")
    private String wrapped;

    /** The root key (for Key Vault, the key version) that wrapped it. */
    @Column(name = "root_key_id", nullable = false, length = 512)
    private String rootKeyId;

    /** A keyed check that binds the key to its id and tenant, so a stored key can't be swapped for another. */
    @Column(name = "check_mac", nullable = false, length = 64)
    private String checkMac;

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

    /** When it was last wrapped again by a new root key; empty if never. */
    @Column(name = "rewrapped_at")
    private LocalDateTime rewrappedAt;
}
