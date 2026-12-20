package com.ws.wsAgenticSecurityGateway.pdp.entity;

import jakarta.persistence.*;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;
import org.hibernate.annotations.CreationTimestamp;
import org.hibernate.annotations.UpdateTimestamp;

import java.time.LocalDateTime;
import java.util.UUID;

@Entity
@Table(name = "gateway_policy", schema = "ws_agentic_security",
        uniqueConstraints = {
                @UniqueConstraint(name = "uq_policy_name",
                        columnNames = {"policy_name", "ws_tenant_name"})
        },
        indexes = {
                @Index(name = "idx_policy_enabled", columnList = "enabled"),
                @Index(name = "idx_policy_effect", columnList = "effect"),
                @Index(name = "idx_policy_created", columnList = "created_at"),
                @Index(name = "idx_policy_principal", columnList = "ws_tenant_name, principal_id")
        })
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class GatewayPolicyEntity {

    @Id
    @GeneratedValue(generator = "UUID")
    private UUID id;

    @Column(name = "ws_tenant_name", nullable = false)
    private String wsTenantName;

    @Column(name = "policy_name", nullable = false, length = 256)
    private String policyName;

    @Column(name = "description", columnDefinition = "TEXT")
    private String description;

    @Column(name = "cedar_policy_id", nullable = false, length = 256)
    private String cedarPolicyId;

    @Column(name = "policy_text", nullable = false, columnDefinition = "TEXT")
    private String policyText;

    @Column(name = "effect", nullable = false, length = 10)
    private String effect;

    @Column(name = "enabled", nullable = false)
    @Builder.Default
    private Boolean enabled = true;

    @Column(name = "priority")
    @Builder.Default
    private Integer priority = 100;

    @Column(name = "tags", length = 512)
    private String tags;

    @Column(name = "source", nullable = false, length = 20)
    @Builder.Default
    private String source = "MANUAL";

    @Column(name = "original_prompt", columnDefinition = "TEXT")
    private String originalPrompt;

    /**
     * Derived read-model of the policy's principal scope, recomputed from {@link #policyText} on every save —
     * never authored directly and never consulted during evaluation, so it cannot drift from what the PDP
     * enforces. {@code principalKind} ∈ AGENT | AGENT_GROUP | AGENT_TYPE | ANY; {@code principalId} is the
     * agent / group / type name (NULL for ANY/wildcard). This turns "which policies target agent X" from a
     * full-table Cedar-text scan into an indexed SQL query. See {@code idx_policy_principal}.
     */
    @Column(name = "principal_kind", length = 20)
    private String principalKind;

    @Column(name = "principal_id", length = 256)
    private String principalId;

    @Column(name = "created_by", length = 256)
    @Builder.Default
    private String createdBy = "system";

    @CreationTimestamp
    @Column(name = "created_at", nullable = false, updatable = false)
    private LocalDateTime createdAt;

    @UpdateTimestamp
    @Column(name = "updated_at")
    private LocalDateTime updatedAt;

    /**
     * Set only on the gateway's own rules as they are compiled (engine plan M6): never stored, never sent. The engine
     * reads it so it can tell its own rules apart without knowing where they come from.
     */
    @Transient
    @com.fasterxml.jackson.annotation.JsonIgnore
    private boolean systemRule;
}
