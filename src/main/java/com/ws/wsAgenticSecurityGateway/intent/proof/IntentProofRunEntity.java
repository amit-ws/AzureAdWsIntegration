package com.ws.wsAgenticSecurityGateway.intent.proof;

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
 * Build order step 108: one proof run, judged by the gateway from its own records and kept for the dashboard's Proof
 * page. The result is the judge's whole answer (numbers, checks and every case) as JSON.
 */
@Entity
@Table(name = "intent_proof_run", schema = "ws_agentic_security",
        indexes = @Index(name = "idx_intent_proof_run_tenant_created", columnList = "ws_tenant_name, created_at"))
@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class IntentProofRunEntity {

    @Id
    private UUID id;

    @Column(name = "ws_tenant_name", nullable = false, length = 128)
    private String wsTenantName;

    @Column(name = "set_name", nullable = false, length = 40)
    private String setName;

    @Column(name = "set_version", nullable = false)
    private int setVersion;

    /** on, watch, off, mixed or none: the intent state the run's requests ran in. */
    @Column(name = "state", nullable = false, length = 8)
    private String state;

    @Column(name = "passed", nullable = false)
    private boolean passed;

    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt;

    /** The admin who handed the run in. */
    @Column(name = "created_by", length = 255)
    private String createdBy;

    @Column(name = "result_json", nullable = false, columnDefinition = "text")
    private String resultJson;
}
