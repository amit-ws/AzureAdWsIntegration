package com.ws.wsAgenticSecurityGateway.intent.result;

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
 * The kept result of one approved call (build order step 71), so the person can finish the answer with it: the tool's
 * whole answer, encrypted with the tenant's key, bound by a keyed fingerprint to its hold, its request, how the call
 * ended and until when it is kept. One row per hold (its id is the hold's). It is kept only until its card's expiry
 * plus a short time, then deleted; it is handed to the agent that asked for the call at most once, when the person
 * finishes the answer, and its served time and run are kept with it. Times are UTC. Table auto-created by Hibernate
 * {@code ddl-auto: update}.
 */
@Entity
@Table(name = "intent_request_result", schema = "ws_agentic_security",
        indexes = {
                @Index(name = "idx_intent_request_result_task", columnList = "task_id"),
                @Index(name = "idx_intent_request_result_keep", columnList = "keep_until")})
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class IntentRequestResultEntity {

    /** The hold whose approved call this is the result of. */
    @Id
    @Column(name = "id", nullable = false)
    private UUID id;

    @Column(name = "ws_tenant_name", nullable = false)
    private String wsTenantName;

    /** The request the hold belongs to. */
    @Column(name = "task_id", nullable = false)
    private UUID taskId;

    /** How the approved call ended: DONE, or FAILED when the tool reported its own failure. */
    @Column(name = "outcome", nullable = false, length = 16)
    private String outcome;

    /** The tool's whole answer, encrypted with {@link #keyId}. */
    @Column(name = "result_enc", nullable = false, columnDefinition = "text")
    private String resultEnc;

    /** The keyed fingerprint over the hold, the request, the outcome, the keep time and the encrypted answer. */
    @Column(name = "result_mac", nullable = false, length = 64)
    private String resultMac;

    /** The key the answer was encrypted and fingerprinted with. */
    @Column(name = "key_id", nullable = false, length = 64)
    private String keyId;

    @Column(name = "stored_at", nullable = false)
    private LocalDateTime storedAt;

    /** Until when it is kept: its card's expiry plus the keep time. */
    @Column(name = "keep_until", nullable = false)
    private LocalDateTime keepUntil;

    /** When it was handed to the agent that asked for the call (once only), or null. */
    @Column(name = "served_at")
    private LocalDateTime servedAt;

    /** The run of the turn that finished the answer with it, or null. */
    @Column(name = "served_run_id")
    private UUID servedRunId;
}
