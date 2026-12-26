package com.ws.wsAgenticSecurityGateway.intent.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import jakarta.persistence.Version;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.time.LocalDateTime;
import java.util.UUID;

/**
 * One hold: a step waiting for the person's approval (intent-authZ MVP, piece 8). Either one exact tool call
 * ({@code kind} CALL), the task's one "over its allowance, continue?" question ({@code kind} BUDGET), or one value a
 * step reads that the request doesn't name, waiting for the person to add it ({@code kind} ADD, build order step 69).
 *
 * <p>The hold itself is the exact canonical bytes in {@link #holdJson} (text, never jsonb) sealed with a keyed MAC
 * ({@link #holdMac}, see {@code HoldKeys}); every decision reads those verified bytes, and every plain column must
 * match them (only {@code status}, its reason and time, the version and {@code budget_slot}, which follows the status,
 * change after creation). The held call's arguments and the evaluated policy request are stored encrypted, bound to
 * this hold by keyed fingerprints. Never the person's words, never argument values in plain.
 *
 * <p>Three unique keys make it race-free: one hold per call per task, for good ({@code uk_intent_hold_call}; rows with
 * no call identity have a null {@code call_mac}, and nulls never collide), at most one waiting "continue?" per task
 * ({@code uk_intent_hold_budget}: {@code budget_slot} is 1 only while a BUDGET hold is PENDING), and one value to add
 * per value per task, for good ({@code uk_intent_hold_add}; only ADD holds have an {@code add_key}). Times are UTC. The
 * table is created by Hibernate {@code ddl-auto: update}.
 */
@Entity
@Table(name = "intent_hold", schema = "ws_agentic_security",
        uniqueConstraints = {
                @UniqueConstraint(name = "uk_intent_hold_call", columnNames = {"task_id", "call_mac"}),
                @UniqueConstraint(name = "uk_intent_hold_budget", columnNames = {"task_id", "budget_slot"}),
                @UniqueConstraint(name = "uk_intent_hold_add", columnNames = {"task_id", "add_key"})},
        indexes = {
                @Index(name = "idx_intent_hold_status_expires", columnList = "status, expires_at"),
                @Index(name = "idx_intent_hold_owner", columnList = "ws_tenant_name, owner_sub, status"),
                @Index(name = "idx_intent_hold_tenant_changed", columnList = "ws_tenant_name, status_changed_at")})
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class IntentHoldEntity {

    @Id
    private UUID id;

    @Version
    private Long version;

    @Column(name = "ws_tenant_name", nullable = false)
    private String wsTenantName;

    @Column(name = "task_id", nullable = false)
    private UUID taskId;

    @Column(name = "task_s256", nullable = false, length = 43)
    private String taskS256;

    @Column(name = "owner_sub", nullable = false, length = 256)
    private String ownerSub;

    @Column(name = "owner_idp", nullable = false, length = 512)
    private String ownerIdp;

    /** CALL, BUDGET or ADD. */
    @Column(name = "kind", nullable = false, length = 16)
    private String kind;

    /** The card shown to the person (see HoldCard). */
    @Column(name = "card", nullable = false, length = 32)
    private String card;

    /** TOOL, SKILL, PROMPT or RESOURCE. */
    @Column(name = "capability_type", nullable = false, length = 16)
    private String capabilityType;

    @Column(name = "public_name", nullable = false, length = 512)
    private String publicName;

    @Column(name = "server_name", length = 512)
    private String serverName;

    @Column(name = "original_name", length = 512)
    private String originalName;

    @Column(name = "protocol", length = 16)
    private String protocol;

    /** The first requester (the acting agent's workload id). */
    @Column(name = "actor_key", nullable = false, length = 512)
    private String actorKey;

    /** The held call's keyed identity fingerprint (capability + arguments), or null when no call is held. */
    @Column(name = "call_mac", length = 43)
    private String callMac;

    /** 1 while a BUDGET hold is PENDING, otherwise null. */
    @Column(name = "budget_slot")
    private Integer budgetSlot;

    /**
     * An ADD hold's value, by its keyed identity in its request (build order step 69; see {@code HoldKeys}); null for
     * every other hold. Never the value itself.
     */
    @Column(name = "add_key", length = 43)
    private String addKey;

    /** An ADD hold's value, encrypted. */
    @Column(name = "add_value_enc", columnDefinition = "text")
    private String addValueEnc;

    /**
     * Set once, when the person adds an ADD hold's value (build order step 69): a keyed fingerprint of the hold and the
     * answer, so a status edited in the database never counts as the person's answer. Null otherwise.
     */
    @Column(name = "add_grant_mac", length = 43)
    private String addGrantMac;

    /**
     * Set once, when the person confirms a PLAN hold (build order step 114): the steps they kept with what they filled
     * in, encrypted. {@link #addGrantMac} then covers the hold and this answer. Null otherwise.
     */
    @Column(name = "plan_answer_enc", columnDefinition = "text")
    private String planAnswerEnc;

    /*
     * Build order step 70: an ADD hold's place in its request's chain of the person's answers (see GrantChain), set
     * once, with the answer, in the answer's transaction: where it is in the chain, the answer (ADDED or NOT_ADDED),
     * when it was given and the keyed link over them and the link before it. Null until the person answers, and for
     * every other hold. Only the chain's own update writes them, never a save of the row.
     */

    @Column(name = "grant_seq", insertable = false, updatable = false)
    private Integer grantSeq;

    @Column(name = "grant_answer", length = 12, insertable = false, updatable = false)
    private String grantAnswer;

    @Column(name = "grant_at", insertable = false, updatable = false)
    private LocalDateTime grantAt;

    @Column(name = "grant_link", length = 43, insertable = false, updatable = false)
    private String grantLink;

    /** The held call's exact arguments, encrypted. */
    @Column(name = "args_enc", columnDefinition = "text")
    private String argsEnc;

    /**
     * The policy request the step was decided with, encrypted. Piece 9 starts its re-check from it (the agent's
     * identity and delegation chain), with the verified exact arguments and freshly computed facts in place of its own.
     */
    @Column(name = "pdp_request_enc", columnDefinition = "text")
    private String pdpRequestEnc;

    /** The exact sealed bytes of the hold (UTF-8 JSON, canonical form). */
    @Column(name = "hold_json", nullable = false, columnDefinition = "text")
    private String holdJson;

    /** The keyed MAC of {@link #holdJson} (see {@code HoldKeys}). */
    @Column(name = "hold_mac", nullable = false, length = 43)
    private String holdMac;

    /**
     * The key the hold was sealed with: its seal, the fingerprints of its copies, and the copies themselves (build order
     * step 55). Empty for a hold from before keys had ids, which only the old key checks.
     */
    @Column(name = "key_id", length = 40)
    private String keyId;

    /** The approval rule(s) that asked, comma-separated; a lookup copy (the sealed bytes hold the full list). */
    @Column(name = "ask_policies", length = 512)
    private String askPolicies;

    /** A short plain-words reason; never the person's words. */
    @Column(name = "reason", length = 256)
    private String reason;

    /** Copy of the hashed creation time, UTC. */
    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt;

    /** Copy of the hashed expiry, UTC. */
    @Column(name = "expires_at", nullable = false)
    private LocalDateTime expiresAt;

    /** See HoldStatus. */
    @Builder.Default
    @Column(name = "status", nullable = false, length = 16)
    private String status = "PENDING";

    @Column(name = "status_reason", length = 256)
    private String statusReason;

    @Column(name = "status_changed_at")
    private LocalDateTime statusChangedAt;

    /** The held step's correlation id (joins its decision records). */
    @Column(name = "correlation_id", length = 64)
    private String correlationId;

    /** For linking screens only; never a key. */
    @Column(name = "trace_id_hint", length = 128)
    private String traceIdHint;

    /**
     * Build order step 89: when a step this card's approved run caused made the one change or send the card allows.
     * Null until then.
     */
    @Column(name = "card_values_used_at")
    private LocalDateTime cardValuesUsedAt;
}
