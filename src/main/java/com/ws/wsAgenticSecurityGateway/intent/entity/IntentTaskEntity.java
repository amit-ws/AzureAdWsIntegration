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
 * One task: what a person asked for in one console turn (intent-authZ MVP, piece 3).
 *
 * <p>The task's content is kept as the exact canonical bytes that were fingerprinted ({@link #taskJson}, in a text
 * column; jsonb would re-order keys and break the fingerprint). Every check re-hashes these bytes and reads owner,
 * tenant and expiry from them. The other columns are copies for lookup and housekeeping only, never trusted for a
 * decision. The person's words are stored encrypted.
 *
 * <p>The id is assigned in code before hashing (it is part of the hashed bytes), so it isn't generated; the version
 * field lets the repository tell a new row from an existing one. Times are UTC. Table auto-created by Hibernate
 * {@code ddl-auto: update}.
 */
@Entity
@Table(name = "intent_task", schema = "ws_agentic_security",
        uniqueConstraints = @UniqueConstraint(name = "uk_intent_task_turn",
                columnNames = {"ws_tenant_name", "owner_sub", "front_door_azp", "turn_id"}),
        indexes = {
                @Index(name = "idx_intent_task_expires_at", columnList = "expires_at"),
                // Build order step 19: a tenant's requests over a time window, for the Request reader card.
                @Index(name = "idx_intent_task_tenant_created", columnList = "ws_tenant_name, created_at"),
                // Build order step 72: a conversation's requests, to end the earlier ones when a newer message comes.
                @Index(name = "idx_intent_task_conversation",
                        columnList = "ws_tenant_name, owner_sub, front_door_azp, conversation_id, created_at")})
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class IntentTaskEntity {

    @Id
    private UUID id;

    @Version
    private Long version;

    @Column(name = "ws_tenant_name", nullable = false)
    private String wsTenantName;

    /** The person's id at their sign-in provider. */
    @Column(name = "owner_sub", nullable = false, length = 256)
    private String ownerSub;

    @Column(name = "owner_idp", nullable = false, length = 512)
    private String ownerIdp;

    /** The front door the words came through (the console's client id). */
    @Column(name = "front_door_azp", nullable = false, length = 128)
    private String frontDoorAzp;

    @Column(name = "owner_email", length = 320)
    private String ownerEmail;

    /** For display only. */
    @Column(name = "owner_username", length = 256)
    private String ownerUsername;

    @Column(name = "turn_id", nullable = false, length = 64)
    private String turnId;

    /** The person's exact words, encrypted. */
    @Column(name = "words_enc", nullable = false, columnDefinition = "text")
    private String wordsEnc;

    /**
     * The key the task was sealed with (build order step 55): its words, and the identity of every call in it for the
     * task's whole life. Empty for a task from before keys had ids, which only the old key opens.
     */
    @Column(name = "key_id", length = 40)
    private String keyId;

    @Column(name = "words_s256", nullable = false, length = 43)
    private String wordsS256;

    /** The exact fingerprinted bytes of the task (UTF-8 JSON, canonical form). */
    @Column(name = "task_json", nullable = false, columnDefinition = "text")
    private String taskJson;

    @Column(name = "task_s256", nullable = false, length = 43)
    private String taskS256;

    /** Copy of the hashed creation time, UTC. */
    @Column(name = "created_at", nullable = false)
    private LocalDateTime createdAt;

    /** Copy of the hashed expiry, UTC; for housekeeping only. */
    @Column(name = "expires_at", nullable = false)
    private LocalDateTime expiresAt;

    /** ACTIVE, STOPPED or REVOKED. */
    @Builder.Default
    @Column(name = "status", nullable = false, length = 16)
    private String status = "ACTIVE";

    @Column(name = "status_reason", length = 256)
    private String statusReason;

    @Column(name = "status_changed_at")
    private LocalDateTime statusChangedAt;

    /**
     * Build order step 57: a keyed check over the task's id, fingerprint, status, status reason and when it changed,
     * written with every status, so a status changed outside the gateway shows at the task's next use.
     */
    @Column(name = "status_seal", length = 43)
    private String statusSeal;

    /** The data key whose purpose key made {@link #statusSeal} (build order step 55). */
    @Column(name = "status_key_id", length = 40)
    private String statusKeyId;

    /*
     * Build order step 70: the end of the request's chain of the person's answers about values to add (see
     * GrantChain): how many answers it holds, the last link, and a keyed check over both with the request's key. Set
     * when the request is made (no answers yet) and moved with every answer, under the request's row lock; never by a
     * save of the row.
     */

    @Column(name = "grants_count", updatable = false)
    private Integer grantsCount;

    @Column(name = "grants_head", length = 43, updatable = false)
    private String grantsHead;

    @Column(name = "grants_seal", length = 43, updatable = false)
    private String grantsSeal;

    /** The trace id the task was created under, for linking screens only; never a key. */
    @Column(name = "trace_id_hint", length = 128)
    private String traceIdHint;

    /**
     * Build order step 72: the conversation the request belongs to, a lookup copy of the one sealed inside it (the
     * sealed one decides), or null when its door sent none.
     */
    @Column(name = "conversation_id", length = 128)
    private String conversationId;

    /**
     * Captured by a Watch only step (M0b): the person's screens answer as Off does (no request) until an On step uses
     * the task, which clears it. Carries a default, so the column can be added to a table that has rows.
     */
    @Builder.Default
    @Column(name = "watch_only", nullable = false, columnDefinition = "boolean default false not null")
    private boolean watchOnly = false;

    /** How long the front door's capture of the person's words took, in milliseconds (M0b, for the run reports). */
    @Column(name = "capture_ms")
    private Integer captureMs;

    /** The state of the step that captured the task: OFF, WATCH or ON (M0b, for the run reports). */
    @Column(name = "capture_mode", length = 8)
    private String captureMode;
}
