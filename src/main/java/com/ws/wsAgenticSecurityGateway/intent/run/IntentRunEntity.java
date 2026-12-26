package com.ws.wsAgenticSecurityGateway.intent.run;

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
 * One run (M0b): one person's request from start to end. A console message is one run, keyed like its task (tenant,
 * person, client, turn), so a run has at most one task. A call that isn't part of a console message gets a run of its
 * own, keyed by its trace. Downstream steps join their run through the run id the gateway seals into every token it
 * issues.
 *
 * <p>The row also keeps whether the run took a step while task checks were off ({@link #offSeenAt}): such a request
 * can't go on once the checks are back on. Rows are written with native statements and changed only under a row lock
 * (except the activity time, which only moves forward). Kinds and states are plain strings. Times are UTC. Table
 * auto-created by Hibernate {@code ddl-auto: update}; its two unique keys are checked at startup.
 */
@Entity
@Table(name = "intent_run", schema = "ws_agentic_security",
        uniqueConstraints = {
                @UniqueConstraint(name = "uk_intent_run_turn",
                        columnNames = {"ws_tenant_name", "owner_sub", "front_door_azp", "turn_id"}),
                @UniqueConstraint(name = "uk_intent_run_task", columnNames = {"task_id"})},
        indexes = {
                @Index(name = "idx_intent_run_tenant_started", columnList = "ws_tenant_name, started_at, id"),
                // Build order step 24: one person's own runs over a window, newest first (My requests).
                @Index(name = "idx_intent_run_owner_started",
                        columnList = "ws_tenant_name, owner_sub, started_at, id"),
                // Build order step 72: one conversation's runs.
                @Index(name = "idx_intent_run_conversation", columnList = "ws_tenant_name, conversation_id"),
                // Build order step 115: the runs that went on with one request.
                @Index(name = "idx_intent_run_finish_task", columnList = "ws_tenant_name, finish_task_id")})
@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder
public class IntentRunEntity {

    @Id
    private UUID id;

    @Column(name = "ws_tenant_name", nullable = false)
    private String wsTenantName;

    /** CONSOLE or GATEWAY (a carried step never makes a row). */
    @Column(name = "origin", nullable = false, length = 10)
    private String origin;

    /** The caller's subject; empty when the call had none. */
    @Column(name = "owner_sub", nullable = false, length = 256)
    private String ownerSub;

    /** The caller's user name, for reports only. */
    @Column(name = "owner_username", length = 256)
    private String ownerUsername;

    /** The caller's client ({@code azp}); empty when the call had none. */
    @Column(name = "front_door_azp", nullable = false, length = 128)
    private String frontDoorAzp;

    /** The console's turn id, or a key made from the trace for a run the gateway started. */
    @Column(name = "turn_id", nullable = false, length = 128)
    private String turnId;

    @Column(name = "started_at", nullable = false)
    private LocalDateTime startedAt;

    /** Moved forward at most every 30 seconds. */
    @Column(name = "last_activity_at", nullable = false)
    private LocalDateTime lastActivityAt;

    /** OFF, WATCH or ON: the state of the run's first step. */
    @Column(name = "mode_at_start", nullable = false, length = 8)
    private String modeAtStart;

    /** Set once, at the run's first step while task checks were off. */
    @Column(name = "off_seen_at")
    private LocalDateTime offSeenAt;

    /** The run's task, set once. */
    @Column(name = "task_id")
    private UUID taskId;

    /**
     * Build order step 71: the earlier request this run's turn finishes ("Finish the answer"), set once. A run that
     * finishes a request has no request of its own ({@link #taskId} stays null), so a request still has one run of its
     * own; its steps use the request it finishes, with their repeats counted per run.
     */
    @Column(name = "finish_task_id")
    private UUID finishTaskId;

    /** Build order step 71: the run of the turn this run finishes, set with {@link #finishTaskId}. */
    @Column(name = "finishes_run_id")
    private UUID finishesRunId;

    /**
     * Build order step 19: why the run's console message got no request ({@code too-many-messages},
     * {@code checks-off} or {@code not-saved}, see ReaderCauses), set once by the first step that found it. Null when
     * the message got a request, or nothing kept it from getting one.
     */
    @Column(name = "no_task_cause", length = 24)
    private String noTaskCause;

    /** The state of the step that set {@link #noTaskCause}: WATCH or ON. The person's screens show only On's. */
    @Column(name = "no_task_mode", length = 8)
    private String noTaskMode;

    /** When {@link #noTaskCause} was set. */
    @Column(name = "no_task_at")
    private LocalDateTime noTaskAt;

    /**
     * Build order step 72: the console's conversation (chat) the run's turn belongs to, as the door sent it, for
     * grouping a conversation's runs; null when it sent none. A request's own conversation is the one sealed in it.
     */
    @Column(name = "conversation_id", length = 128)
    private String conversationId;
}
