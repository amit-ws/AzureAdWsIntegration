package com.ws.wsAgenticSecurityGateway.intent.repository;

import com.ws.wsAgenticSecurityGateway.intent.entity.IntentHoldEntity;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/**
 * Holds (intent-authZ MVP, piece 8). Every status change is one guarded update that only the caller who wins can make
 * (it returns 1); leaving PENDING always frees the task's "continue?" slot. The changes that act on a person's answer
 * also require the expiry the caller verified in the sealed bytes, so an edited expiry column can't let a hold run.
 */
public interface IntentHoldRepository extends JpaRepository<IntentHoldEntity, UUID> {

    /** The hold for this call in this task, whatever its status (unique). */
    Optional<IntentHoldEntity> findByTaskIdAndCallMac(UUID taskId, String callMac);

    /** The task's waiting "continue?" question, even if past its expiry (unique while waiting: slot 1). */
    Optional<IntentHoldEntity> findByTaskIdAndBudgetSlot(UUID taskId, Integer budgetSlot);

    /** How many holds of a kind and status a task has that are not yet past their expiry. */
    long countByTaskIdAndKindAndStatusAndExpiresAtAfter(UUID taskId, String kind, String status, LocalDateTime now);

    /** How many holds of a kind a task has had in all, whatever their status. */
    long countByTaskIdAndKind(UUID taskId, String kind);

    /** The value to add with this identity in this task, whatever its status (unique; build order step 69). */
    Optional<IntentHoldEntity> findByTaskIdAndAddKey(UUID taskId, String addKey);

    /** A task's holds of one kind, oldest first (build order step 69: its values to add, at most a handful). */
    List<IntentHoldEntity> findByTaskIdAndKindOrderByCreatedAtAsc(UUID taskId, String kind);

    /** Waiting holds past their expiry, oldest first (for the sweep). */
    List<IntentHoldEntity> findTop200ByStatusAndExpiresAtLessThanEqualOrderByExpiresAtAsc(String status,
                                                                                        LocalDateTime now);

    /** A person's holds in one status that are not yet past their expiry, oldest first (for the approvals panel). */
    List<IntentHoldEntity> findByWsTenantNameAndOwnerSubAndStatusAndExpiresAtAfterOrderByCreatedAtAsc(
            String tenant, String ownerSub, String status, LocalDateTime now);

    /** A task's holds, newest first, at most 50 (piece 13: the person's own step screens). */
    List<IntentHoldEntity> findTop50ByTaskIdOrderByCreatedAtDesc(UUID taskId);

    /** Build order step 24: the cards of several of one person's tasks at once (My requests), newest first. */
    List<IntentHoldEntity> findTop1000ByWsTenantNameAndOwnerSubAndTaskIdInOrderByCreatedAtDesc(String wsTenantName,
                                                                                               String ownerSub,
                                                                                               Collection<UUID> taskIds);

    /** A person's holds whose status changed after a time, newest change first, at most 20 (piece 13: "Recent"). */
    List<IntentHoldEntity> findTop20ByWsTenantNameAndOwnerSubAndStatusChangedAtAfterOrderByStatusChangedAtDesc(
            String tenant, String ownerSub, LocalDateTime after);

    /**
     * A value to add, added by the person: PENDING to APPROVED with the answer's keyed fingerprint, only for an ADD hold
     * and only before the verified expiry (build order step 69).
     */
    @Modifying
    @Transactional
    @Query("UPDATE IntentHoldEntity h SET h.status = 'APPROVED', h.statusReason = :reason, h.statusChangedAt = :at, "
            + "h.addGrantMac = :grant, h.version = h.version + 1 "
            + "WHERE h.id = :id AND h.status = 'PENDING' AND h.kind = 'ADD' AND h.expiresAt = :exp AND h.expiresAt > :at")
    int markAdded(@Param("id") UUID id, @Param("reason") String reason, @Param("at") LocalDateTime at,
                  @Param("exp") LocalDateTime exp, @Param("grant") String grant);

    /**
     * The waiting call of a value that was added: APPROVED to EXECUTING, only for an ADD hold that carries a call and
     * only before the verified expiry (build order step 69): the one run of that call.
     */
    @Modifying
    @Transactional
    @Query("UPDATE IntentHoldEntity h SET h.status = 'EXECUTING', h.statusReason = :reason, h.statusChangedAt = :at, "
            + "h.version = h.version + 1 "
            + "WHERE h.id = :id AND h.status = 'APPROVED' AND h.kind = 'ADD' AND h.argsEnc IS NOT NULL "
            + "AND h.expiresAt = :exp AND h.expiresAt > :at")
    int markAddedRunning(@Param("id") UUID id, @Param("reason") String reason, @Param("at") LocalDateTime at,
                         @Param("exp") LocalDateTime exp);

    /**
     * Build order step 114: a request's plan, confirmed by the person: PENDING to APPROVED with what they filled in,
     * encrypted, and the keyed fingerprint of their answer, only for a PLAN hold and only before the verified expiry.
     */
    @Modifying
    @Transactional
    @Query("UPDATE IntentHoldEntity h SET h.status = 'APPROVED', h.statusReason = :reason, h.statusChangedAt = :at, "
            + "h.addGrantMac = :grant, h.planAnswerEnc = :answer, h.version = h.version + 1 "
            + "WHERE h.id = :id AND h.status = 'PENDING' AND h.kind = 'PLAN' AND h.expiresAt = :exp "
            + "AND h.expiresAt > :at")
    int markPlanConfirmed(@Param("id") UUID id, @Param("reason") String reason, @Param("at") LocalDateTime at,
                          @Param("exp") LocalDateTime exp, @Param("grant") String grant,
                          @Param("answer") String answer);

    /** Build order step 114: the request went on with its confirmed plan: APPROVED to DONE, once, only for a PLAN hold. */
    @Modifying
    @Transactional
    @Query("UPDATE IntentHoldEntity h SET h.status = 'DONE', h.statusReason = :reason, h.statusChangedAt = :at, "
            + "h.version = h.version + 1 WHERE h.id = :id AND h.status = 'APPROVED' AND h.kind = 'PLAN'")
    int markPlanGoing(@Param("id") UUID id, @Param("reason") String reason, @Param("at") LocalDateTime at);

    /**
     * PENDING to EXECUTING, only before the verified expiry: the one approval that may run it (piece 9). Never a value
     * to add, which is added first (build order step 69), nor a plan, which runs nothing itself (build order step 114).
     */
    @Modifying
    @Transactional
    @Query("UPDATE IntentHoldEntity h SET h.status = 'EXECUTING', h.statusReason = :reason, h.statusChangedAt = :at, "
            + "h.budgetSlot = NULL, h.version = h.version + 1 "
            + "WHERE h.id = :id AND h.status = 'PENDING' AND h.kind NOT IN ('ADD', 'PLAN') AND h.expiresAt = :exp "
            + "AND h.expiresAt > :at")
    int markExecuting(@Param("id") UUID id, @Param("reason") String reason, @Param("at") LocalDateTime at,
                      @Param("exp") LocalDateTime exp);

    /** EXECUTING to DONE, FAILED or OUTCOME_UNKNOWN (piece 9). */
    @Modifying
    @Transactional
    @Query("UPDATE IntentHoldEntity h SET h.status = :status, h.statusReason = :reason, h.statusChangedAt = :at, "
            + "h.version = h.version + 1 WHERE h.id = :id AND h.status = 'EXECUTING'")
    int markFinished(@Param("id") UUID id, @Param("status") String status, @Param("reason") String reason,
                     @Param("at") LocalDateTime at);

    /**
     * Build order step 89: the one change or send work the person approved on a card may cause, made by a step its run
     * caused: only once, and only for a card whose run was claimed (running, or finished however it went). 1 for the
     * one step that makes it.
     */
    @Modifying
    @Transactional
    @Query("UPDATE IntentHoldEntity h SET h.cardValuesUsedAt = :at, h.version = h.version + 1 "
            + "WHERE h.id = :id AND h.cardValuesUsedAt IS NULL "
            + "AND h.status IN ('EXECUTING', 'DONE', 'FAILED', 'OUTCOME_UNKNOWN')")
    int markCardValuesUsed(@Param("id") UUID id, @Param("at") LocalDateTime at);

    /** PENDING to REJECTED or CANCELLED by the person, only before the verified expiry (piece 9). */
    @Modifying
    @Transactional
    @Query("UPDATE IntentHoldEntity h SET h.status = :status, h.statusReason = :reason, h.statusChangedAt = :at, "
            + "h.budgetSlot = NULL, h.version = h.version + 1 "
            + "WHERE h.id = :id AND h.status = 'PENDING' AND h.expiresAt = :exp AND h.expiresAt > :at")
    int markClosed(@Param("id") UUID id, @Param("status") String status, @Param("reason") String reason,
                   @Param("at") LocalDateTime at, @Param("exp") LocalDateTime exp);

    /**
     * Continue on a "continue?" question that carries no call: PENDING to DONE, only for such a question and only
     * before the verified expiry (piece 9). A held call never becomes DONE without running.
     */
    @Modifying
    @Transactional
    @Query("UPDATE IntentHoldEntity h SET h.status = 'DONE', h.statusReason = :reason, h.statusChangedAt = :at, "
            + "h.budgetSlot = NULL, h.version = h.version + 1 "
            + "WHERE h.id = :id AND h.status = 'PENDING' AND h.kind = 'BUDGET' AND h.callMac IS NULL "
            + "AND h.expiresAt = :exp AND h.expiresAt > :at")
    int markContinued(@Param("id") UUID id, @Param("reason") String reason, @Param("at") LocalDateTime at,
                      @Param("exp") LocalDateTime exp);

    /** PENDING to EXPIRED, only once actually past its expiry. */
    @Modifying
    @Transactional
    @Query("UPDATE IntentHoldEntity h SET h.status = 'EXPIRED', h.statusReason = :reason, h.statusChangedAt = :at, "
            + "h.budgetSlot = NULL, h.version = h.version + 1 "
            + "WHERE h.id = :id AND h.status = 'PENDING' AND h.expiresAt <= :at")
    int markExpired(@Param("id") UUID id, @Param("reason") String reason, @Param("at") LocalDateTime at);

    /**
     * One waiting hold to CANCELLED because it was withdrawn (M0b), only while it is still waiting and not yet past its
     * expiry. {@code code} names why (for example {@code intent-off}); the person's screens pick their words by it.
     */
    @Modifying
    @Transactional
    @Query("UPDATE IntentHoldEntity h SET h.status = 'CANCELLED', h.statusReason = :code, h.statusChangedAt = :at, "
            + "h.budgetSlot = NULL, h.version = h.version + 1 "
            + "WHERE h.id = :id AND h.status = 'PENDING' AND h.expiresAt > :at")
    int markWithdrawn(@Param("id") UUID id, @Param("code") String code, @Param("at") LocalDateTime at);

    /** Every waiting hold of a task to CANCELLED (the request was stopped). Returns how many. */
    @Modifying
    @Transactional
    @Query("UPDATE IntentHoldEntity h SET h.status = 'CANCELLED', h.statusReason = :reason, h.statusChangedAt = :at, "
            + "h.budgetSlot = NULL, h.version = h.version + 1 WHERE h.taskId = :taskId AND h.status = 'PENDING'")
    int markCancelledForTask(@Param("taskId") UUID taskId, @Param("reason") String reason,
                             @Param("at") LocalDateTime at);

    /**
     * Build order step 72: every waiting open-ended hold of a task (a "continue?" question, a value to add, a plan) to
     * CANCELLED, because the person's newer message ended the task; its exact-action holds keep waiting. Returns how
     * many.
     */
    @Modifying
    @Transactional
    @Query("UPDATE IntentHoldEntity h SET h.status = 'CANCELLED', h.statusReason = :reason, h.statusChangedAt = :at, "
            + "h.budgetSlot = NULL, h.version = h.version + 1 WHERE h.taskId = :taskId AND h.status = 'PENDING' "
            + "AND h.kind <> 'CALL'")
    int markOpenEndedCancelledForTask(@Param("taskId") UUID taskId, @Param("reason") String reason,
                                      @Param("at") LocalDateTime at);

    /**
     * Holds that were running when the gateway stopped: whether they ran is unknown. Only runs that started before
     * this boot ({@code bootedAt}), so a run started since then is never touched. Returns how many.
     */
    @Modifying
    @Transactional
    @Query("UPDATE IntentHoldEntity h SET h.status = 'OUTCOME_UNKNOWN', h.statusReason = :reason, "
            + "h.statusChangedAt = :at, h.version = h.version + 1 "
            + "WHERE h.status = 'EXECUTING' AND h.statusChangedAt < :bootedAt")
    int markUnknownAfterRestart(@Param("reason") String reason, @Param("at") LocalDateTime at,
                                @Param("bootedAt") LocalDateTime bootedAt);

    /** How many of the three unique keys exist (3 when the table was created correctly). */
    /** The ids of a task's holds, read without the rows themselves (so the asking request keeps no copy of them). */
    @Query("select h.id from IntentHoldEntity h where h.taskId = :taskId")
    List<UUID> findIdsByTaskId(@Param("taskId") UUID taskId);

    @Query(value = "select count(*) from pg_constraint where conname in ('uk_intent_hold_call','uk_intent_hold_budget',"
            + "'uk_intent_hold_add') and conrelid = to_regclass('ws_agentic_security.intent_hold')", nativeQuery = true)
    long countHoldConstraints();

    // ── The admin's view of the tenant's cards (plan step 12) ───────────────────────────────────────────────────

    /** The tenant's waiting holds not yet past their expiry, soonest to expire first, at most 200. */
    List<IntentHoldEntity> findTop200ByWsTenantNameAndStatusAndExpiresAtAfterOrderByExpiresAtAsc(
            String wsTenantName, String status, LocalDateTime now);

    /** How many of the tenant's holds wait and are not yet past their expiry. */
    long countByWsTenantNameAndStatusAndExpiresAtAfter(String wsTenantName, String status, LocalDateTime now);

    /** The tenant's holds whose status changed after a time, newest change first, at most 50. */
    List<IntentHoldEntity> findTop50ByWsTenantNameAndStatusChangedAtAfterOrderByStatusChangedAtDesc(
            String wsTenantName, LocalDateTime since);

    /** How many of a tenant's cards changed status since {@code since}: the true size of the capped list above. */
    long countByWsTenantNameAndStatusChangedAtAfter(String wsTenantName, LocalDateTime since);

    /**
     * How many of the tenant's cards ended expired, declined or withdrawn since a time, per status and per 15-minute
     * slot of UTC time (seconds since 1970 over 900; the stored times are UTC). Every time zone's offset is a whole
     * number of 15 minutes, so the slots add up to whole days in any zone; the zone is applied by the caller, never
     * here (the database reads an offset written like "+05:30" with the opposite sign).
     */
    @Query(value = "SELECT CAST(floor(extract(epoch FROM h.status_changed_at) / 900) AS bigint) AS slot, "
            + "h.status AS status, count(*) AS n FROM ws_agentic_security.intent_hold h "
            + "WHERE h.ws_tenant_name = :tenant AND h.status IN ('EXPIRED', 'REJECTED', 'CANCELLED') "
            + "AND h.status_changed_at >= :since GROUP BY 1, 2", nativeQuery = true)
    List<Object[]> endedPerSlot(@Param("tenant") String tenant, @Param("since") LocalDateTime since);

    /** The same cards per tool and status since a time. */
    @Query(value = "SELECT h.public_name AS tool, h.status AS status, count(*) AS n "
            + "FROM ws_agentic_security.intent_hold h "
            + "WHERE h.ws_tenant_name = :tenant AND h.status IN ('EXPIRED', 'REJECTED', 'CANCELLED') "
            + "AND h.status_changed_at >= :since GROUP BY 1, 2", nativeQuery = true)
    List<Object[]> endedPerTool(@Param("tenant") String tenant, @Param("since") LocalDateTime since);
}
