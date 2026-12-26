package com.ws.wsAgenticSecurityGateway.intent.repository;

import com.ws.wsAgenticSecurityGateway.intent.entity.IntentTaskEntity;
import org.springframework.data.domain.Pageable;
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

public interface IntentTaskRepository extends JpaRepository<IntentTaskEntity, UUID> {

    /** The task for one console turn, if any (unique per tenant, person, front door and turn). */
    Optional<IntentTaskEntity> findByWsTenantNameAndOwnerSubAndFrontDoorAzpAndTurnId(
            String wsTenantName, String ownerSub, String frontDoorAzp, String turnId);

    /** Build order step 24: one person's tasks for several console turns at once (My requests reads a page this way). */
    List<IntentTaskEntity> findByWsTenantNameAndOwnerSubAndFrontDoorAzpAndTurnIdIn(
            String wsTenantName, String ownerSub, String frontDoorAzp, Collection<String> turnIds);

    /**
     * Stops an active task, with the seal of its new status (build order step 57). Returns 1 if it was active and is now
     * stopped, 0 otherwise.
     */
    @Modifying
    @Transactional
    @Query("UPDATE IntentTaskEntity t SET t.status = 'STOPPED', t.statusReason = :reason, "
            + "t.statusChangedAt = :at, t.statusSeal = :seal, t.statusKeyId = :keyId, t.version = t.version + 1 "
            + "WHERE t.id = :id AND t.status = 'ACTIVE'")
    int markStopped(@Param("id") UUID id, @Param("reason") String reason, @Param("at") LocalDateTime at,
                    @Param("seal") String seal, @Param("keyId") String keyId);

    /**
     * Build order step 72: ends an active task because a newer message in its conversation came, with the seal of its new
     * status. Returns 1 if it was active and is now ended, 0 otherwise.
     */
    @Modifying
    @Transactional
    @Query("UPDATE IntentTaskEntity t SET t.status = 'SUPERSEDED', t.statusReason = :reason, "
            + "t.statusChangedAt = :at, t.statusSeal = :seal, t.statusKeyId = :keyId, t.version = t.version + 1 "
            + "WHERE t.id = :id AND t.status = 'ACTIVE'")
    int markSuperseded(@Param("id") UUID id, @Param("reason") String reason, @Param("at") LocalDateTime at,
                       @Param("seal") String seal, @Param("keyId") String keyId);

    /**
     * Build order step 72: one person's other requests in one conversation at one door, made since {@code after},
     * newest first (the caller checks each against its sealed bytes).
     */
    @Query("SELECT t FROM IntentTaskEntity t WHERE t.wsTenantName = :tenant AND t.ownerSub = :sub "
            + "AND t.frontDoorAzp = :door AND t.conversationId = :conversation AND t.createdAt >= :after "
            + "AND t.id <> :exclude ORDER BY t.createdAt DESC, t.id DESC")
    List<IntentTaskEntity> findInConversation(@Param("tenant") String tenant, @Param("sub") String sub,
                                              @Param("door") String door, @Param("conversation") String conversation,
                                              @Param("after") LocalDateTime after, @Param("exclude") UUID exclude,
                                              Pageable page);

    /** Build order step 57: what a task's status seal is made from, read without loading the task. */
    interface StopFacts {
        String getWsTenantName();

        String getTaskS256();

        String getStatus();
    }

    @Query("SELECT t.wsTenantName AS wsTenantName, t.taskS256 AS taskS256, t.status AS status "
            + "FROM IntentTaskEntity t WHERE t.id = :id")
    Optional<StopFacts> findStopFacts(@Param("id") UUID id);

    /** Build order step 57: whether any task's status is sealed yet (once one is, every task's must be). */
    boolean existsByStatusSealIsNotNull();

    /** Build order step 70: whether any task's chain of answers has an end yet (once one has, every task's must). */
    boolean existsByGrantsSealIsNotNull();

    /** Build order step 57: seals the status of a task from before status seals. Returns 1 if it was sealed now. */
    @Modifying
    @Transactional
    @Query("UPDATE IntentTaskEntity t SET t.statusSeal = :seal, t.statusKeyId = :keyId "
            + "WHERE t.id = :id AND t.statusSeal IS NULL")
    int sealStatus(@Param("id") UUID id, @Param("seal") String seal, @Param("keyId") String keyId);

    /** An On step used a task a Watch only step captured (M0b). Returns 1 if it was marked, 0 otherwise. */
    @Modifying
    @Transactional
    @Query("UPDATE IntentTaskEntity t SET t.watchOnly = false, t.version = t.version + 1 "
            + "WHERE t.id = :id AND t.watchOnly = true")
    int markEnforced(@Param("id") UUID id);

    /** Intent engine M0b step 10: how a task's request was read, for its run's report. Never the words. */
    interface CaptureView {
        Integer getCaptureMs();

        String getCaptureMode();
    }

    /**
     * Build order step 19: how a tenant's messages since then were read, one row per outcome: {@code MODEL} (the
     * reader read it) or the fallback's recorded cause (empty when a fallback names none). Each row: outcome, how many,
     * how many have a reading time, and the median and 95th percentile of those times in milliseconds (null when none
     * has one). Requests captured in Watch only count too: the reader read them all the same. Only the reader's two
     * outcomes are counted, so a request written another way never reads as one the reader read.
     */
    @Query(value = "SELECT x.outcome, COUNT(*), COUNT(x.capture_ms), "
            + "percentile_cont(0.5) WITHIN GROUP (ORDER BY x.capture_ms), "
            + "percentile_cont(0.95) WITHIN GROUP (ORDER BY x.capture_ms) "
            + "FROM (SELECT CASE WHEN m.method = 'FALLBACK' THEN COALESCE(m.cause, '') ELSE 'MODEL' END AS outcome, "
            + "m.capture_ms "
            + "FROM (SELECT CAST(t.task_json AS jsonb) -> 'task' -> 'capture' ->> 'method' AS method, "
            + "CAST(t.task_json AS jsonb) -> 'task' -> 'capture' ->> 'fallbackCause' AS cause, t.capture_ms "
            + "FROM ws_agentic_security.intent_task t "
            + "WHERE t.ws_tenant_name = :tenant AND t.created_at >= :from) m "
            + "WHERE m.method IN ('MODEL', 'FALLBACK')) x "
            + "GROUP BY x.outcome", nativeQuery = true)
    List<Object[]> readerOutcomes(@Param("tenant") String tenant, @Param("from") LocalDateTime from);

    /** Build order step 64: whether the one-request-per-turn key exists (1 when the table was created correctly). */
    @Query(value = "select count(*) from pg_constraint where conname = 'uk_intent_task_turn' "
            + "and conrelid = to_regclass('ws_agentic_security.intent_task')", nativeQuery = true)
    long countTurnKey();

    /**
     * Build order step 64: how many stored requests' bytes don't have this mark, a LIKE pattern for the current format's
     * text (so are in another format). Text only: a row that isn't JSON is counted, not a failure.
     */
    @Query(value = "select count(*) from ws_agentic_security.intent_task t where t.task_json not like :mark",
            nativeQuery = true)
    long countNotMarked(@Param("mark") String mark);

    /** Build order step 13: a tenant's task's status and expiry, for whether an admin can still end it. */
    interface OpenView {
        String getStatus();

        LocalDateTime getExpiresAt();
    }

    @Query("SELECT t.status AS status, t.expiresAt AS expiresAt FROM IntentTaskEntity t "
            + "WHERE t.id = :id AND t.wsTenantName = :tenant")
    Optional<OpenView> findOpen(@Param("id") UUID id, @Param("tenant") String tenant);

    /** Build order step 108: how one tenant's request was read: MODEL (the reader read it), FALLBACK, or another
     *  way (empty when the request wasn't read). */
    @Query(value = "SELECT CAST(t.task_json AS jsonb) -> 'task' -> 'capture' ->> 'method' "
            + "FROM ws_agentic_security.intent_task t WHERE t.id = :id AND t.ws_tenant_name = :tenant",
            nativeQuery = true)
    Optional<String> captureMethod(@Param("id") UUID id, @Param("tenant") String tenant);

    /** Build order step 115: why one tenant's request fell back to the safe defaults (empty when it didn't). */
    @Query(value = "SELECT CAST(t.task_json AS jsonb) -> 'task' -> 'capture' ->> 'fallbackCause' "
            + "FROM ws_agentic_security.intent_task t WHERE t.id = :id AND t.ws_tenant_name = :tenant",
            nativeQuery = true)
    Optional<String> captureCause(@Param("id") UUID id, @Param("tenant") String tenant);

    /** Intent engine M0b step 10: the capture time and state of one tenant's task. */
    @Query("SELECT t.captureMs AS captureMs, t.captureMode AS captureMode FROM IntentTaskEntity t "
            + "WHERE t.id = :id AND t.wsTenantName = :tenant")
    Optional<CaptureView> findCapture(@Param("id") UUID id, @Param("tenant") String tenant);

    /**
     * Build order step 65: what a task was sealed with, for its run's report: its stored bytes (which never hold the
     * person's words), their fingerprint and the key kept beside them. The report shows only the seal.
     */
    interface SealView {
        String getTaskJson();

        String getTaskS256();

        String getKeyId();
    }

    /** Build order step 65: one tenant's task as sealed, for its run's report. */
    @Query("SELECT t.taskJson AS taskJson, t.taskS256 AS taskS256, t.keyId AS keyId FROM IntentTaskEntity t "
            + "WHERE t.id = :id AND t.wsTenantName = :tenant")
    Optional<SealView> findSeal(@Param("id") UUID id, @Param("tenant") String tenant);
}
