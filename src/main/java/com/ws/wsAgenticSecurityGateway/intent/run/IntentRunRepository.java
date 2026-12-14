package com.ws.wsAgenticSecurityGateway.intent.run;

import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.LocalDateTime;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** Runs (M0b). Every lookup names the tenant, so a run is never read across tenants. */
public interface IntentRunRepository extends JpaRepository<IntentRunEntity, UUID> {

    /** A new run, unless one with the same key exists (a parallel step of the same request made it first). */
    @Modifying
    @Query(value = "insert into ws_agentic_security.intent_run (id, ws_tenant_name, origin, owner_sub, owner_username, "
            + "front_door_azp, turn_id, started_at, last_activity_at, mode_at_start) values (:id, :tenant, :origin, "
            + ":sub, :username, :azp, :turnId, :at, :at, :mode) on conflict on constraint uk_intent_run_turn do nothing",
            nativeQuery = true)
    int insertIfAbsent(@Param("id") UUID id, @Param("tenant") String tenant, @Param("origin") String origin,
                       @Param("sub") String sub, @Param("username") String username, @Param("azp") String azp,
                       @Param("turnId") String turnId, @Param("at") LocalDateTime at, @Param("mode") String mode);

    Optional<IntentRunEntity> findByWsTenantNameAndOwnerSubAndFrontDoorAzpAndTurnId(String wsTenantName,
                                                                                    String ownerSub,
                                                                                    String frontDoorAzp,
                                                                                    String turnId);

    Optional<IntentRunEntity> findByIdAndWsTenantName(UUID id, String wsTenantName);

    /** The run, locked until the transaction ends: the Off mark and a task's link take this same lock. */
    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query("select r from IntentRunEntity r where r.id = :id and r.wsTenantName = :tenant")
    Optional<IntentRunEntity> lockForUpdate(@Param("id") UUID id, @Param("tenant") String tenant);

    /** Moves the activity time forward (never back). 1 whenever the run exists in this tenant. */
    @Modifying
    @Query(value = "update ws_agentic_security.intent_run set last_activity_at = greatest(last_activity_at, :at) "
            + "where id = :id and ws_tenant_name = :tenant", nativeQuery = true)
    int touch(@Param("id") UUID id, @Param("tenant") String tenant, @Param("at") LocalDateTime at);

    /** The run a task belongs to. */
    @Query("select r.id from IntentRunEntity r where r.wsTenantName = :tenant and r.taskId = :taskId")
    Optional<UUID> findIdByTask(@Param("tenant") String tenant, @Param("taskId") UUID taskId);

    /** Build order step 19: why the run's console message got no request. The first note stays. 1 when written. */
    @Modifying
    @Query(value = "update ws_agentic_security.intent_run set no_task_cause = :cause, no_task_mode = :mode, "
            + "no_task_at = :at where id = :id and ws_tenant_name = :tenant and no_task_cause is null",
            nativeQuery = true)
    int noteNoTask(@Param("id") UUID id, @Param("tenant") String tenant, @Param("cause") String cause,
                   @Param("mode") String mode, @Param("at") LocalDateTime at);

    /** Build order step 19: how many of a tenant's runs started since then got no request for this reason. */
    @Query(value = "select count(*) from ws_agentic_security.intent_run where ws_tenant_name = :tenant "
            + "and started_at >= :from and no_task_cause = :cause", nativeQuery = true)
    long countNoTask(@Param("tenant") String tenant, @Param("from") LocalDateTime from, @Param("cause") String cause);

    /** How many of the two unique keys exist (2 when the table was created correctly). */
    @Query(value = "select count(*) from pg_constraint where conname in ('uk_intent_run_turn','uk_intent_run_task') "
            + "and conrelid = to_regclass('ws_agentic_security.intent_run')", nativeQuery = true)
    long countRunConstraints();

    /**
     * Intent engine M0b step 10: one page of a tenant's runs, newest first, started in [from, to), optionally through
     * one front door, strictly before the cursor (started time, then id). Keyset paging on the tenant's started index.
     */
    @Query(value = "SELECT * FROM ws_agentic_security.intent_run WHERE ws_tenant_name = :tenant "
            + "AND started_at >= :from AND started_at < :to "
            + "AND (CAST(:door AS varchar) IS NULL OR front_door_azp = CAST(:door AS varchar)) "
            + "AND (started_at, id) < (:beforeAt, :beforeId) "
            + "ORDER BY started_at DESC, id DESC LIMIT :limit", nativeQuery = true)
    List<IntentRunEntity> findPage(@Param("tenant") String tenant, @Param("from") LocalDateTime from,
                                   @Param("to") LocalDateTime to, @Param("door") String door,
                                   @Param("beforeAt") LocalDateTime beforeAt, @Param("beforeId") UUID beforeId,
                                   @Param("limit") int limit);

    /**
     * Build order step 24: one page of one person's own runs through one front door, newest first, started in
     * [from, to), strictly before the cursor (started time, then id). Keyset paging on the person's started index; the
     * tenant, the person and the door are always named, so nobody else's run is ever read.
     */
    @Query(value = "SELECT * FROM ws_agentic_security.intent_run WHERE ws_tenant_name = :tenant "
            + "AND owner_sub = :sub AND front_door_azp = :azp "
            + "AND started_at >= :from AND started_at < :to "
            + "AND (started_at, id) < (:beforeAt, :beforeId) "
            + "ORDER BY started_at DESC, id DESC LIMIT :limit", nativeQuery = true)
    List<IntentRunEntity> findPersonPage(@Param("tenant") String tenant, @Param("sub") String sub,
                                         @Param("azp") String azp, @Param("from") LocalDateTime from,
                                         @Param("to") LocalDateTime to, @Param("beforeAt") LocalDateTime beforeAt,
                                         @Param("beforeId") UUID beforeId, @Param("limit") int limit);
}
