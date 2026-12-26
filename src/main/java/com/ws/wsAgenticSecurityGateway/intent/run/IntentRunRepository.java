package com.ws.wsAgenticSecurityGateway.intent.run;

import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.LocalDateTime;
import java.util.Collection;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

/** Runs (M0b). Every lookup names the tenant, so a run is never read across tenants. */
public interface IntentRunRepository extends JpaRepository<IntentRunEntity, UUID> {

    /** A new run, unless one with the same key exists (a parallel step of the same request made it first). */
    @Modifying
    @Query(value = "insert into ws_agentic_security.intent_run (id, ws_tenant_name, origin, owner_sub, owner_username, "
            + "front_door_azp, turn_id, started_at, last_activity_at, mode_at_start, conversation_id) values (:id, "
            + ":tenant, :origin, :sub, :username, :azp, :turnId, :at, :at, :mode, :conversation) "
            + "on conflict on constraint uk_intent_run_turn do nothing",
            nativeQuery = true)
    int insertIfAbsent(@Param("id") UUID id, @Param("tenant") String tenant, @Param("origin") String origin,
                       @Param("sub") String sub, @Param("username") String username, @Param("azp") String azp,
                       @Param("turnId") String turnId, @Param("at") LocalDateTime at, @Param("mode") String mode,
                       @Param("conversation") String conversation);

    Optional<IntentRunEntity> findByWsTenantNameAndOwnerSubAndFrontDoorAzpAndTurnId(String wsTenantName,
                                                                                    String ownerSub,
                                                                                    String frontDoorAzp,
                                                                                    String turnId);

    Optional<IntentRunEntity> findByIdAndWsTenantName(UUID id, String wsTenantName);

    /**
     * Build order step 72: a tenant's runs in one conversation, newest first, by the conversation index; the tenant is
     * always named, so another tenant's run is never read.
     */
    List<IntentRunEntity> findByWsTenantNameAndConversationIdOrderByStartedAtDescIdDesc(
            String wsTenantName, String conversationId, org.springframework.data.domain.Pageable page);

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

    /** Build order step 71: the runs that finished this run's request, oldest first (a few at most). */
    @Query("select r from IntentRunEntity r where r.wsTenantName = :tenant and r.finishesRunId = :runId "
            + "order by r.startedAt asc, r.id asc")
    List<IntentRunEntity> findFinishing(@Param("tenant") String tenant, @Param("runId") UUID runId);

    /**
     * Build order step 115: when the last run that went on with this request started, any run but {@code except}; null
     * when none did.
     */
    @Query("select max(r.startedAt) from IntentRunEntity r where r.wsTenantName = :tenant "
            + "and r.finishTaskId = :taskId and r.id <> :except")
    LocalDateTime lastGoneOnWith(@Param("tenant") String tenant, @Param("taskId") UUID taskId,
                                 @Param("except") UUID except);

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
     * The runs ("r") the run list's range and filters pick, as {@link #findPage} says: shared with the counts of the
     * cards people were asked over that same list (build order step 115), so both always mean the same runs.
     */
    String LISTED = "WHERE r.ws_tenant_name = :tenant "
            + "AND r.started_at >= :from AND r.started_at < :to "
            + "AND (CAST(:door AS varchar) IS NULL OR r.front_door_azp = CAST(:door AS varchar)) "
            + "AND (CAST(:person AS varchar) IS NULL OR r.owner_sub = CAST(:person AS varchar) "
            + "OR lower(r.owner_username) = lower(CAST(:person AS varchar))) "
            + "AND (CAST(:state AS varchar) IS NULL OR upper(r.mode_at_start) = CAST(:state AS varchar)) "
            + "AND (CAST(:agent AS varchar) IS NULL OR EXISTS (SELECT 1 FROM ws_agentic_security.gateway_audit_log g WHERE g.ws_tenant_name = :tenant AND g.run_id = r.id "
            + "AND (lower(g.agent_name) = lower(CAST(:agent AS varchar)) OR left(lower(g.agent_name), "
            + "length(CAST(:agent AS varchar)) + 2) = lower(CAST(:agent AS varchar)) || ' v'))) "
            + "AND (CAST(:tool AS varchar) IS NULL OR EXISTS (SELECT 1 FROM ws_agentic_security.gateway_audit_log g WHERE g.ws_tenant_name = :tenant AND g.run_id = r.id "
            + "AND lower(g.capability_name) = lower(CAST(:tool AS varchar)))) "
            + "AND (CAST(:outcome AS varchar) IS NULL "
            + "OR (CAST(:outcome AS varchar) = 'stopped' AND EXISTS (SELECT 1 FROM ws_agentic_security.gateway_audit_log g WHERE g.ws_tenant_name = :tenant AND g.run_id = r.id "
            + "AND ((g.event_type = 'PDP_DECISION_RENDERED' AND g.pdp_decision = 'DENY') "
            + "OR g.event_type = 'INTENT_TASK_STOPPED'))) "
            + "OR (CAST(:outcome AS varchar) = 'asked' AND EXISTS (SELECT 1 FROM ws_agentic_security.gateway_audit_log g WHERE g.ws_tenant_name = :tenant AND g.run_id = r.id "
            + "AND g.event_type = 'PDP_DECISION_RENDERED' AND g.pdp_decision = 'REQUIRE_APPROVAL' "
            + "AND COALESCE(g.request_id, '') NOT LIKE 'hold:%')) "
            + "OR (CAST(:outcome AS varchar) = 'watch' AND EXISTS (SELECT 1 FROM ws_agentic_security.gateway_audit_log g WHERE g.ws_tenant_name = :tenant AND g.run_id = r.id "
            + "AND g.event_type = 'PDP_DECISION_RENDERED' AND g.would_decision IN ('DENY', 'REQUIRE_APPROVAL'))) "
            + "OR (CAST(:outcome AS varchar) = 'waiting' AND EXISTS (SELECT 1 FROM ws_agentic_security.intent_hold h "
            + "WHERE h.ws_tenant_name = :tenant AND h.status = 'PENDING' AND h.expires_at > :now "
            + "AND h.correlation_id IN (SELECT g.correlation_id FROM ws_agentic_security.gateway_audit_log g WHERE g.ws_tenant_name = :tenant AND g.run_id = r.id))) "
            + "OR (CAST(:outcome AS varchar) = 'unread' AND NOT EXISTS (SELECT 1 FROM ws_agentic_security.gateway_audit_log g WHERE g.ws_tenant_name = :tenant AND g.run_id = r.id "
            + "AND g.event_type = 'INTENT_RUN_REPORT_VIEWED'))) "
            + "AND (CAST(:conversation AS varchar) IS NULL OR r.conversation_id = CAST(:conversation AS varchar)) ";

    /**
     * Intent engine M0b step 10: one page of a tenant's runs, newest first, started in [from, to), strictly before the
     * cursor (started time, then id). Keyset paging on the tenant's started index. Build order step 22: narrowed, when
     * given, to a front door; a person (sign-in subject, or user name ignoring case); the state at the start; an
     * agent that took a step (its name, alone or followed by the version the records add); a tool or skill the run
     * called (ignoring case); and an outcome: {@code stopped} (a step refused, or the request stopped),
     * {@code asked} (the person asked; an approved card's own run isn't a new ask), {@code waiting} (a question for
     * the person still open at {@code now}, found by its step), {@code watch} (Watch only would have stopped or
     * asked) or {@code unread} (no admin opened its report). Every look at a run's records goes through the run index
     * of the records, in the tenant only.
     */
    @Query(value = "SELECT r.* FROM ws_agentic_security.intent_run r " + LISTED
            + "AND (r.started_at, r.id) < (:beforeAt, :beforeId) "
            + "ORDER BY r.started_at DESC, r.id DESC LIMIT :limit", nativeQuery = true)
    List<IntentRunEntity> findPage(@Param("tenant") String tenant, @Param("from") LocalDateTime from,
                                   @Param("to") LocalDateTime to, @Param("door") String door,
                                   @Param("person") String person, @Param("state") String state,
                                   @Param("agent") String agent, @Param("tool") String tool,
                                   @Param("outcome") String outcome, @Param("conversation") String conversation,
                                   @Param("now") LocalDateTime now,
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

    /**
     * Build order step 44: as {@link #findPersonPage}, through any of these doors (the doors whose requests the
     * person's app shows). The tenant, the person and the doors are always named.
     */
    @Query(value = "SELECT * FROM ws_agentic_security.intent_run WHERE ws_tenant_name = :tenant "
            + "AND owner_sub = :sub AND front_door_azp IN (:azps) "
            + "AND started_at >= :from AND started_at < :to "
            + "AND (started_at, id) < (:beforeAt, :beforeId) "
            + "ORDER BY started_at DESC, id DESC LIMIT :limit", nativeQuery = true)
    List<IntentRunEntity> findPersonPageAtDoors(@Param("tenant") String tenant, @Param("sub") String sub,
                                                @Param("azps") Collection<String> azps,
                                                @Param("from") LocalDateTime from, @Param("to") LocalDateTime to,
                                                @Param("beforeAt") LocalDateTime beforeAt,
                                                @Param("beforeId") UUID beforeId, @Param("limit") int limit);

    /**
     * Build order step 44: the app ids (front doors) of the tenant's runs started since a time, with how many each, for
     * the Doors list's "apps seen that aren't doors". At most {@code limit}, the busiest first.
     */
    @Query(value = "SELECT front_door_azp, count(*) FROM ws_agentic_security.intent_run WHERE ws_tenant_name = :tenant "
            + "AND started_at >= :from GROUP BY front_door_azp ORDER BY count(*) DESC, front_door_azp LIMIT :limit",
            nativeQuery = true)
    List<Object[]> countDoorsSince(@Param("tenant") String tenant, @Param("from") LocalDateTime from,
                                   @Param("limit") int limit);
}
