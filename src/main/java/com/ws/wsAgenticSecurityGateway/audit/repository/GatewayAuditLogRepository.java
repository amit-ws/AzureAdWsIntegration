package com.ws.wsAgenticSecurityGateway.audit.repository;

import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditModule;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditSeverity;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.JpaSpecificationExecutor;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;
import java.util.Collection;
import java.util.List;
import java.util.UUID;

@Repository
public interface GatewayAuditLogRepository
        extends JpaRepository<GatewayAuditLog, UUID>, JpaSpecificationExecutor<GatewayAuditLog> {

    Page<GatewayAuditLog> findByModule(AuditModule module, Pageable pageable);

    Page<GatewayAuditLog> findByEventType(AuditEventType eventType, Pageable pageable);

    Page<GatewayAuditLog> findByStatus(AuditStatus status, Pageable pageable);

    Page<GatewayAuditLog> findByServerName(String serverName, Pageable pageable);

    List<GatewayAuditLog> findByCorrelationId(String correlationId);

    /**
     * Of the given correlation ids, the distinct ones that have an event of {@code eventType} — used to flag
     * which legs on a returned audit page have an OBO receipt (a {@code STS_TOKEN_MINTED} row), so the button
     * can show on every event of that leg. The id set is already tenant-scoped by the page it came from.
     */
    @Query("SELECT DISTINCT a.correlationId FROM GatewayAuditLog a "
            + "WHERE a.eventType = :eventType AND a.correlationId IN :correlationIds")
    List<String> findCorrelationIdsWithEventType(@Param("eventType") AuditEventType eventType,
                                                 @Param("correlationIds") Collection<String> correlationIds);

    List<GatewayAuditLog> findByTraceId(String traceId);

    List<GatewayAuditLog> findBySessionId(String sessionId);

    /**
     * Distinct trace ids for one agent (matched by OAuth client id OR policy principal name — covers both
     * session and stateless rows), most-recent first, in one tenant ({@code null}: every tenant). One trace id ==
     * one "activity". Paginated because an agent accrues unbounded requests over time.
     */
    @Query("SELECT m.traceId FROM GatewayAuditLog m WHERE m.traceId IS NOT NULL "
            + "AND (m.agentClientId = :key OR m.agentName = :key) "
            + "AND (CAST(:tenant AS string) IS NULL OR m.wsTenantName = :tenant) "
            + "GROUP BY m.traceId ORDER BY MAX(m.timestamp) DESC")
    List<String> findDistinctTraceIdsByAgentKey(@Param("key") String key, @Param("tenant") String tenant,
                                                Pageable pageable);

    /** All events for a set of traces, oldest first — the rows a set of activities roll up from. */
    List<GatewayAuditLog> findByTraceIdInOrderByTimestampAsc(List<String> traceIds);

    /**
     * Identity-graph edge aggregation: {@code human → agent} ("acts-through"). Counts DISTINCT requests
     * (traces), so multiple audit events per request don't inflate the edge. Returns
     * {@code [userIdentity, humanUserId, agentName, agentClientId, requestCount]}.
     */
    @Query("SELECT m.userIdentity, m.humanUserId, m.agentName, m.agentClientId, COUNT(DISTINCT m.traceId) "
            + "FROM GatewayAuditLog m "
            + "WHERE m.agentName IS NOT NULL AND m.userIdentity IS NOT NULL AND m.traceId IS NOT NULL "
            + "AND (CAST(:tenant AS string) IS NULL OR m.wsTenantName = :tenant) "
            + "AND m.timestamp >= :since "
            + "GROUP BY m.userIdentity, m.humanUserId, m.agentName, m.agentClientId")
    List<Object[]> aggregateHumanAgentEdges(@Param("tenant") String tenant,
                                            @Param("since") LocalDateTime since);

    /**
     * Access-graph variant of {@link #aggregateHumanAgentEdges}: adds {@code nhiId} so the actor node can be
     * typed HUMAN (human-rooted) vs NHI (machine-rooted — an {@code nhi_id} is present, no human root). Row shape:
     * {@code [userIdentity, humanUserId, nhiId, agentName, agentClientId, requestCount]}.
     */
    @Query("SELECT m.userIdentity, m.humanUserId, m.nhiId, m.agentName, m.agentClientId, COUNT(DISTINCT m.traceId) "
            + "FROM GatewayAuditLog m "
            + "WHERE m.agentName IS NOT NULL AND m.userIdentity IS NOT NULL AND m.traceId IS NOT NULL "
            + "AND (CAST(:tenant AS string) IS NULL OR m.wsTenantName = :tenant) "
            + "AND m.timestamp >= :since "
            + "GROUP BY m.userIdentity, m.humanUserId, m.nhiId, m.agentName, m.agentClientId")
    List<Object[]> aggregateActorAgentEdges(@Param("tenant") String tenant,
                                            @Param("since") LocalDateTime since);

    /**
     * What a decision record says happened to its step, for the activity and graph roll-ups below. The decision
     * itself decides (the status only when the decision is missing); a step held for the person is HELD, not
     * DENIED, though its record's status reads DENIED; and the run of a step the person approved (its request
     * id starts with "hold:") is APPROVED, whatever status it was recorded with. Anything else is OTHER.
     */
    String OUTCOME = """
            CASE WHEN COALESCE(g.request_id, '') LIKE 'hold:%'
                      AND COALESCE(upper(g.pdp_decision), CASE g.status WHEN 'DENIED' THEN 'DENY' ELSE '' END)
                          IS DISTINCT FROM 'DENY' THEN 'APPROVED'
                 WHEN COALESCE(upper(g.pdp_decision), CASE g.status WHEN 'SUCCESS' THEN 'ALLOW'
                                                     WHEN 'DENIED' THEN 'DENY' END) = 'ALLOW' THEN 'ALLOWED'
                 WHEN COALESCE(upper(g.pdp_decision), CASE g.status WHEN 'DENIED' THEN 'DENY' END) = 'DENY'
                      THEN 'DENIED'
                 WHEN upper(g.pdp_decision) = 'REQUIRE_APPROVAL' THEN 'HELD'
                 ELSE 'OTHER' END""";

    /**
     * Identity and access graph edges {@code agent -> tool} ("invoked"): one row per
     * {@code [agentName, agentClientId, capabilityName, serverName, outcome, requests]}, where the outcome is
     * ALLOWED, DENIED, HELD, APPROVED or OTHER (see {@link #OUTCOME}) and requests counts distinct traces. Sourced
     * from the decision records of one tenant ({@code null}: every tenant) since {@code since}.
     */
    @Query(value = """
            SELECT x.agent_name, x.agent_client_id, x.capability_name, x.server_name, x.outcome,
                   COUNT(DISTINCT x.trace_id)
            FROM (SELECT g.agent_name, g.agent_client_id, g.capability_name, g.server_name, g.trace_id,
                         """ + OUTCOME + """
                          AS outcome
                  FROM ws_agentic_security.gateway_audit_log g
                  WHERE g.event_type = 'PDP_DECISION_RENDERED' AND g.capability_name IS NOT NULL
                    AND g.agent_name IS NOT NULL
                    AND (CAST(:tenant AS text) IS NULL OR g.ws_tenant_name = CAST(:tenant AS text))
                    AND g.timestamp >= :since) x
            GROUP BY x.agent_name, x.agent_client_id, x.capability_name, x.server_name, x.outcome
            """, nativeQuery = true)
    List<Object[]> agentToolEdgeOutcomes(@Param("tenant") String tenant, @Param("since") LocalDateTime since);

    /**
     * One agent's OUTBOUND activity (the calls it made) in one tenant ({@code null}: every tenant): one row per
     * {@code [protocolMethod, target(serverName), capability, outcome, calls, lastAt]}, the outcome as in
     * {@link #OUTCOME}. The agent is matched by its client id, its name, or its name followed by a space and more
     * (a version suffix), compared as plain text.
     */
    @Query(value = """
            SELECT x.protocol_method, x.server_name, x.capability_name, x.outcome, COUNT(*), MAX(x.timestamp)
            FROM (SELECT g.protocol_method, g.server_name, g.capability_name, g.timestamp,
                         """ + OUTCOME + """
                          AS outcome
                  FROM ws_agentic_security.gateway_audit_log g
                  WHERE g.event_type = 'PDP_DECISION_RENDERED'
                    AND (CAST(:tenant AS text) IS NULL OR g.ws_tenant_name = CAST(:tenant AS text))
                    AND g.server_name IS NOT NULL
                    AND (g.agent_client_id = :key OR g.agent_name = :key
                         OR left(g.agent_name, length(:key) + 1) = :key || ' ')) x
            GROUP BY x.protocol_method, x.server_name, x.capability_name, x.outcome
            """, nativeQuery = true)
    List<Object[]> agentOutboundOutcomes(@Param("tenant") String tenant, @Param("key") String key);

    /**
     * One agent's INBOUND activity (the calls made to it: its skills invoked) in one tenant ({@code null}: every
     * tenant): one row per
     * {@code [protocolMethod, caller(agentName), capability, outcome, calls, lastAt]}, the outcome as in
     * {@link #OUTCOME}.
     */
    @Query(value = """
            SELECT x.protocol_method, x.agent_name, x.capability_name, x.outcome, COUNT(*), MAX(x.timestamp)
            FROM (SELECT g.protocol_method, g.agent_name, g.capability_name, g.timestamp,
                         """ + OUTCOME + """
                          AS outcome
                  FROM ws_agentic_security.gateway_audit_log g
                  WHERE g.event_type = 'PDP_DECISION_RENDERED'
                    AND (CAST(:tenant AS text) IS NULL OR g.ws_tenant_name = CAST(:tenant AS text))
                    AND g.server_name = :key) x
            GROUP BY x.protocol_method, x.agent_name, x.capability_name, x.outcome
            """, nativeQuery = true)
    List<Object[]> agentInboundOutcomes(@Param("tenant") String tenant, @Param("key") String key);

    Page<GatewayAuditLog> findByTimestampBetween(LocalDateTime from, LocalDateTime to, Pageable pageable);

    Page<GatewayAuditLog> findByModuleAndTimestampBetween(
            AuditModule module, LocalDateTime from, LocalDateTime to, Pageable pageable);

    Page<GatewayAuditLog> findByModuleAndStatus(AuditModule module, AuditStatus status, Pageable pageable);

    long countByModuleAndStatus(AuditModule module, AuditStatus status);

    long countByStatus(AuditStatus status);

    long countByModule(AuditModule module);

    long countBySeverity(AuditSeverity severity);

    @Query("SELECT AVG(m.durationMs) FROM GatewayAuditLog m WHERE m.durationMs IS NOT NULL")
    Double findAverageDurationMs();

    @Query("SELECT AVG(m.durationMs) FROM GatewayAuditLog m WHERE m.durationMs IS NOT NULL AND m.timestamp >= :since")
    Double findAverageDurationMsSince(@Param("since") LocalDateTime since);

    @Query(value = "SELECT date_trunc('hour', m.timestamp) AS bucket, COUNT(*) AS cnt " +
            "FROM ws_agentic_security.gateway_audit_log m " +
            "WHERE m.timestamp >= :since " +
            "GROUP BY date_trunc('hour', m.timestamp) ORDER BY bucket",
            nativeQuery = true)
    List<Object[]> countByHourSince(@Param("since") LocalDateTime since);

    @Query("SELECT DISTINCT m.serverName FROM GatewayAuditLog m WHERE m.serverName IS NOT NULL ORDER BY m.serverName")
    List<String> findDistinctServerNames();

    @Query("SELECT DISTINCT m.capabilityName FROM GatewayAuditLog m WHERE m.capabilityName IS NOT NULL ORDER BY m.capabilityName")
    List<String> findDistinctCapabilityNames();

    @Query("SELECT DISTINCT m.agentName FROM GatewayAuditLog m WHERE m.agentName IS NOT NULL ORDER BY m.agentName")
    List<String> findDistinctAgentNames();

    @Query("SELECT DISTINCT m.userIdentity FROM GatewayAuditLog m WHERE m.userIdentity IS NOT NULL ORDER BY m.userIdentity")
    List<String> findDistinctUserIdentities();

    long countByTimestampAfter(LocalDateTime since);

    long countByModuleAndTimestampAfter(AuditModule module, LocalDateTime since);

    long countByStatusAndTimestampAfter(AuditStatus status, LocalDateTime since);

    @Query(value = "SELECT " +
            "percentile_cont(0.5) WITHIN GROUP (ORDER BY duration_ms) AS p50, " +
            "percentile_cont(0.95) WITHIN GROUP (ORDER BY duration_ms) AS p95, " +
            "percentile_cont(0.99) WITHIN GROUP (ORDER BY duration_ms) AS p99 " +
            "FROM ws_agentic_security.gateway_audit_log " +
            "WHERE duration_ms IS NOT NULL AND timestamp >= :since",
            nativeQuery = true)
    List<Object[]> findLatencyPercentilesSince(@Param("since") LocalDateTime since);

    @Query(value = "SELECT server_name, MAX(timestamp) AS last_activity " +
            "FROM ws_agentic_security.gateway_audit_log " +
            "WHERE server_name IS NOT NULL " +
            "GROUP BY server_name",
            nativeQuery = true)
    List<Object[]> findLastActivityPerServer();

    List<GatewayAuditLog> findTop5BySessionIdAndEventTypeOrderByTimestampDesc(
            String sessionId, AuditEventType eventType);

    @Query("SELECT COUNT(a) FROM GatewayAuditLog a " +
            "WHERE a.sessionId IN :sessionIds AND a.timestamp > :since " +
            "AND a.module = com.ws.wsAgenticSecurityGateway.audit.constants.AuditModule.ORCHESTRATION_LAYER")
    long countBySessionIdsAndTimestampAfter(
            @Param("sessionIds") List<String> sessionIds,
            @Param("since") LocalDateTime since);

    @Query("SELECT a.status, COUNT(a) FROM GatewayAuditLog a " +
            "WHERE a.sessionId IN :sessionIds AND a.timestamp > :since " +
            "AND a.module = com.ws.wsAgenticSecurityGateway.audit.constants.AuditModule.ORCHESTRATION_LAYER " +
            "GROUP BY a.status")
    List<Object[]> countByStatusGroupedForSessions(
            @Param("sessionIds") List<String> sessionIds,
            @Param("since") LocalDateTime since);

    @Query(value = "SELECT date_trunc('hour', timestamp) AS bucket, COUNT(*) AS cnt " +
            "FROM ws_agentic_security.gateway_audit_log " +
            "WHERE session_id IN :sessionIds AND timestamp > :since " +
            "AND module = 'ORCHESTRATION_LAYER' " +
            "GROUP BY bucket ORDER BY bucket",
            nativeQuery = true)
    List<Object[]> countByHourForSessions(
            @Param("sessionIds") List<String> sessionIds,
            @Param("since") LocalDateTime since);

    @Query("SELECT a.capabilityName, a.serverName, COUNT(a), AVG(a.durationMs) " +
            "FROM GatewayAuditLog a " +
            "WHERE a.sessionId IN :sessionIds AND a.timestamp > :since " +
            "AND a.eventType = com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType.ORCHESTRATION_RESPONSE_RETURNED " +
            "GROUP BY a.capabilityName, a.serverName ORDER BY COUNT(a) DESC")
    List<Object[]> toolUsageForSessions(
            @Param("sessionIds") List<String> sessionIds,
            @Param("since") LocalDateTime since);

    @Query("SELECT a.serverName, COUNT(a), " +
            "SUM(CASE WHEN a.status = com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus.ERROR " +
            "OR a.status = com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus.FAILURE THEN 1L ELSE 0L END) " +
            "FROM GatewayAuditLog a " +
            "WHERE a.sessionId IN :sessionIds AND a.timestamp > :since " +
            "AND a.module = com.ws.wsAgenticSecurityGateway.audit.constants.AuditModule.ORCHESTRATION_LAYER " +
            "GROUP BY a.serverName")
    List<Object[]> serverUsageForSessions(
            @Param("sessionIds") List<String> sessionIds,
            @Param("since") LocalDateTime since);

    @Query(value = "SELECT " +
            "percentile_cont(0.5) WITHIN GROUP (ORDER BY duration_ms) AS p50, " +
            "percentile_cont(0.95) WITHIN GROUP (ORDER BY duration_ms) AS p95, " +
            "percentile_cont(0.99) WITHIN GROUP (ORDER BY duration_ms) AS p99 " +
            "FROM ws_agentic_security.gateway_audit_log " +
            "WHERE session_id IN :sessionIds AND timestamp > :since " +
            "AND module = 'ORCHESTRATION_LAYER' AND duration_ms IS NOT NULL",
            nativeQuery = true)
    List<Object[]> latencyPercentilesForSessions(
            @Param("sessionIds") List<String> sessionIds,
            @Param("since") LocalDateTime since);

    @Query("SELECT a.errorCode, a.errorMessage, COUNT(a) FROM GatewayAuditLog a " +
            "WHERE a.sessionId IN :sessionIds AND a.timestamp > :since " +
            "AND (a.status = com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus.ERROR " +
            "OR a.status = com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus.FAILURE) " +
            "GROUP BY a.errorCode, a.errorMessage ORDER BY COUNT(a) DESC")
    List<Object[]> errorBreakdownForSessions(
            @Param("sessionIds") List<String> sessionIds,
            @Param("since") LocalDateTime since);

    Page<GatewayAuditLog> findBySessionIdOrderByTimestampDesc(
            String sessionId, Pageable pageable);

    Page<GatewayAuditLog> findByModuleAndWsTenantName(AuditModule module, String wsTenantName, Pageable pageable);

    Page<GatewayAuditLog> findByEventTypeAndWsTenantName(AuditEventType eventType, String wsTenantName, Pageable pageable);

    Page<GatewayAuditLog> findByStatusAndWsTenantName(AuditStatus status, String wsTenantName, Pageable pageable);

    Page<GatewayAuditLog> findByServerNameAndWsTenantName(String serverName, String wsTenantName, Pageable pageable);

    List<GatewayAuditLog> findByCorrelationIdAndWsTenantName(String correlationId, String wsTenantName);

    List<GatewayAuditLog> findBySessionIdAndWsTenantName(String sessionId, String wsTenantName);

    Page<GatewayAuditLog> findByTimestampBetweenAndWsTenantName(LocalDateTime from, LocalDateTime to, String wsTenantName, Pageable pageable);

    Page<GatewayAuditLog> findByModuleAndTimestampBetweenAndWsTenantName(
            AuditModule module, LocalDateTime from, LocalDateTime to, String wsTenantName, Pageable pageable);

    Page<GatewayAuditLog> findByModuleAndStatusAndWsTenantName(AuditModule module, AuditStatus status, String wsTenantName, Pageable pageable);

    long countByModuleAndStatusAndWsTenantName(AuditModule module, AuditStatus status, String wsTenantName);

    long countByStatusAndWsTenantName(AuditStatus status, String wsTenantName);

    long countByModuleAndWsTenantName(AuditModule module, String wsTenantName);

    long countBySeverityAndWsTenantName(AuditSeverity severity, String wsTenantName);

    @Query("SELECT AVG(m.durationMs) FROM GatewayAuditLog m WHERE m.durationMs IS NOT NULL AND m.wsTenantName = :wsTenantName")
    Double findAverageDurationMsByTenant(@Param("wsTenantName") String wsTenantName);

    @Query("SELECT AVG(m.durationMs) FROM GatewayAuditLog m WHERE m.durationMs IS NOT NULL AND m.timestamp >= :since AND m.wsTenantName = :wsTenantName")
    Double findAverageDurationMsSinceByTenant(@Param("since") LocalDateTime since, @Param("wsTenantName") String wsTenantName);

    @Query(value = "SELECT date_trunc('hour', m.timestamp) AS bucket, COUNT(*) AS cnt " +
            "FROM ws_agentic_security.gateway_audit_log m " +
            "WHERE m.timestamp >= :since AND m.ws_tenant_name = :wsTenantName " +
            "GROUP BY date_trunc('hour', m.timestamp) ORDER BY bucket",
            nativeQuery = true)
    List<Object[]> countByHourSinceByTenant(@Param("since") LocalDateTime since, @Param("wsTenantName") String wsTenantName);

    @Query("SELECT DISTINCT m.serverName FROM GatewayAuditLog m WHERE m.serverName IS NOT NULL AND m.wsTenantName = :wsTenantName ORDER BY m.serverName")
    List<String> findDistinctServerNamesByTenant(@Param("wsTenantName") String wsTenantName);

    @Query("SELECT DISTINCT m.capabilityName FROM GatewayAuditLog m WHERE m.capabilityName IS NOT NULL AND m.wsTenantName = :wsTenantName ORDER BY m.capabilityName")
    List<String> findDistinctCapabilityNamesByTenant(@Param("wsTenantName") String wsTenantName);

    @Query("SELECT DISTINCT m.agentName FROM GatewayAuditLog m WHERE m.agentName IS NOT NULL AND m.wsTenantName = :wsTenantName ORDER BY m.agentName")
    List<String> findDistinctAgentNamesByTenant(@Param("wsTenantName") String wsTenantName);

    @Query("SELECT DISTINCT m.userIdentity FROM GatewayAuditLog m WHERE m.userIdentity IS NOT NULL AND m.wsTenantName = :wsTenantName ORDER BY m.userIdentity")
    List<String> findDistinctUserIdentitiesByTenant(@Param("wsTenantName") String wsTenantName);

    long countByTimestampAfterAndWsTenantName(LocalDateTime since, String wsTenantName);

    long countByModuleAndTimestampAfterAndWsTenantName(AuditModule module, LocalDateTime since, String wsTenantName);

    long countByStatusAndTimestampAfterAndWsTenantName(AuditStatus status, LocalDateTime since, String wsTenantName);

    @Query(value = "SELECT " +
            "percentile_cont(0.5) WITHIN GROUP (ORDER BY duration_ms) AS p50, " +
            "percentile_cont(0.95) WITHIN GROUP (ORDER BY duration_ms) AS p95, " +
            "percentile_cont(0.99) WITHIN GROUP (ORDER BY duration_ms) AS p99 " +
            "FROM ws_agentic_security.gateway_audit_log " +
            "WHERE duration_ms IS NOT NULL AND timestamp >= :since AND ws_tenant_name = :wsTenantName",
            nativeQuery = true)
    List<Object[]> findLatencyPercentilesSinceByTenant(@Param("since") LocalDateTime since, @Param("wsTenantName") String wsTenantName);

    @Query(value = "SELECT server_name, MAX(timestamp) AS last_activity " +
            "FROM ws_agentic_security.gateway_audit_log " +
            "WHERE server_name IS NOT NULL AND ws_tenant_name = :wsTenantName " +
            "GROUP BY server_name",
            nativeQuery = true)
    List<Object[]> findLastActivityPerServerByTenant(@Param("wsTenantName") String wsTenantName);

    List<GatewayAuditLog> findTop5BySessionIdAndEventTypeAndWsTenantNameOrderByTimestampDesc(
            String sessionId, AuditEventType eventType, String wsTenantName);

    Page<GatewayAuditLog> findBySessionIdAndWsTenantNameOrderByTimestampDesc(
            String sessionId, String wsTenantName, Pageable pageable);

    /**
     * Tenant-level audit coverage for the SOC 2 evidence pack (CC7.2 logging/monitoring). Single row:
     * {@code [total_events (Long), event_types (Long), human_attributed (Long), distinct_humans (Long),
     * distinct_agents (Long), first_event (Timestamp), last_event (Timestamp)]}.
     */
    @Query(value = """
            SELECT COUNT(*) AS total_events,
                   COUNT(DISTINCT event_type) AS event_types,
                   COUNT(*) FILTER (WHERE human_user_id IS NOT NULL) AS human_attributed,
                   COUNT(DISTINCT human_user_id) AS distinct_humans,
                   COUNT(DISTINCT agent_name) AS distinct_agents,
                   MIN(timestamp) AS first_event,
                   MAX(timestamp) AS last_event
            FROM gateway_audit_log
            WHERE ws_tenant_name = :tenant
            """, nativeQuery = true)
    List<Object[]> tenantAuditStats(@Param("tenant") String tenant);

    /** Distinct verified humans an agent has acted on behalf of — for the Agent Activity Trail summary (CC-style accountability). */
    @Query(value = """
            SELECT COUNT(DISTINCT human_user_id)
            FROM gateway_audit_log
            WHERE ws_tenant_name = :tenant AND agent_name = :agent AND human_user_id IS NOT NULL
            """, nativeQuery = true)
    long countDistinctHumansForAgent(@Param("tenant") String tenant, @Param("agent") String agent);

    // ── Intent engine M0b step 10: run reports (tenant-scoped reads only) ─────────────────────────────────

    /** A run's records in one tenant, oldest first; one more than the report shows, so a cut is noticed. */
    List<GatewayAuditLog> findTop5001ByWsTenantNameAndRunIdOrderByTimestampAsc(String wsTenantName, UUID runId);

    /** The records of a run's steps, by their correlation ids, in one tenant: also those written without the run
     *  (before holds carried it, and the expiry sweep's). Oldest first, one more than the report shows. */
    List<GatewayAuditLog> findTop5001ByWsTenantNameAndCorrelationIdInOrderByTimestampAsc(String wsTenantName,
                                                                                        Collection<String> correlationIds);

    /** Build order step 22: the runs one trace's records belong to, in one tenant (a trace normally belongs to one). */
    @Query("select distinct g.runId from GatewayAuditLog g where g.wsTenantName = :tenant and g.traceId = :trace "
            + "and g.runId is not null")
    List<UUID> findRunIdsByTrace(@Param("tenant") String tenant, @Param("trace") String trace,
                                 org.springframework.data.domain.Pageable page);

    /** Build order step 22: the runs one step's records (its correlation id) belong to, in one tenant. */
    @Query("select distinct g.runId from GatewayAuditLog g where g.wsTenantName = :tenant "
            + "and g.correlationId = :correlation and g.runId is not null")
    List<UUID> findRunIdsByCorrelation(@Param("tenant") String tenant, @Param("correlation") String correlation,
                                       org.springframework.data.domain.Pageable page);

    /** The records of one kind for a page of one tenant's runs (the run list reads each run's request this way). */
    List<GatewayAuditLog> findByWsTenantNameAndEventTypeAndRunIdIn(String wsTenantName, AuditEventType eventType,
                                                                   Collection<UUID> runIds);

    /** Per run of one tenant: steps, decisions to stop or ask, and what Watch only would have stopped or asked.
     *  An approved card's run (request id "hold:...") is recorded as answered by that approval; its ask was counted
     *  when the step was held, so it isn't counted again (build order step 17). Last, the steps a door refused for
     *  who was asking (build order step 48): calls that run something (DoorRefusalSteps.STEP_METHODS) refused with a
     *  code the person's step list words (StepWords.refusedAtDoor), and tool-session openings refused for the person,
     *  the service identity or the pass (DoorRefusalSteps.OPENING_REFUSALS); DoorRefusalStepsTest holds them equal.
     *  Columns: run id, steps, stopped, asked, would stop, would ask, refused at the door. */
    @Query(value = "SELECT CAST(run_id AS varchar), "
            + "COUNT(*) FILTER (WHERE event_type = 'PDP_EVALUATION_REQUESTED'), "
            + "COUNT(*) FILTER (WHERE event_type = 'PDP_DECISION_RENDERED' AND pdp_decision = 'DENY'), "
            + "COUNT(*) FILTER (WHERE event_type = 'PDP_DECISION_RENDERED' AND pdp_decision = 'REQUIRE_APPROVAL' "
            + "AND COALESCE(request_id, '') NOT LIKE 'hold:%'), "
            + "COUNT(*) FILTER (WHERE event_type = 'PDP_DECISION_RENDERED' AND would_decision = 'DENY'), "
            + "COUNT(*) FILTER (WHERE event_type = 'PDP_DECISION_RENDERED' AND would_decision = 'REQUIRE_APPROVAL'), "
            + "COUNT(*) FILTER (WHERE event_type IN ('HUMAN_CONNECTION_REJECTED', 'NHI_CONNECTION_REJECTED', "
            + "'AGENT_CONNECTION_REJECTED') AND ((protocol_method IN ('tools/call', 'prompts/get', 'resources/read', "
            + "'resources/templates/read', 'message/send') AND error_code IN (-33009, -33013, -33015, -33010, -33014, "
            + "-33007, -33011, -33012)) OR (protocol_method = 'initialize' AND error_code IN (-33009, -33013, -33010, "
            + "-33014, -33015)))) "
            + "FROM ws_agentic_security.gateway_audit_log WHERE ws_tenant_name = :tenant AND run_id IN (:runs) "
            + "GROUP BY run_id", nativeQuery = true)
    List<Object[]> countRunSteps(@Param("tenant") String tenant, @Param("runs") Collection<UUID> runs);
}
