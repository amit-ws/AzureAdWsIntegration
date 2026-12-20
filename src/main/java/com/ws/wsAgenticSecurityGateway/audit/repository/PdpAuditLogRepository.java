package com.ws.wsAgenticSecurityGateway.audit.repository;

import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus;
import com.ws.wsAgenticSecurityGateway.audit.entity.PdpAuditLog;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;

import java.time.LocalDateTime;
import java.util.List;
import java.util.UUID;

@Repository
public interface PdpAuditLogRepository extends JpaRepository<PdpAuditLog, UUID> {

    List<PdpAuditLog> findByCorrelationId(String correlationId);

    Page<PdpAuditLog> findByPdpSubject(String pdpSubject, Pageable pageable);

    Page<PdpAuditLog> findByPdpResource(String pdpResource, Pageable pageable);

    Page<PdpAuditLog> findByPdpDecision(String pdpDecision, Pageable pageable);

    Page<PdpAuditLog> findByStatus(AuditStatus status, Pageable pageable);

    Page<PdpAuditLog> findByEventType(AuditEventType eventType, Pageable pageable);

    Page<PdpAuditLog> findByTimestampBetween(LocalDateTime from, LocalDateTime to, Pageable pageable);

    Page<PdpAuditLog> findByPdpSubjectAndTimestampBetween(
            String pdpSubject, LocalDateTime from, LocalDateTime to, Pageable pageable);

    Page<PdpAuditLog> findByPdpDecisionAndTimestampBetween(
            String pdpDecision, LocalDateTime from, LocalDateTime to, Pageable pageable);

    long countByPdpDecision(String pdpDecision);

    long countByPdpDecisionAndTimestampBetween(String pdpDecision, LocalDateTime from, LocalDateTime to);

    List<PdpAuditLog> findByCorrelationIdAndWsTenantName(String correlationId, String wsTenantName);

    Page<PdpAuditLog> findByPdpSubjectAndWsTenantName(String pdpSubject, String wsTenantName, Pageable pageable);

    Page<PdpAuditLog> findByPdpResourceAndWsTenantName(String pdpResource, String wsTenantName, Pageable pageable);

    Page<PdpAuditLog> findByPdpDecisionAndWsTenantName(String pdpDecision, String wsTenantName, Pageable pageable);

    Page<PdpAuditLog> findByStatusAndWsTenantName(AuditStatus status, String wsTenantName, Pageable pageable);

    Page<PdpAuditLog> findByEventTypeAndWsTenantName(AuditEventType eventType, String wsTenantName, Pageable pageable);

    Page<PdpAuditLog> findByTimestampBetweenAndWsTenantName(LocalDateTime from, LocalDateTime to, String wsTenantName, Pageable pageable);

    Page<PdpAuditLog> findByPdpSubjectAndTimestampBetweenAndWsTenantName(
            String pdpSubject, LocalDateTime from, LocalDateTime to, String wsTenantName, Pageable pageable);

    Page<PdpAuditLog> findByPdpDecisionAndTimestampBetweenAndWsTenantName(
            String pdpDecision, LocalDateTime from, LocalDateTime to, String wsTenantName, Pageable pageable);

    long countByPdpDecisionAndWsTenantName(String pdpDecision, String wsTenantName);

    long countByPdpDecisionAndTimestampBetweenAndWsTenantName(String pdpDecision, LocalDateTime from, LocalDateTime to, String wsTenantName);

    /**
     * Whether a decision record (aliased {@code p}) is the run of a step the person approved, and it went ahead (its
     * check wasn't a block). Since the intent setting was recorded with each decision, the record says it was answered
     * by an approved card; before that, the gateway's record of the same decision carries the approval's reference
     * (its request id starts with "hold:"). The counts below use it to tell four outcomes apart: allowed (ALLOW, not
     * an approved run), blocked (DENY), held for the person (REQUIRE_APPROVAL, not an approved run) and approved runs.
     */
    String APPROVED_RUN = """
            (p.pdp_decision IS DISTINCT FROM 'DENY'
             AND (COALESCE(p.mode_source, '') = 'APPROVED_CARD'
                  OR (p.mode_source IS NULL
                      AND EXISTS (SELECT 1 FROM ws_agentic_security.gateway_audit_log g
                                  WHERE g.correlation_id = p.correlation_id
                                    AND g.event_type = 'PDP_DECISION_RENDERED'
                                    AND g.request_id LIKE 'hold:%'))))""";

    /**
     * Per-policy decision activity for the CISO Policy-Activity view, aggregated DB-side.
     * {@code pdp_policy_id} can hold a comma-separated list when several policies co-decide, so it is split
     * ({@code unnest}) and each real policy id counted independently — a naive {@code GROUP BY pdp_policy_id}
     * would create bogus combined buckets. Synthetic markers (e.g. {@code DEFAULT_DENY}) fall away via the join
     * to real {@code cedar_policy_id}s. Only {@code PDP_DECISION_RENDERED} rows carry a decision; the outcomes are
     * told apart as in {@link #APPROVED_RUN}, so a step held for the person is never counted as denied.
     * Row shape: {@code [policy_id (String), evaluations (Long), allows (Long), denies (Long), last_fired (Timestamp),
     * held (Long), approved_runs (Long)]}.
     */
    @Query(value = """
            SELECT trim(raw.pid) AS policy_id,
                   COUNT(*) AS evaluations,
                   COUNT(*) FILTER (WHERE a.decision = 'ALLOW' AND NOT a.approved) AS allows,
                   COUNT(*) FILTER (WHERE a.decision = 'DENY') AS denies,
                   MAX(a.timestamp) AS last_fired,
                   COUNT(*) FILTER (WHERE a.decision = 'REQUIRE_APPROVAL' AND NOT a.approved) AS held,
                   COUNT(*) FILTER (WHERE a.approved) AS approved_runs
            FROM (SELECT p.pdp_policy_id, p.pdp_decision AS decision, p.timestamp,
                         """ + APPROVED_RUN + """
                          AS approved
                  FROM ws_agentic_security.pdp_audit_log p
                  WHERE p.event_type = 'PDP_DECISION_RENDERED' AND p.ws_tenant_name = :tenant
                    AND p.pdp_policy_id IS NOT NULL) a
            CROSS JOIN LATERAL unnest(string_to_array(a.pdp_policy_id, ',')) AS raw(pid)
            WHERE trim(raw.pid) IN (SELECT cedar_policy_id FROM ws_agentic_security.gateway_policy
                                    WHERE ws_tenant_name = :tenant)
            GROUP BY trim(raw.pid)
            """, nativeQuery = true)
    List<Object[]> aggregatePolicyActivity(@Param("tenant") String tenant);

    /**
     * Tenant decision coverage: how many decisions were rendered, their allow/deny split, and how many were
     * attributed to a specific policy vs not (default-deny / no matching permit). Single row:
     * {@code [total_decisions, allows, denies, attributed, unattributed]} — all Long.
     */
    @Query(value = """
            SELECT COUNT(*) AS total_decisions,
                   COUNT(*) FILTER (WHERE pdp_decision = 'ALLOW') AS allows,
                   COUNT(*) FILTER (WHERE pdp_decision = 'DENY') AS denies,
                   COUNT(*) FILTER (WHERE pdp_policy_id IS NOT NULL) AS attributed,
                   COUNT(*) FILTER (WHERE pdp_policy_id IS NULL) AS unattributed
            FROM pdp_audit_log
            WHERE event_type = 'PDP_DECISION_RENDERED' AND ws_tenant_name = :tenant
            """, nativeQuery = true)
    List<Object[]> policyDecisionCoverage(@Param("tenant") String tenant);

    /**
     * The policy report's roll-up of one tenant's decisions: the four outcomes (see {@link #APPROVED_RUN}) and what
     * decided each one. A decision counts once, for the first that applies of: one of the tenant's own policies
     * now, one of the gateway's intent rules (their ids passed comma-separated in {@code :rules}), a policy since
     * removed, or no policy (no id, or only the markers for no match, no policies and a failed check). Single row
     * (all Long): {@code [total, allowed, denied, held, approved_runs, by_your_policies, by_intent_rules,
     * by_removed_policies, no_policy]}.
     */
    @Query(value = """
            WITH d AS (
              SELECT p.id, p.pdp_decision AS decision,
                     """ + APPROVED_RUN + """
                      AS approved,
                     ARRAY(SELECT btrim(x.pid) FROM unnest(string_to_array(COALESCE(p.pdp_policy_id, ''), ',')) AS x(pid)
                           WHERE btrim(x.pid) NOT IN ('', 'DEFAULT_DENY', 'NO_POLICIES', 'EVAL_ERROR')) AS ids
              FROM ws_agentic_security.pdp_audit_log p
              WHERE p.event_type = 'PDP_DECISION_RENDERED' AND p.ws_tenant_name = :tenant),
            own AS (SELECT COALESCE(array_agg(CAST(cedar_policy_id AS text)), ARRAY[]::text[]) AS ids
                    FROM ws_agentic_security.gateway_policy
                    WHERE ws_tenant_name = :tenant AND cedar_policy_id IS NOT NULL),
            rules AS (SELECT COALESCE(string_to_array(CAST(:rules AS text), ','), ARRAY[]::text[]) AS ids)
            SELECT COUNT(*) AS total,
                   COUNT(*) FILTER (WHERE d.decision = 'ALLOW' AND NOT d.approved) AS allowed,
                   COUNT(*) FILTER (WHERE d.decision = 'DENY') AS denied,
                   COUNT(*) FILTER (WHERE d.decision = 'REQUIRE_APPROVAL' AND NOT d.approved) AS held,
                   COUNT(*) FILTER (WHERE d.approved) AS approved_runs,
                   COUNT(*) FILTER (WHERE (d.ids && own.ids)) AS by_your_policies,
                   COUNT(*) FILTER (WHERE NOT (d.ids && own.ids) AND (d.ids && rules.ids)) AS by_intent_rules,
                   COUNT(*) FILTER (WHERE NOT (d.ids && own.ids) AND NOT (d.ids && rules.ids)
                                      AND cardinality(d.ids) > 0) AS by_removed_policies,
                   COUNT(*) FILTER (WHERE cardinality(d.ids) = 0) AS no_policy
            FROM d CROSS JOIN own CROSS JOIN rules
            """, nativeQuery = true)
    List<Object[]> policyReportCoverage(@Param("tenant") String tenant, @Param("rules") String rules);

    /**
     * The resources an agent has ACTUALLY reached (allowed calls, and the runs of steps the person approved) — the
     * ground-truth "used" side of the CISO Blast-Radius, complete and clean (100% of decision rows carry a
     * subject/resource). Row shape:
     * {@code [resource_id (String), action (String: toolCall|skillInvocation), uses (Long), last_used (Timestamp)]}.
     */
    @Query(value = """
            SELECT p.pdp_resource AS resource_id,
                   MAX(p.pdp_action) AS action,
                   COUNT(*) AS uses,
                   MAX(p.timestamp) AS last_used
            FROM ws_agentic_security.pdp_audit_log p
            WHERE p.event_type = 'PDP_DECISION_RENDERED'
              AND p.ws_tenant_name = :tenant AND p.pdp_subject = :subject
              AND (p.pdp_decision = 'ALLOW' OR """ + APPROVED_RUN + """
            )
            GROUP BY p.pdp_resource
            """, nativeQuery = true)
    List<Object[]> actualReachBySubject(@Param("tenant") String tenant, @Param("subject") String subject);

    /**
     * The distinct policy ids that have decided for an agent, recovered from the audit — this is how the
     * Blast-Radius picks up GROUP-scoped grants the per-agent principal read-model can't resolve: if a group
     * policy ever allowed/denied this agent, it appears here (evidence of membership). Multi-policy ids are
     * split ({@code unnest}). Observational: a group never exercised won't appear.
     */
    @Query(value = """
            SELECT DISTINCT trim(raw.pid)
            FROM pdp_audit_log a
            CROSS JOIN LATERAL unnest(string_to_array(a.pdp_policy_id, ',')) AS raw(pid)
            WHERE a.event_type = 'PDP_DECISION_RENDERED'
              AND a.ws_tenant_name = :tenant AND a.pdp_subject = :subject AND a.pdp_policy_id IS NOT NULL
            """, nativeQuery = true)
    List<String> policyIdsThatDecidedFor(@Param("tenant") String tenant, @Param("subject") String subject);

    /**
     * The Agent Activity Trail OUTBOUND leg — everything the agent itself did (it is the decision subject). Newest
     * first, bounded. Row shape:
     * {@code [timestamp (Timestamp), action, resource, decision, policy_id, correlation_id, subject]}.
     */
    @Query(value = """
            SELECT timestamp, pdp_action, pdp_resource, pdp_decision, pdp_policy_id, correlation_id, pdp_subject
            FROM pdp_audit_log
            WHERE event_type = 'PDP_DECISION_RENDERED' AND ws_tenant_name = :tenant AND pdp_subject = :agent
            ORDER BY timestamp DESC
            LIMIT :max
            """, nativeQuery = true)
    List<Object[]> agentOutboundActivity(@Param("tenant") String tenant, @Param("agent") String agent,
                                         @Param("max") int max);

    /**
     * The Agent Activity Trail INBOUND leg — everything done <em>to</em> the agent's own skills (someone invoked
     * {@code <agent>.<skill>}), i.e. work requested of it. Match with {@code :prefix} = {@code "<agent>.%"}.
     * Same row shape as {@link #agentOutboundActivity} — here {@code subject} is the caller.
     */
    @Query(value = """
            SELECT timestamp, pdp_action, pdp_resource, pdp_decision, pdp_policy_id, correlation_id, pdp_subject
            FROM pdp_audit_log
            WHERE event_type = 'PDP_DECISION_RENDERED' AND ws_tenant_name = :tenant AND pdp_resource LIKE :prefix
            ORDER BY timestamp DESC
            LIMIT :max
            """, nativeQuery = true)
    List<Object[]> agentInboundActivity(@Param("tenant") String tenant, @Param("prefix") String prefix,
                                        @Param("max") int max);

    /**
     * Human-accountability source: every governed evaluation that carries the OBO delegation lineage
     * ({@code actChain}). The chain's first element is the verified root (a human, for OBO calls) and its
     * length is the delegation depth — the same fields the PDP already reads at {@code actChain[0]}. The acting
     * agent is {@code pdp_subject} (the chain's last hop). Row shape:
     * {@code [timestamp (Timestamp), pdp_subject, pdp_resource, pdp_action, pdp_decision, correlation_id, actChain (json text)]}.
     * The decision is carried on the paired {@code PDP_DECISION_RENDERED} row, so it is null here; accountability
     * does not need it. Newest first, bounded.
     */
    @Query(value = """
            SELECT timestamp, pdp_subject, pdp_resource, pdp_action, pdp_decision, correlation_id,
                   (pdp_context -> 'actChain')::text AS act_chain
            FROM pdp_audit_log
            WHERE event_type = 'PDP_EVALUATION_REQUESTED' AND ws_tenant_name = :tenant
              AND jsonb_exists(pdp_context, 'actChain')
            ORDER BY timestamp DESC
            LIMIT :max
            """, nativeQuery = true)
    List<Object[]> accountabilityEvaluations(@Param("tenant") String tenant, @Param("max") int max);

    /** Same as {@link #accountabilityEvaluations} but for a single acting agent ({@code pdp_subject}). */
    @Query(value = """
            SELECT timestamp, pdp_subject, pdp_resource, pdp_action, pdp_decision, correlation_id,
                   (pdp_context -> 'actChain')::text AS act_chain
            FROM pdp_audit_log
            WHERE event_type = 'PDP_EVALUATION_REQUESTED' AND ws_tenant_name = :tenant
              AND pdp_subject = :agent AND jsonb_exists(pdp_context, 'actChain')
            ORDER BY timestamp DESC
            LIMIT :max
            """, nativeQuery = true)
    List<Object[]> accountabilityEvaluationsForAgent(@Param("tenant") String tenant, @Param("agent") String agent,
                                                     @Param("max") int max);

    /**
     * Enforcement-health signal for the posture scorecard: decisions grouped by outcome and how they were reached.
     * Row shape: {@code [pdp_decision, decisionBasis (may be blank on legacy rows), count]}. A non-zero DENY count
     * (esp. DEFAULT_DENY / a matching forbid) is evidence the default-deny gate is actually enforcing.
     */
    @Query(value = """
            SELECT pdp_decision, COALESCE(pdp_context ->> 'decisionBasis', '') AS basis, COUNT(*)
            FROM pdp_audit_log
            WHERE event_type = 'PDP_DECISION_RENDERED' AND ws_tenant_name = :tenant
            GROUP BY pdp_decision, COALESCE(pdp_context ->> 'decisionBasis', '')
            """, nativeQuery = true)
    List<Object[]> decisionOutcomeCounts(@Param("tenant") String tenant);

    // ── Point-in-time (Stage 8): time-bounded reconstruction from the decision ledger [from, to) ──────────────

    /** The ledger's full timestamp span for a tenant — the rewindable coverage window. Row: {@code [min, max]}. */
    @Query(value = "SELECT MIN(timestamp), MAX(timestamp) FROM pdp_audit_log WHERE ws_tenant_name = :tenant",
            nativeQuery = true)
    List<Object[]> ledgerSpan(@Param("tenant") String tenant);

    /**
     * Enforcement outcomes within the window. Row: {@code [pdp_decision, decisionBasis, count, approved run (Boolean)]}
     * (see {@link #APPROVED_RUN}).
     */
    @Query(value = """
            SELECT x.decision, x.basis, COUNT(*), x.approved
            FROM (SELECT p.pdp_decision AS decision, COALESCE(p.pdp_context ->> 'decisionBasis', '') AS basis,
                         """ + APPROVED_RUN + """
                          AS approved
                  FROM ws_agentic_security.pdp_audit_log p
                  WHERE p.event_type = 'PDP_DECISION_RENDERED' AND p.ws_tenant_name = :tenant
                    AND p.timestamp >= :from AND p.timestamp < :to) x
            GROUP BY x.decision, x.basis, x.approved
            """, nativeQuery = true)
    List<Object[]> windowEnforcement(@Param("tenant") String tenant,
                                     @Param("from") java.time.LocalDateTime from,
                                     @Param("to") java.time.LocalDateTime to);

    /**
     * Per-agent activity within the window, the outcomes told apart as in {@link #APPROVED_RUN}. Row:
     * {@code [pdp_subject, total, allowed, denied, distinctResources, held, approvedRuns]}.
     */
    @Query(value = """
            SELECT x.subject, COUNT(*) AS total,
                   COUNT(*) FILTER (WHERE x.decision = 'ALLOW' AND NOT x.approved) AS allowed,
                   COUNT(*) FILTER (WHERE x.decision = 'DENY') AS denied,
                   COUNT(DISTINCT x.resource) AS distinct_resources,
                   COUNT(*) FILTER (WHERE x.decision = 'REQUIRE_APPROVAL' AND NOT x.approved) AS held,
                   COUNT(*) FILTER (WHERE x.approved) AS approved_runs
            FROM (SELECT p.pdp_subject AS subject, p.pdp_decision AS decision, p.pdp_resource AS resource,
                         """ + APPROVED_RUN + """
                          AS approved
                  FROM ws_agentic_security.pdp_audit_log p
                  WHERE p.event_type = 'PDP_DECISION_RENDERED' AND p.ws_tenant_name = :tenant
                    AND p.timestamp >= :from AND p.timestamp < :to) x
            GROUP BY x.subject
            ORDER BY total DESC
            """, nativeQuery = true)
    List<Object[]> windowAgentActivity(@Param("tenant") String tenant,
                                       @Param("from") java.time.LocalDateTime from,
                                       @Param("to") java.time.LocalDateTime to);

    /**
     * Policies that were actively deciding within the window (the effective set, by evidence). Row:
     * {@code [policyId, count]}. Deliberately does NOT restrict to current {@code cedar_policy_id}s (unlike
     * {@link #aggregatePolicyActivity}) — point-in-time must surface a policy that was deciding <em>then</em> even
     * if it has since been deleted (the caller flags it {@code stillPresent=false}). The {@code DEFAULT_DENY}
     * sentinel and blank split-tokens are excluded; genuine deleted policies are kept. Each policy's decisions are
     * told apart as in {@link #APPROVED_RUN}. Row: {@code [policyId, count, allowed, denied, held, approvedRuns]}.
     */
    @Query(value = """
            SELECT trim(x.pid) AS policy_id, COUNT(*),
                   COUNT(*) FILTER (WHERE d.decision = 'ALLOW' AND NOT d.approved) AS allowed,
                   COUNT(*) FILTER (WHERE d.decision = 'DENY') AS denied,
                   COUNT(*) FILTER (WHERE d.decision = 'REQUIRE_APPROVAL' AND NOT d.approved) AS held,
                   COUNT(*) FILTER (WHERE d.approved) AS approved_runs
            FROM (SELECT p.pdp_policy_id, p.pdp_decision AS decision,
                         """ + APPROVED_RUN + """
                          AS approved
                  FROM ws_agentic_security.pdp_audit_log p
                  WHERE p.event_type = 'PDP_DECISION_RENDERED' AND p.ws_tenant_name = :tenant
                    AND p.timestamp >= :from AND p.timestamp < :to
                    AND p.pdp_policy_id IS NOT NULL AND p.pdp_policy_id <> '') d
            CROSS JOIN LATERAL unnest(string_to_array(d.pdp_policy_id, ',')) AS x(pid)
            WHERE trim(x.pid) <> 'DEFAULT_DENY' AND trim(x.pid) <> ''
            GROUP BY trim(x.pid)
            ORDER BY 2 DESC
            """, nativeQuery = true)
    List<Object[]> windowPolicyActivity(@Param("tenant") String tenant,
                                        @Param("from") java.time.LocalDateTime from,
                                        @Param("to") java.time.LocalDateTime to);

    /**
     * Accountability roll-up within the window, from the OBO actChain root. A request is accountable iff its root
     * is a verified human. Row: {@code [totalEvaluations, accountable, distinctHumans]} (unrooted = total − accountable).
     */
    @Query(value = """
            SELECT COUNT(*) AS total,
                   COUNT(*) FILTER (WHERE COALESCE(pdp_context -> 'actChain' -> 0 ->> 'type', '') = 'human'
                                      AND (pdp_context -> 'actChain' -> 0 ->> 'verified') = 'true') AS accountable,
                   COUNT(DISTINCT pdp_context -> 'actChain' -> 0 ->> 'username')
                       FILTER (WHERE COALESCE(pdp_context -> 'actChain' -> 0 ->> 'type', '') = 'human'
                                 AND (pdp_context -> 'actChain' -> 0 ->> 'verified') = 'true') AS humans
            FROM pdp_audit_log
            WHERE event_type = 'PDP_EVALUATION_REQUESTED' AND ws_tenant_name = :tenant
              AND timestamp >= :from AND timestamp < :to
            """, nativeQuery = true)
    List<Object[]> windowAccountability(@Param("tenant") String tenant,
                                        @Param("from") java.time.LocalDateTime from,
                                        @Param("to") java.time.LocalDateTime to);

    /**
     * Forensic evidence drill-down: the individual authorization decisions in the window, newest first, optionally
     * filtered by acting agent and/or outcome. The on-behalf-of human is recovered by correlating each decision to
     * its evaluation's delegation chain (null when the caller was anonymous/system). Pass {@code ""} for a filter to
     * disable it. Row shape:
     * {@code [timestamp, agent, human, action, resource, decision, policy, correlation_id, approved run (Boolean)]}
     * (see {@link #APPROVED_RUN}).
     */
    @Query(value = """
            SELECT r.timestamp, r.pdp_subject, ev.username, r.pdp_action, r.pdp_resource,
                   r.pdp_decision, r.pdp_policy_id, r.correlation_id,
                   (SELECT """ + APPROVED_RUN + """
                    FROM ws_agentic_security.pdp_audit_log p WHERE p.id = r.id) AS approved
            FROM pdp_audit_log r
            LEFT JOIN (
                SELECT correlation_id, MIN(pdp_context -> 'actChain' -> 0 ->> 'username') AS username
                FROM pdp_audit_log
                WHERE event_type = 'PDP_EVALUATION_REQUESTED' AND ws_tenant_name = :tenant
                  AND timestamp >= :from AND timestamp < :to AND correlation_id IS NOT NULL AND correlation_id <> ''
                GROUP BY correlation_id
            ) ev ON ev.correlation_id = r.correlation_id
            WHERE r.event_type = 'PDP_DECISION_RENDERED' AND r.ws_tenant_name = :tenant
              AND r.timestamp >= :from AND r.timestamp < :to
              AND (:agent = '' OR r.pdp_subject = :agent)
              AND (:decision = '' OR r.pdp_decision = :decision)
            ORDER BY r.timestamp DESC
            LIMIT :size OFFSET :offset
            """, nativeQuery = true)
    List<Object[]> windowEvents(@Param("tenant") String tenant,
                                @Param("from") java.time.LocalDateTime from,
                                @Param("to") java.time.LocalDateTime to,
                                @Param("agent") String agent,
                                @Param("decision") String decision,
                                @Param("size") int size,
                                @Param("offset") int offset);

    /** Total count for {@link #windowEvents} pagination — same window + filters, without the human join. */
    @Query(value = """
            SELECT COUNT(*)
            FROM pdp_audit_log r
            WHERE r.event_type = 'PDP_DECISION_RENDERED' AND r.ws_tenant_name = :tenant
              AND r.timestamp >= :from AND r.timestamp < :to
              AND (:agent = '' OR r.pdp_subject = :agent)
              AND (:decision = '' OR r.pdp_decision = :decision)
            """, nativeQuery = true)
    long windowEventsCount(@Param("tenant") String tenant,
                           @Param("from") java.time.LocalDateTime from,
                           @Param("to") java.time.LocalDateTime to,
                           @Param("agent") String agent,
                           @Param("decision") String decision);

    /**
     * Time-bucketed decision traffic for the CISO Dashboard traffic chart (#70), in the four outcomes of
     * {@link #APPROVED_RUN}: a step that waited for the person is held, never denied, and the run of a step the
     * person approved counts once, as an approved run. {@code unit} is a date_trunc granularity ("hour" / "day").
     * Row shape (oldest first):
     * {@code [bucket(Timestamp), allow(Long), deny(Long), held(Long), approved_runs(Long)]}.
     */
    @Query(value = """
            SELECT date_trunc(cast(:unit as text), x.ts) AS bucket,
                   COUNT(*) FILTER (WHERE x.decision = 'ALLOW' AND NOT x.approved) AS allow,
                   COUNT(*) FILTER (WHERE x.decision = 'DENY') AS deny,
                   COUNT(*) FILTER (WHERE x.decision = 'REQUIRE_APPROVAL' AND NOT x.approved) AS held,
                   COUNT(*) FILTER (WHERE x.approved) AS approved_runs
            FROM (SELECT p.timestamp AS ts, p.pdp_decision AS decision, """ + APPROVED_RUN + """
                         AS approved
                  FROM ws_agentic_security.pdp_audit_log p
                  WHERE p.event_type = 'PDP_DECISION_RENDERED' AND p.ws_tenant_name = :tenant
                    AND p.timestamp >= :from) x
            GROUP BY 1
            ORDER BY 1
            """, nativeQuery = true)
    List<Object[]> decisionBuckets(@Param("tenant") String tenant, @Param("unit") String unit,
                                   @Param("from") java.time.LocalDateTime from);

    /**
     * Denials grouped by the resource that was denied — feeds the "Denied" column of the top-tools table (#74).
     * Row shape: {@code [pdp_resource(String), deny_count(Long)]}. Matched to a capability by exact name in the
     * service (unmatched → 0, never over-counted).
     */
    @Query(value = """
            SELECT pdp_resource, COUNT(*)
            FROM pdp_audit_log
            WHERE event_type = 'PDP_DECISION_RENDERED' AND pdp_decision = 'DENY'
              AND ws_tenant_name = :tenant AND pdp_resource IS NOT NULL
            GROUP BY pdp_resource
            """, nativeQuery = true)
    List<Object[]> deniedByResource(@Param("tenant") String tenant);

    /**
     * Access-policy coverage for the CISO Dashboard coverage widget (#75), broken out by entity kind. One row (all
     * Long): {@code [registered_servers, servers_with_policies, mcp_caps_total, mcp_caps_governed, skills_total,
     * skills_governed, agents_total, agents_governed]}. Totals are the REGISTERED catalog: servers from
     * {@code gateway_server_config}, MCP capabilities (tools + resources + prompts) from the mcp_* registry, agents
     * from {@code gateway_agent}; A2A skills have no registry table so their total is distinct skills observed.
     * "Governed" = decided by an explicit policy (pdp_policy_id present) in the decision ledger; MCP capabilities vs
     * skills split by {@code pdp_action} (non-skill vs {@code skillInvocation}); a server is "with policies" when one
     * of its MCP capabilities (resource prefixed by the server name) is governed.
     */
    @Query(value = """
            SELECT
              (SELECT COUNT(*) FROM ws_agentic_security.gateway_server_config WHERE ws_tenant_name = :tenant)
                AS registered_servers,
              (SELECT COUNT(*) FROM ws_agentic_security.gateway_server_config s WHERE s.ws_tenant_name = :tenant
                 AND EXISTS (SELECT 1 FROM ws_agentic_security.pdp_audit_log p
                             WHERE p.ws_tenant_name = :tenant AND p.pdp_policy_id IS NOT NULL
                               AND p.pdp_action <> 'skillInvocation' AND p.pdp_resource LIKE s.server_name || '%'))
                AS servers_with_policies,
              ((SELECT COUNT(*) FROM ws_agentic_security.mcp_tool WHERE ws_tenant_name = :tenant)
                 + (SELECT COUNT(*) FROM ws_agentic_security.mcp_resource WHERE ws_tenant_name = :tenant)
                 + (SELECT COUNT(*) FROM ws_agentic_security.mcp_prompt WHERE ws_tenant_name = :tenant))
                AS mcp_caps_total,
              (SELECT COUNT(DISTINCT pdp_resource) FROM ws_agentic_security.pdp_audit_log WHERE ws_tenant_name = :tenant
                 AND event_type = 'PDP_DECISION_RENDERED' AND pdp_action <> 'skillInvocation' AND pdp_resource IS NOT NULL
                 AND pdp_policy_id IS NOT NULL)
                AS mcp_caps_governed,
              (SELECT COUNT(DISTINCT pdp_resource) FROM ws_agentic_security.pdp_audit_log WHERE ws_tenant_name = :tenant
                 AND event_type = 'PDP_DECISION_RENDERED' AND pdp_action = 'skillInvocation' AND pdp_resource IS NOT NULL)
                AS skills_total,
              (SELECT COUNT(DISTINCT pdp_resource) FROM ws_agentic_security.pdp_audit_log WHERE ws_tenant_name = :tenant
                 AND event_type = 'PDP_DECISION_RENDERED' AND pdp_action = 'skillInvocation' AND pdp_resource IS NOT NULL
                 AND pdp_policy_id IS NOT NULL)
                AS skills_governed,
              (SELECT COUNT(*) FROM ws_agentic_security.gateway_agent WHERE ws_tenant_name = :tenant)
                AS agents_total,
              (SELECT COUNT(DISTINCT pdp_subject) FROM ws_agentic_security.pdp_audit_log WHERE ws_tenant_name = :tenant
                 AND event_type = 'PDP_DECISION_RENDERED' AND pdp_subject IS NOT NULL AND pdp_policy_id IS NOT NULL)
                AS agents_governed
            """, nativeQuery = true)
    List<Object[]> accessCoverage(@Param("tenant") String tenant);

    // ── Intent engine M0b step 10: run reports (tenant-scoped reads only) ─────────────────────────────────

    /** A run's decision records in one tenant, oldest first; one more than the report shows. */
    List<PdpAuditLog> findTop5001ByWsTenantNameAndRunIdOrderByTimestampAsc(String wsTenantName, UUID runId);

    /** The decision records of a run's steps, by their correlation ids, in one tenant; one more than the report shows. */
    List<PdpAuditLog> findTop5001ByWsTenantNameAndCorrelationIdInOrderByTimestampAsc(String wsTenantName,
                                                                                    java.util.Collection<String> correlationIds);

    // ── Intent engine build order step 42: what people get from one tool now ─────────────────────────────────────

    /**
     * What people got from one tool, by its published name, in one tenant since a time on the gateway's clock: the
     * decisions made with an intent state, counted as allowed, asked and blocked. An approved card's run was answered by
     * the approval, so it isn't counted again. Columns: allowed, asked, blocked.
     */
    @Query(value = """
            SELECT COUNT(*) FILTER (WHERE upper(p.pdp_decision) = 'ALLOW') AS allowed,
                   COUNT(*) FILTER (WHERE upper(p.pdp_decision) = 'REQUIRE_APPROVAL') AS asked,
                   COUNT(*) FILTER (WHERE upper(p.pdp_decision) = 'DENY') AS blocked
            FROM ws_agentic_security.pdp_audit_log p
            WHERE p.ws_tenant_name = :tenant AND p.event_type = 'PDP_DECISION_RENDERED'
              AND p.intent_mode IS NOT NULL AND p.pdp_resource = :tool AND p.timestamp >= :since
              AND COALESCE(p.mode_source, '') <> 'APPROVED_CARD'
            """, nativeQuery = true)
    List<Object[]> toolOutcomes(@Param("tenant") String tenant, @Param("tool") String tool,
                                @Param("since") LocalDateTime since);

    // ── Intent engine build order step 17: activity totals (tenant-scoped reads only) ─────────────────────────

    /**
     * One tenant's decisions made with an intent state, between two times on the gateway's clock, counted five ways:
     * by quarter hour of the gateway's clock (to be folded into the admin's days), and by agent, tool, person and what
     * the step does, each within its intent state. An approved card's run is recorded as answered by the approval: it
     * counts as an approved run, never as asked or allowed again; a refusal at its check counts as blocked.
     * Columns: dimension ("day", "agent", "tool", "person", "effect"), quarter hour (epoch seconds of the gateway's
     * clock / 900), state, agent, tool, person, effect, checked, allowed, blocked, asked, approved runs, would block,
     * would ask, would fail, would allow, would block what ran, would ask about what ran.
     */
    @Query(value = """
            SELECT CASE WHEN GROUPING(x.slot) = 0 THEN 'day' WHEN GROUPING(x.agent) = 0 THEN 'agent'
                        WHEN GROUPING(x.tool) = 0 THEN 'tool' WHEN GROUPING(x.person) = 0 THEN 'person'
                        ELSE 'effect' END AS dim,
                   x.slot, x.mode, x.agent, x.tool, x.person, x.effect,
                   COUNT(*) AS checked,
                   COUNT(*) FILTER (WHERE x.decision = 'ALLOW' AND NOT x.approved) AS allowed,
                   COUNT(*) FILTER (WHERE x.decision = 'DENY') AS blocked,
                   COUNT(*) FILTER (WHERE x.decision = 'REQUIRE_APPROVAL' AND NOT x.approved) AS asked,
                   COUNT(*) FILTER (WHERE x.approved AND x.decision IS DISTINCT FROM 'DENY') AS approved_runs,
                   COUNT(*) FILTER (WHERE x.would = 'DENY') AS would_block,
                   COUNT(*) FILTER (WHERE x.would = 'REQUIRE_APPROVAL') AS would_ask,
                   COUNT(*) FILTER (WHERE x.would = 'ERROR') AS would_fail,
                   COUNT(*) FILTER (WHERE x.would = 'ALLOW') AS would_allow,
                   COUNT(*) FILTER (WHERE x.would = 'DENY' AND x.decision = 'ALLOW') AS would_block_ran,
                   COUNT(*) FILTER (WHERE x.would = 'REQUIRE_APPROVAL' AND x.decision = 'ALLOW') AS would_ask_ran
            FROM (SELECT CAST(floor(extract(epoch FROM p.timestamp) / 900) AS bigint) AS slot,
                         upper(p.intent_mode) AS mode, p.pdp_subject AS agent, p.pdp_resource AS tool,
                         COALESCE(r.owner_username, r.owner_sub) AS person, upper(p.step_effect) AS effect,
                         upper(p.pdp_decision) AS decision, upper(p.would_decision) AS would,
                         COALESCE(p.mode_source, '') = 'APPROVED_CARD' AS approved
                  FROM ws_agentic_security.pdp_audit_log p
                  LEFT JOIN ws_agentic_security.intent_run r
                         ON r.id = p.run_id AND r.ws_tenant_name = p.ws_tenant_name
                  WHERE p.ws_tenant_name = :tenant AND p.event_type = 'PDP_DECISION_RENDERED'
                    AND p.intent_mode IS NOT NULL AND p.timestamp >= :from AND p.timestamp < :to) x
            GROUP BY GROUPING SETS ((x.slot, x.mode), (x.mode, x.agent), (x.mode, x.tool), (x.mode, x.person),
                                    (x.mode, x.effect))
            """, nativeQuery = true)
    List<Object[]> intentActivity(@Param("tenant") String tenant, @Param("from") LocalDateTime from,
                                  @Param("to") LocalDateTime to);

    /**
     * How often each of the given rules blocked or asked in On, and would have in Watch only, in one tenant between two
     * times on the gateway's clock; a decision naming two of them counts once for each. An approved card's run is
     * answered by its approval, so its ask isn't counted again. The rows with no rule ({@code null}) count the
     * decisions that named at least one of the rules, so the rest were decided by something else.
     * Columns: state ("ON", "WATCH"), decision, rule id (null on the count of decisions with a rule), decisions.
     */
    @Query(value = """
            WITH d AS (
              SELECT p.id, upper(p.intent_mode) AS mode, upper(p.pdp_decision) AS decision,
                     upper(p.would_decision) AS would, p.pdp_policy_id, p.would_policy_id,
                     COALESCE(p.mode_source, '') = 'APPROVED_CARD' AS approved
              FROM ws_agentic_security.pdp_audit_log p
              WHERE p.ws_tenant_name = :tenant AND p.event_type = 'PDP_DECISION_RENDERED'
                AND p.intent_mode IS NOT NULL AND p.timestamp >= :from AND p.timestamp < :to),
            fires AS (
              SELECT d.id, 'ON' AS mode_name, d.decision AS decision, btrim(x.pid) AS pid
              FROM d CROSS JOIN LATERAL unnest(string_to_array(d.pdp_policy_id, ',')) AS x(pid)
              WHERE d.mode = 'ON' AND (d.decision = 'DENY' OR (d.decision = 'REQUIRE_APPROVAL' AND NOT d.approved))
              UNION ALL
              SELECT d.id, 'WATCH', d.would, btrim(x.pid)
              FROM d CROSS JOIN LATERAL unnest(string_to_array(d.would_policy_id, ',')) AS x(pid)
              WHERE d.mode = 'WATCH' AND d.would IN ('DENY', 'REQUIRE_APPROVAL')),
            mine AS (SELECT * FROM fires WHERE pid = ANY(string_to_array(:rules, ',')))
            SELECT mode_name, decision, pid, COUNT(DISTINCT id) FROM mine GROUP BY mode_name, decision, pid
            UNION ALL
            SELECT mode_name, decision, NULL, COUNT(DISTINCT id) FROM mine GROUP BY mode_name, decision
            """, nativeQuery = true)
    List<Object[]> intentRuleFires(@Param("tenant") String tenant, @Param("from") LocalDateTime from,
                                   @Param("to") LocalDateTime to, @Param("rules") String rules);
}
