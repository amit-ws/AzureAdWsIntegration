package com.ws.wsAgenticSecurityGateway.audit;

import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.audit.dto.AgentActivity;
import com.ws.wsAgenticSecurityGateway.audit.dto.AgentActivitySummary;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.service.AuditQueryService;
import com.ws.wsAgenticSecurityGateway.ciso.dto.DecisionEvent;
import com.ws.wsAgenticSecurityGateway.ciso.dto.PointInTimeSnapshot;
import com.ws.wsAgenticSecurityGateway.ciso.dto.PointInTimeSnapshot.PolicyInForce;
import com.ws.wsAgenticSecurityGateway.ciso.service.PointInTimeService;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeSource;
import com.ws.wsAgenticSecurityGateway.intent.mode.StepMode;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentRuleSet;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyActivityReport;
import com.ws.wsAgenticSecurityGateway.pdp.repository.GatewayPolicyRepository;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyActivityService;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.domain.PageRequest;
import org.springframework.jdbc.core.JdbcTemplate;

import java.sql.Timestamp;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Engine plan, section 19 step 18, on a real database: the Agents, Policies and CISO pages count a step that waited for
 * the person as held, never as denied, and the run of a step the person approved once, as an approved run, whether it
 * was recorded before the intent setting was (its gateway record carries the approval's reference) or after (its
 * decision says an approved card answered it). An approved step whose check then blocked it is blocked. Every number
 * comes from one tenant's records; another tenant's identical records never count.
 */
@ThrowawayDatabaseTest
class HeldCountsDbTest {

    @Autowired
    private PdpAuditLogRepository ledger;
    @Autowired
    private GatewayAuditLogRepository gatewayLog;
    @Autowired
    private GatewayPolicyRepository policies;
    @Autowired
    private PolicyService policyService;
    @Autowired
    private IntentRuleSet rules;
    @Autowired
    private JdbcTemplate jdbc;

    private final String tenant = "held-" + UUID.randomUUID().toString().substring(0, 8);
    private final String other = "other-" + UUID.randomUUID().toString().substring(0, 8);
    private final LocalDateTime at = LocalDateTime.now().minusDays(1).withNano(0);

    @BeforeEach
    void records() {
        policy(tenant, "admin-allow");
        policy(tenant, "ask-orders");
        policy(other, "ask-orders");

        // The decision ledger (one row per decision).
        decision(tenant, "c1", "news.sentiment", "ALLOW", "admin-allow", null);
        decision(tenant, "c2", "broker_place_order", "REQUIRE_APPROVAL", "ask-orders", null);           // held
        decision(tenant, "c3", "broker_place_order", "REQUIRE_APPROVAL", "ask-orders", "APPROVED_CARD"); // approved run
        decision(tenant, "c4", "broker_place_order", "REQUIRE_APPROVAL", "ask-orders", null);           // approved run, old
        decision(tenant, "c5", "broker_send_report", "DENY", "DEFAULT_DENY", null);
        decision(tenant, "c6", "broker_send_report", "DENY", IntentRules.OFF_TASK, "STORED");
        decision(tenant, "c7", "quote", "ALLOW", "deleted-policy", null);
        decision(tenant, "c8", "broker_place_order", "DENY", "ask-orders", "APPROVED_CARD");            // approved, blocked
        decision(other, "o1", "broker_place_order", "DENY", "ask-orders", null);
        decision(other, "o2", "broker_place_order", "REQUIRE_APPROVAL", "ask-orders", "APPROVED_CARD");

        // The gateway's records of the same decisions (the agent's view), by request.
        gateway(tenant, "c1", "t1", null, "advisor", "news", "news.sentiment", "skillInvocation", "ALLOW", "SUCCESS");
        gateway(tenant, "c2", "t2", null, "advisor", "broker", "broker_place_order", "toolCall", "REQUIRE_APPROVAL", "DENIED");
        gateway(tenant, "c3", "t2", "hold:h1", "advisor", "broker", "broker_place_order", "toolCall", "REQUIRE_APPROVAL", "SUCCESS");
        gateway(tenant, "c4", "t3", "hold:h2", "advisor", "broker", "broker_place_order", "toolCall", "REQUIRE_APPROVAL", "DENIED");
        gateway(tenant, "c4b", "t3", null, "advisor", "broker", "broker_place_order", "toolCall", "REQUIRE_APPROVAL", "DENIED");
        gateway(tenant, "c8", "t4", "hold:h3", "advisor", "broker", "broker_place_order", "toolCall", "DENY", "DENIED");
        gateway(tenant, "c9", "t5", null, "advisor v1.0.0", "news", "news.sentiment", "skillInvocation", "ALLOW", "SUCCESS");
        gateway(tenant, "c10", "t6", null, "advisorx", "news", "news.sentiment", "skillInvocation", "DENY", "DENIED");
        gateway(tenant, "c11", "t7", null, "agent-console", "advisor", "advisor.analyze", "skillInvocation", "REQUIRE_APPROVAL", "DENIED");
        gateway(other, "o1", "t8", null, "advisor", "broker", "broker_place_order", "toolCall", "DENY", "DENIED");
        gateway(other, "o3", "t9", null, "agent-console", "advisor", "advisor.analyze", "skillInvocation", "ALLOW", "SUCCESS");
    }

    @AfterEach
    void clearTenant() {
        TenantContext.clear();
    }

    @Test
    void pointInTime_splitsAllowedBlockedHeldAndApprovedRuns_andNamesIntentRulesWithTheirStateNow() {
        TenantContext.set(tenant);
        PointInTimeService pit = new PointInTimeService(ledger, policies);
        pit.setIntentRuleSet(rules);
        IntentModeSource modes = mock(IntentModeSource.class);
        when(modes.modeFor(tenant)).thenReturn(new StepMode(tenant, IntentMode.OFF, 4L, StepMode.Source.STORED));
        pit.setIntentModeSource(modes);

        PointInTimeSnapshot s = pit.getSnapshot(LocalDate.now().minusDays(3), LocalDate.now());

        assertThat(s.summary().decisions()).isEqualTo(8);
        assertThat(s.summary().allowed()).isEqualTo(2);
        assertThat(s.summary().denied()).isEqualTo(3);           // c5, c6 and the approved step its check blocked
        assertThat(s.summary().held()).isEqualTo(1);
        assertThat(s.summary().approvedRuns()).isEqualTo(2);     // the new and the old record alike
        assertThat(s.summary().defaultDeny()).isEqualTo(1);      // c5: no policy matched
        assertThat(s.summary().forbidDeny()).isEqualTo(2);       // c6 and c8: a policy or rule blocked them

        assertThat(s.agents()).singleElement().satisfies(a -> {
            assertThat(a.agentName()).isEqualTo("advisor");
            assertThat(a.held()).isEqualTo(1);
            assertThat(a.approvedRuns()).isEqualTo(2);
            assertThat(a.denied()).isEqualTo(3);
            assertThat(a.allowed()).isEqualTo(2);
        });

        Map<String, PolicyInForce> byId = s.effectivePolicies().stream()
                .collect(Collectors.toMap(PolicyInForce::policyId, Function.identity()));
        assertThat(byId).doesNotContainKey("DEFAULT_DENY");
        PolicyInForce asks = byId.get("ask-orders");
        assertThat(asks.decisions()).isEqualTo(4);
        assertThat(asks.held()).isEqualTo(1);
        assertThat(asks.approvedRuns()).isEqualTo(2);
        assertThat(asks.denied()).isEqualTo(1);
        assertThat(asks.state()).isEqualTo("Enabled");
        PolicyInForce rule = byId.get(IntentRules.OFF_TASK);
        assertThat(rule.kind()).isEqualTo("Intent rule");
        assertThat(rule.title()).isNotBlank().isNotEqualTo(IntentRules.OFF_TASK);
        assertThat(rule.state()).isEqualTo("Not in use (intent is off)");
        assertThat(rule.stillEnabled()).isFalse();
        assertThat(byId.get("deleted-policy").state()).isEqualTo("Removed");

        assertThat(pit.getEvents(LocalDate.now().minusDays(3), LocalDate.now(), null, "REQUIRE_APPROVAL", 0, 50)
                .events()).extracting(DecisionEvent::approvedRun).containsExactlyInAnyOrder(true, true, false);
    }

    @Test
    void thePolicyReport_countsHeldAndApprovedRuns_andSaysWhatDecidedEachDecision() {
        TenantContext.set(tenant);
        PolicyActivityService report = new PolicyActivityService(ledger, policyService);
        report.setIntentRuleSet(rules);

        PolicyActivityReport r = report.getPolicyActivity();

        Map<String, PolicyActivityReport.PolicyActivity> byId = r.policies().stream()
                .collect(Collectors.toMap(PolicyActivityReport.PolicyActivity::cedarPolicyId, Function.identity()));
        assertThat(byId).containsOnlyKeys("admin-allow", "ask-orders");
        assertThat(byId.get("ask-orders").evaluations()).isEqualTo(4);
        assertThat(byId.get("ask-orders").held()).isEqualTo(1);
        assertThat(byId.get("ask-orders").approvedRuns()).isEqualTo(2);
        assertThat(byId.get("ask-orders").denies()).isEqualTo(1);
        assertThat(byId.get("ask-orders").allows()).isZero();
        assertThat(byId.get("admin-allow").allows()).isEqualTo(1);

        PolicyActivityReport.Summary s = r.summary();
        assertThat(s.totalDecisions()).isEqualTo(8);
        assertThat(s.allows()).isEqualTo(2);
        assertThat(s.denies()).isEqualTo(3);
        assertThat(s.held()).isEqualTo(1);
        assertThat(s.approvedRuns()).isEqualTo(2);
        assertThat(s.byYourPolicies()).isEqualTo(5);             // c1, c2, c3, c4, c8
        assertThat(s.byIntentRules()).isEqualTo(1);              // c6
        assertThat(s.byRemovedPolicies()).isEqualTo(1);          // c7
        assertThat(s.noPolicy()).isEqualTo(1);                   // c5: default deny is not "attributed"
        assertThat(s.attributedDecisions() + s.unattributedDecisions()).isEqualTo(s.totalDecisions());
    }

    @Test
    void theCisoTrafficChart_bucketsTheFourOutcomes_forOneTenant() {
        // allowed, denied, held, approved runs: each tenant's own
        assertThat(outcomeTotals(ledger.decisionBuckets(tenant, "day", at.minusDays(1)))).containsExactly(2L, 3L, 1L, 2L);
        assertThat(outcomeTotals(ledger.decisionBuckets(other, "day", at.minusDays(1)))).containsExactly(0L, 1L, 0L, 1L);
    }

    private static long[] outcomeTotals(List<Object[]> rows) {
        long[] sum = new long[4];
        for (Object[] r : rows) {
            for (int i = 0; i < 4; i++) sum[i] += ((Number) r[i + 1]).longValue();
        }
        return sum;
    }

    @Test
    void theBlastRadiusUsedSide_includesApprovedRuns_neverHeldOrBlockedSteps() {
        Map<String, Long> uses = ledger.actualReachBySubject(tenant, "advisor").stream()
                .collect(Collectors.toMap(r -> (String) r[0], r -> ((Number) r[2]).longValue()));
        assertThat(uses).containsEntry("broker_place_order", 2L)  // the two approved runs; not c2 (held), not c8
                .containsEntry("news.sentiment", 1L)
                .containsEntry("quote", 1L)
                .doesNotContainKey("broker_send_report");
    }

    @Test
    void theAgentsPage_countsHeldApart_fromItsOwnTenantOnly_andMatchesNamesAsPlainText() {
        TenantContext.set(tenant);
        AuditQueryService audit = new AuditQueryService(gatewayLog, ledger);

        AgentActivitySummary s = audit.getAgentActivitySummary("advisor");

        Map<String, AgentActivitySummary.Edge> out = s.outbound().stream()
                .collect(Collectors.toMap(AgentActivitySummary.Edge::capability, Function.identity()));
        assertThat(out.get("broker_place_order").held()).isEqualTo(2);           // c2, c4b
        assertThat(out.get("broker_place_order").approvedRuns()).isEqualTo(2);   // c3 and the old c4
        assertThat(out.get("broker_place_order").denied()).isEqualTo(1);         // c8 only: not the other tenant's
        assertThat(out.get("news.sentiment").allowed()).isEqualTo(2);            // "advisor" and "advisor v1.0.0"
        assertThat(out.get("news.sentiment").denied()).isZero();                 // "advisorx" is another agent
        assertThat(s.totals().calls()).isEqualTo(7);
        assertThat(s.inbound()).singleElement().satisfies(e -> {
            assertThat(e.held()).isEqualTo(1);
            assertThat(e.allowed()).isZero();                                    // the other tenant's call
            assertThat(e.denied()).isZero();
        });

        // A key is matched as plain text: a pattern character never widens it.
        assertThat(gatewayLog.agentOutboundOutcomes(tenant, "advisor%")).isEmpty();
        assertThat(gatewayLog.agentOutboundOutcomes(tenant, "adv_sor")).isEmpty();
        // Another tenant's records stay its own.
        assertThat(gatewayLog.agentOutboundOutcomes(other, "advisor")).singleElement()
                .satisfies(row -> assertThat(row[3]).isEqualTo("DENIED"));

        Map<String, String> outcomes = audit.getAgentActivities("advisor", 0, 25).stream()
                .collect(Collectors.toMap(AgentActivity::traceId, AgentActivity::outcome));
        assertThat(outcomes).containsOnlyKeys(trace("t1"), trace("t2"), trace("t3"), trace("t4"));
        assertThat(outcomes).containsEntry(trace("t2"), "APPROVED").containsEntry(trace("t3"), "APPROVED")
                .containsEntry(trace("t4"), "DENIED").containsEntry(trace("t1"), "ALLOWED");
    }

    @Test
    void theRequestList_isOneTenantsOwn_andTheGraphCountsRequestsPerOutcome() {
        assertThat(gatewayLog.findDistinctTraceIdsByAgentKey("advisor", tenant, PageRequest.of(0, 50)))
                .containsExactlyInAnyOrder(trace("t1"), trace("t2"), trace("t3"), trace("t4"));
        assertThat(gatewayLog.findDistinctTraceIdsByAgentKey("advisor", other, PageRequest.of(0, 50)))
                .containsExactly(trace(other, "t8"));
        assertThat(gatewayLog.findDistinctTraceIdsByAgentKey("advisor", null, PageRequest.of(0, 50)))
                .contains(trace("t1"), trace(other, "t8"));

        Map<String, Long> orders = gatewayLog.agentToolEdgeOutcomes(tenant, at.minusDays(1)).stream()
                .filter(r -> "advisor".equals(r[0]) && "broker_place_order".equals(r[2]))
                .collect(Collectors.toMap(r -> (String) r[4], r -> ((Number) r[5]).longValue()));
        assertThat(orders).containsOnly(Map.entry("HELD", 2L), Map.entry("APPROVED", 2L), Map.entry("DENIED", 1L));
        assertThat(gatewayLog.agentToolEdgeOutcomes(other, at.minusDays(1)))
                .noneMatch(r -> "HELD".equals(r[4]) || "APPROVED".equals(r[4]));
    }

    // ── records ─────────────────────────────────────────────────────────────────────────────────────

    private String trace(String name) {
        return trace(tenant, name);
    }

    private static String trace(String tenantName, String name) {
        return tenantName + "-" + name;
    }

    private void policy(String tenantName, String id) {
        jdbc.update("INSERT INTO ws_agentic_security.gateway_policy (id, ws_tenant_name, policy_name, cedar_policy_id, "
                        + "policy_text, effect, enabled, source, created_at) VALUES (?, ?, ?, ?, ?, 'PERMIT', true, "
                        + "'MANUAL', ?)",
                UUID.randomUUID(), tenantName, id, id, "permit(principal, action, resource);", Timestamp.valueOf(at));
    }

    private void decision(String tenantName, String corr, String resource, String decision, String policy,
                          String source) {
        jdbc.update("INSERT INTO ws_agentic_security.pdp_audit_log (id, ws_tenant_name, event_type, status, severity, "
                        + "correlation_id, pdp_subject, pdp_resource, pdp_action, pdp_decision, pdp_policy_id, "
                        + "intent_mode, mode_source, pdp_context, timestamp, schema_version) "
                        + "VALUES (?, ?, 'PDP_DECISION_RENDERED', 'SUCCESS', 'INFO', ?, 'advisor', ?, 'toolCall', ?, ?, "
                        + "?, ?, CAST(? AS jsonb), ?, '1.0')",
                UUID.randomUUID(), tenantName, tenantName + "-" + corr, resource, decision, policy,
                source == null ? null : "ON", source,
                "{\"decisionBasis\":\"" + ("DEFAULT_DENY".equals(policy) ? "DEFAULT_DENY" : "POLICY_MATCH") + "\"}",
                Timestamp.valueOf(at));
    }

    private void gateway(String tenantName, String corr, String traceName, String requestId, String agent,
                         String server, String capability, String method, String decision, String status) {
        String traceId = trace(tenantName, traceName);
        jdbc.update("INSERT INTO ws_agentic_security.gateway_audit_log (id, ws_tenant_name, protocol, event_type, module, "
                        + "status, severity, correlation_id, trace_id, request_id, agent_name, agent_client_id, "
                        + "server_name, capability_name, protocol_method, pdp_decision, timestamp, schema_version) "
                        + "VALUES (?, ?, 'MCP', 'PDP_DECISION_RENDERED', 'PDP', ?, 'INFO', ?, ?, ?, ?, NULL, ?, ?, ?, ?, "
                        + "?, '1.0')",
                UUID.randomUUID(), tenantName, status, tenantName + "-" + corr, traceId, requestId, agent, server,
                capability, method, decision, Timestamp.valueOf(at));
    }
}
