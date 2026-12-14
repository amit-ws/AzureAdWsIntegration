package com.ws.wsAgenticSecurityGateway.audit.service;

import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditModule;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus;
import com.ws.wsAgenticSecurityGateway.audit.dto.AgentActivity;
import com.ws.wsAgenticSecurityGateway.audit.dto.AgentActivitySummary;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.data.domain.Pageable;

import java.sql.Timestamp;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The Agents page counts a step that waited for the person as held, never as denied, and the run of a step the person
 * approved once, as an approved run; an agent's numbers come from its own tenant only.
 */
class AgentActivityHeldTest {

    private final GatewayAuditLogRepository auditRepo = mock(GatewayAuditLogRepository.class);
    private final AuditQueryService service = new AuditQueryService(auditRepo, mock(PdpAuditLogRepository.class));

    @AfterEach
    void clearTenant() {
        TenantContext.clear();
    }

    @Test
    void aDecisionRecordsOutcome_followsItsDecision_notItsStatus() {
        // A held step is recorded with the status DENIED: its decision says it waited for the person.
        assertThat(AuditQueryService.decisionOutcome(null, "REQUIRE_APPROVAL", AuditStatus.DENIED)).isEqualTo("HELD");
        assertThat(AuditQueryService.decisionOutcome(null, "DENY", AuditStatus.DENIED)).isEqualTo("DENIED");
        assertThat(AuditQueryService.decisionOutcome(null, "ALLOW", AuditStatus.SUCCESS)).isEqualTo("ALLOWED");
        assertThat(AuditQueryService.decisionOutcome(null, " allow ", AuditStatus.SUCCESS)).isEqualTo("ALLOWED");
        // The run of an approved step, in both recorded forms (old runs were recorded with the status DENIED).
        assertThat(AuditQueryService.decisionOutcome("hold:1", "REQUIRE_APPROVAL", AuditStatus.SUCCESS))
                .isEqualTo("APPROVED");
        assertThat(AuditQueryService.decisionOutcome("hold:2", "REQUIRE_APPROVAL", AuditStatus.DENIED))
                .isEqualTo("APPROVED");
        assertThat(AuditQueryService.decisionOutcome("hold:3", "ALLOW", AuditStatus.SUCCESS)).isEqualTo("APPROVED");
        // An approved step whose check then blocked it did not run: it is blocked.
        assertThat(AuditQueryService.decisionOutcome("hold:4", "DENY", AuditStatus.DENIED)).isEqualTo("DENIED");
        // No decision: the status decides.
        assertThat(AuditQueryService.decisionOutcome(null, null, AuditStatus.SUCCESS)).isEqualTo("ALLOWED");
        assertThat(AuditQueryService.decisionOutcome(null, null, AuditStatus.DENIED)).isEqualTo("DENIED");
        assertThat(AuditQueryService.decisionOutcome(null, null, AuditStatus.ERROR)).isEqualTo("OTHER");
        assertThat(AuditQueryService.decisionOutcome("hold:5", null, AuditStatus.DENIED)).isEqualTo("DENIED");
        // Break: an unknown decision, or a request id that only looks like an approval, counts as nothing it isn't.
        assertThat(AuditQueryService.decisionOutcome(null, "MAYBE", AuditStatus.DENIED)).isEqualTo("OTHER");
        assertThat(AuditQueryService.decisionOutcome("rehold:6", "REQUIRE_APPROVAL", AuditStatus.SUCCESS))
                .isEqualTo("HELD");
        assertThat(AuditQueryService.decisionOutcome("HOLD:7", "REQUIRE_APPROVAL", AuditStatus.SUCCESS))
                .isEqualTo("HELD");
    }

    @Test
    void theActivitySummary_countsHeldAndApprovedRunsApart_fromTheSignedInTenantsRecords() {
        TenantContext.set("acme");
        LocalDateTime last = LocalDateTime.of(2026, 12, 14, 6, 52, 7);
        when(auditRepo.agentOutboundOutcomes("acme", "advisor")).thenReturn(List.of(
                new Object[]{"toolCall", "broker", "broker_place_order", "HELD", 3L, Timestamp.valueOf(last.minusMinutes(1))},
                new Object[]{"toolCall", "broker", "broker_place_order", "APPROVED", 2L, Timestamp.valueOf(last)},
                new Object[]{"toolCall", "broker", "broker_place_order", "DENIED", 1L, Timestamp.valueOf(last.minusHours(1))},
                new Object[]{"skillInvocation", "news", "news.sentiment", "ALLOWED", 5L, last.minusDays(1)},
                new Object[]{"skillInvocation", "news", "news.sentiment", "OTHER", 1L, null}));
        when(auditRepo.agentInboundOutcomes("acme", "advisor")).thenReturn(List.<Object[]>of(
                new Object[]{"skillInvocation", "agent-console", "advisor.analyze", "ALLOWED", 4L, Timestamp.valueOf(last)}));

        AgentActivitySummary s = service.getAgentActivitySummary("advisor");

        Map<String, AgentActivitySummary.Edge> out = s.outbound().stream()
                .collect(Collectors.toMap(AgentActivitySummary.Edge::capability, Function.identity()));
        AgentActivitySummary.Edge orders = out.get("broker_place_order");
        assertThat(orders.protocol()).isEqualTo("MCP");
        assertThat(orders.calls()).isEqualTo(6);
        assertThat(orders.held()).isEqualTo(3);
        assertThat(orders.approvedRuns()).isEqualTo(2);
        assertThat(orders.denied()).isEqualTo(1);              // only the real block
        assertThat(orders.allowed()).isZero();
        assertThat(orders.lastAt()).isEqualTo(last);           // read from the database's timestamp
        AgentActivitySummary.Edge news = out.get("news.sentiment");
        assertThat(news.calls()).isEqualTo(6);                 // a record with no clear outcome still counts as a call
        assertThat(news.allowed()).isEqualTo(5);
        assertThat(news.held() + news.denied() + news.approvedRuns()).isZero();

        assertThat(s.totals().calls()).isEqualTo(12);
        assertThat(s.totals().allowed()).isEqualTo(5);
        assertThat(s.totals().denied()).isEqualTo(1);
        assertThat(s.totals().held()).isEqualTo(3);
        assertThat(s.totals().approvedRuns()).isEqualTo(2);
        assertThat(s.totals().peers()).isEqualTo(2);
        assertThat(s.inbound()).singleElement().extracting(AgentActivitySummary.Edge::allowed).isEqualTo(4L);
        verify(auditRepo).agentOutboundOutcomes("acme", "advisor");
        verify(auditRepo).agentInboundOutcomes("acme", "advisor");
    }

    @Test
    void eachRequest_saysHeldWhileAStepWaits_andApprovedWhenEveryHeldStepRanOnApproval() {
        TenantContext.set("acme");
        when(auditRepo.findDistinctTraceIdsByAgentKey(eq("advisor"), eq("acme"), any(Pageable.class)))
                .thenReturn(List.of("waiting", "approved", "approved-old", "blocked", "allowed", "half"));
        List<GatewayAuditLog> rows = new ArrayList<>();
        rows.add(decision("waiting", null, "REQUIRE_APPROVAL", AuditStatus.DENIED));
        rows.add(decision("approved", null, "REQUIRE_APPROVAL", AuditStatus.DENIED));
        rows.add(decision("approved", "hold:a", "REQUIRE_APPROVAL", AuditStatus.SUCCESS));
        rows.add(other("approved", AuditEventType.STS_TOKEN_MINTED));
        rows.add(decision("approved-old", null, "REQUIRE_APPROVAL", AuditStatus.DENIED));
        rows.add(decision("approved-old", "hold:b", "REQUIRE_APPROVAL", AuditStatus.DENIED));
        rows.add(decision("blocked", null, "DENY", AuditStatus.DENIED));
        rows.add(decision("allowed", null, "ALLOW", AuditStatus.SUCCESS));
        rows.add(decision("half", null, "REQUIRE_APPROVAL", AuditStatus.DENIED));
        rows.add(decision("half", null, "REQUIRE_APPROVAL", AuditStatus.DENIED));
        rows.add(decision("half", "hold:c", "REQUIRE_APPROVAL", AuditStatus.SUCCESS));
        when(auditRepo.findByTraceIdInOrderByTimestampAsc(anyList())).thenReturn(rows);

        Map<String, String> outcome = service.getAgentActivities("advisor", 0, 25).stream()
                .collect(Collectors.toMap(AgentActivity::traceId, AgentActivity::outcome));

        assertThat(outcome).containsEntry("waiting", "HELD")        // waited for the person: never DENIED
                .containsEntry("approved", "APPROVED")
                .containsEntry("approved-old", "APPROVED")           // recorded with DENIED, but it ran on approval
                .containsEntry("blocked", "DENIED")
                .containsEntry("allowed", "ALLOWED")
                .containsEntry("half", "HELD");                      // one of two held steps still not approved
    }

    @Test
    void theRequestList_readsTheSignedInTenantOnly_andEveryTenantOnlyWithoutOne() {
        TenantContext.set("acme");
        when(auditRepo.findDistinctTraceIdsByAgentKey(eq("advisor"), eq("acme"), any(Pageable.class)))
                .thenReturn(List.of());
        assertThat(service.getAgentActivities("advisor", 0, 25)).isEmpty();
        verify(auditRepo).findDistinctTraceIdsByAgentKey(eq("advisor"), eq("acme"), any(Pageable.class));

        TenantContext.clear();
        when(auditRepo.findDistinctTraceIdsByAgentKey(eq("advisor"), isNull(), any(Pageable.class)))
                .thenReturn(List.of());
        service.getAgentActivities("advisor", 0, 25);
        verify(auditRepo).findDistinctTraceIdsByAgentKey(eq("advisor"), isNull(), any(Pageable.class));
    }

    private static GatewayAuditLog decision(String trace, String requestId, String pdpDecision, AuditStatus status) {
        return GatewayAuditLog.builder()
                .traceId(trace).requestId(requestId).pdpDecision(pdpDecision).status(status)
                .module(AuditModule.PDP).eventType(AuditEventType.PDP_DECISION_RENDERED)
                .agentName("advisor").capabilityName("broker_place_order")
                .timestamp(LocalDateTime.of(2026, 12, 14, 6, 0)).build();
    }

    private static GatewayAuditLog other(String trace, AuditEventType type) {
        return GatewayAuditLog.builder()
                .traceId(trace).status(AuditStatus.SUCCESS).module(AuditModule.ORCHESTRATION_LAYER).eventType(type)
                .agentName("advisor").timestamp(LocalDateTime.of(2026, 12, 14, 6, 1)).build();
    }
}
