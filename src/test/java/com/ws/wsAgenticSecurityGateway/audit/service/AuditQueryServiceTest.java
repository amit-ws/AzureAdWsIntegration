package com.ws.wsAgenticSecurityGateway.audit.service;

import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditModule;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.entity.PdpAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.data.domain.Page;
import org.springframework.data.domain.PageImpl;
import org.springframework.data.domain.PageRequest;
import org.springframework.data.domain.Pageable;
import org.springframework.data.jpa.domain.Specification;

import java.time.LocalDateTime;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Tests the trace-chain assembly: {@code getTraceChain} returns a request's full lifecycle by
 * {@code trace_id}, ordered by event sequence — the data the dashboard's trace view renders.
 */
class AuditQueryServiceTest {

    private final GatewayAuditLogRepository auditRepo = mock(GatewayAuditLogRepository.class);
    private final PdpAuditLogRepository pdpAuditRepo = mock(PdpAuditLogRepository.class);
    private final AuditQueryService service = new AuditQueryService(auditRepo, pdpAuditRepo);

    private static GatewayAuditLog event(String traceId, String corrId, int seq, AuditEventType type) {
        return GatewayAuditLog.builder()
                .traceId(traceId).correlationId(corrId).eventSequence(seq)
                .module(AuditModule.ORCHESTRATION_LAYER).eventType(type)
                .timestamp(LocalDateTime.now()).build();
    }

    @Test
    void getTraceChain_returnsTraceEvents_orderedBySequence() {
        // returned out of order; the chain must be ordered by eventSequence
        when(auditRepo.findByTraceId("trace-1")).thenReturn(List.of(
                event("trace-1", "corr-1", 3, AuditEventType.STS_TOKEN_MINTED),
                event("trace-1", "corr-1", 1, AuditEventType.AGENT_DEPROVISIONED)));
        when(pdpAuditRepo.findByCorrelationId(any())).thenReturn(List.of());

        List<GatewayAuditLog> chain = service.getTraceChain("trace-1");

        assertThat(chain).hasSize(2);
        assertThat(chain.get(0).getEventSequence()).isEqualTo(1);
        assertThat(chain.get(1).getEventSequence()).isEqualTo(3);
        assertThat(chain).allMatch(e -> "trace-1".equals(e.getTraceId()));
    }

    @Test
    @SuppressWarnings("unchecked")
    void queryLogs_flagsEveryEventOfALegThatMintedAnOboToken() {
        // leg-A minted a token (has a STS_TOKEN_MINTED row); leg-B did not
        GatewayAuditLog mintRow  = event("t", "leg-A", 1, AuditEventType.STS_TOKEN_MINTED);
        GatewayAuditLog toolRow  = event("t", "leg-A", 2, AuditEventType.ORCHESTRATION_RESPONSE_RETURNED);
        GatewayAuditLog otherLeg = event("t", "leg-B", 1, AuditEventType.PDP_DECISION_RENDERED);
        Page<GatewayAuditLog> page = new PageImpl<>(List.of(mintRow, toolRow, otherLeg));

        when(auditRepo.findAll(any(Specification.class), any(Pageable.class))).thenReturn(page);
        when(auditRepo.findCorrelationIdsWithEventType(eq(AuditEventType.STS_TOKEN_MINTED), any()))
                .thenReturn(List.of("leg-A"));

        Page<GatewayAuditLog> result = service.queryLogs(
                null, null, null, null, null, null, null, null, null, null, null, null, null, null,
                null, null, null, null, PageRequest.of(0, 20));

        // every event of the minted leg is flagged (not just the mint row); the non-minting leg is not
        assertThat(result.getContent()).filteredOn(r -> "leg-A".equals(r.getCorrelationId()))
                .hasSize(2).allMatch(GatewayAuditLog::isHasOboReceipt);
        assertThat(result.getContent()).filteredOn(r -> "leg-B".equals(r.getCorrelationId()))
                .allMatch(r -> !r.isHasOboReceipt());
    }
    private static PdpAuditLog watchedLedgerRow(String corrId) {
        return PdpAuditLog.builder()
                .correlationId(corrId).eventType(AuditEventType.PDP_DECISION_RENDERED)
                .pdpDecision("ALLOW").pdpPolicyId("allow-all").pdpReason("matched").intentMode("WATCH")
                .wouldDecision("DENY").wouldPolicyId("intent-loop").wouldReason("loop").wouldDurationUs(1_234)
                .wouldHold("NOT_HOLDABLE").wouldCard("SEND")
                .timestamp(LocalDateTime.now()).build();
    }

    @Test
    @DisplayName("M0b: a request's trace shows what On would have done on each Watch only decision, from the ledger, "
            + "whether the gateway's marker is there or only the ledger row")
    void traceChain_carriesWatchOnlysAnswer() {
        GatewayAuditLog marker = event("trace-1", "corr-1", 2, AuditEventType.PDP_DECISION_RENDERED);
        marker.setModule(AuditModule.PDP);
        marker.setWouldDecision("DENY");
        GatewayAuditLog other = event("trace-1", "corr-2", 5, AuditEventType.STS_TOKEN_MINTED);
        when(auditRepo.findByTraceId("trace-1")).thenReturn(List.of(marker, other));
        when(pdpAuditRepo.findByCorrelationId("corr-1")).thenReturn(List.of(watchedLedgerRow("corr-1")));
        when(pdpAuditRepo.findByCorrelationId("corr-2")).thenReturn(List.of(watchedLedgerRow("corr-2")));

        List<GatewayAuditLog> chain = service.getTraceChain("trace-1");

        assertThat(chain).filteredOn(r -> r.getModule() == AuditModule.PDP).hasSize(2).allSatisfy(r -> {
            assertThat(r.getPdpDecision()).isEqualTo("ALLOW");
            assertThat(r.getWouldDecision()).isEqualTo("DENY");
            assertThat(r.getWouldPolicyId()).isEqualTo("intent-loop");
            assertThat(r.getWouldReason()).isEqualTo("loop");
            assertThat(r.getWouldDurationUs()).isEqualTo(1_234);
            assertThat(r.getWouldHold()).isEqualTo("NOT_HOLDABLE");
            assertThat(r.getWouldCard()).isEqualTo("SEND");
        });
        assertThat(other.getWouldDecision()).as("only decision rows carry it").isNull();
    }

    @Test
    @SuppressWarnings({"unchecked", "rawtypes"})
    @DisplayName("Step 51: the records can be filtered by the code a request was refused with")
    void queryLogs_filtersByTheRefusalCode() {
        when(auditRepo.findAll(any(Specification.class), any(Pageable.class))).thenReturn(new PageImpl<>(List.of()));
        when(auditRepo.findCorrelationIdsWithEventType(any(), any())).thenReturn(List.of());

        service.queryLogs(null, null, null, null, null, null, null, null, null, null, null, null, null, null,
                null, null, null, null, -33015, PageRequest.of(0, 20));

        org.mockito.ArgumentCaptor<Specification> spec = org.mockito.ArgumentCaptor.forClass(Specification.class);
        org.mockito.Mockito.verify(auditRepo).findAll(spec.capture(), any(Pageable.class));
        jakarta.persistence.criteria.Root root = org.mockito.Mockito.mock(jakarta.persistence.criteria.Root.class);
        jakarta.persistence.criteria.Path codePath = org.mockito.Mockito.mock(jakarta.persistence.criteria.Path.class);
        jakarta.persistence.criteria.CriteriaBuilder cb = org.mockito.Mockito.mock(
                jakarta.persistence.criteria.CriteriaBuilder.class, org.mockito.Mockito.RETURNS_MOCKS);
        when(root.get("errorCode")).thenReturn(codePath);
        spec.getValue().toPredicate(root, org.mockito.Mockito.mock(jakarta.persistence.criteria.CriteriaQuery.class),
                cb);
        org.mockito.Mockito.verify(cb).equal(codePath, (Object) Integer.valueOf(-33015));
    }

    @Test
    @SuppressWarnings({"unchecked", "rawtypes"})
    @DisplayName("Step 51: with no code asked for, the records aren't filtered by code")
    void queryLogs_noCodeNoFilter() {
        when(auditRepo.findAll(any(Specification.class), any(Pageable.class))).thenReturn(new PageImpl<>(List.of()));
        when(auditRepo.findCorrelationIdsWithEventType(any(), any())).thenReturn(List.of());

        service.queryLogs(null, null, null, null, null, null, null, null, null, null, null, null, null, null,
                null, null, null, null, null, PageRequest.of(0, 20));

        org.mockito.ArgumentCaptor<Specification> spec = org.mockito.ArgumentCaptor.forClass(Specification.class);
        org.mockito.Mockito.verify(auditRepo).findAll(spec.capture(), any(Pageable.class));
        jakarta.persistence.criteria.Root root = org.mockito.Mockito.mock(jakarta.persistence.criteria.Root.class);
        spec.getValue().toPredicate(root, org.mockito.Mockito.mock(jakarta.persistence.criteria.CriteriaQuery.class),
                org.mockito.Mockito.mock(jakarta.persistence.criteria.CriteriaBuilder.class,
                        org.mockito.Mockito.RETURNS_MOCKS));
        org.mockito.Mockito.verify(root, org.mockito.Mockito.never()).get("errorCode");
    }

    @Test
    @SuppressWarnings("unchecked")
    @DisplayName("Step 51: the filter choices list every refusal reason with its code and plain label")
    void filterValues_listTheRefusalReasons() {
        java.util.Map<String, Object> filters = service.getFilterValues();

        List<java.util.Map<String, Object>> reasons = (List<java.util.Map<String, Object>>) filters.get("refusalCodes");
        assertThat(reasons).hasSize(com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode.values().length);
        assertThat(reasons).anySatisfy(r -> {
            assertThat(r.get("code")).isEqualTo(-33015);
            assertThat(r.get("label")).isEqualTo("Revoked pass");
        });
        assertThat(reasons).allSatisfy(r -> assertThat(r.keySet()).containsExactly("code", "label"));
    }
}
