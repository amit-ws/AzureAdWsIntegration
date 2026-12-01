package com.ws.wsAgenticSecurityGateway.audit.service;

import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditSeverity;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.entity.PdpAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.slf4j.MDC;

import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * The decision of an approved run's re-check (intent-authZ MVP). The engine still asks the person, but the person's
 * approval answers it and the action goes ahead, so the decision rows read SUCCESS and say why, naming the hold.
 * Every other decision is written exactly as before.
 */
class GatewayAuditServiceApprovedRunDecisionTest {

    private static final String HOLD = "8a5111b7-8efc-4968-a86c-bf4542cbae01";

    private final GatewayAuditLogRepository repository = mock(GatewayAuditLogRepository.class);
    private final PdpAuditLogRepository ledger = mock(PdpAuditLogRepository.class);
    private final GatewayAuditService audit = new GatewayAuditService(repository, ledger);

    @AfterEach
    void clear() {
        MDC.clear();
    }

    private static Map<String, Object> context(String decision) {
        Map<String, Object> c = new LinkedHashMap<>();
        c.put("decision", decision);
        c.put("reason", "rules ask");
        return c;
    }

    private GatewayAuditLog row() {
        ArgumentCaptor<GatewayAuditLog> r = ArgumentCaptor.forClass(GatewayAuditLog.class);
        verify(repository).save(r.capture());
        return r.getValue();
    }

    private PdpAuditLog ledgerRow() {
        ArgumentCaptor<PdpAuditLog> r = ArgumentCaptor.forClass(PdpAuditLog.class);
        verify(ledger).save(r.capture());
        return r.getValue();
    }

    @Test
    @DisplayName("an ask the person's approval answered: SUCCESS on both rows, the engine's answer kept, the hold named")
    void answered() {
        audit.auditPdpDecisionAnsweredByApproval("corr-run", "session-1", "advisor", "broker_place_order", "toolCall",
                "REQUIRE_APPROVAL", "intent-order-asks", "The rules ask the person.", "broker",
                context("REQUIRE_APPROVAL"), 3L, "hold:" + HOLD, "advisor", LocalDateTime.now(), 4, HOLD);

        GatewayAuditLog row = row();
        assertThat(row.getEventType()).isEqualTo(AuditEventType.PDP_DECISION_RENDERED);
        assertThat(row.getStatus()).isEqualTo(AuditStatus.SUCCESS);
        assertThat(row.getSeverity()).isEqualTo(AuditSeverity.INFO);
        assertThat(row.getPdpDecision()).isEqualTo("REQUIRE_APPROVAL");
        assertThat(row.getComment()).isEqualTo("The rules ask the person to confirm this; their approval (ref "
                + HOLD + ") answers it, so it goes ahead");
        assertThat(row.getResponsePayload().path("answeredByApproval").asText()).isEqualTo(HOLD);
        assertThat(row.getResponsePayload().path("decision").asText()).isEqualTo("REQUIRE_APPROVAL");

        PdpAuditLog decision = ledgerRow();
        assertThat(decision.getStatus()).isEqualTo(AuditStatus.SUCCESS);
        assertThat(decision.getPdpDecision()).isEqualTo("REQUIRE_APPROVAL");
        assertThat(decision.getPdpPolicyId()).isEqualTo("intent-order-asks");
        assertThat(decision.getPdpReason()).isEqualTo("The rules ask the person. Answered by the person's approval (ref "
                + HOLD + ").");
        assertThat(decision.getPdpContext().path("answeredByApproval").asText()).isEqualTo(HOLD);
    }

    @Test
    @DisplayName("any other ask is written exactly as before: DENIED, WARN, no note, no hold")
    void unansweredAsk_asBefore() {
        audit.auditPdpDecisionRendered("corr-1", "session-1", "advisor", "broker_place_order", "toolCall",
                "REQUIRE_APPROVAL", "intent-order-asks", "The rules ask the person.", "broker",
                context("REQUIRE_APPROVAL"), 3L, "req-1", "advisor", LocalDateTime.now(), 4);

        GatewayAuditLog row = row();
        assertThat(row.getStatus()).isEqualTo(AuditStatus.DENIED);
        assertThat(row.getSeverity()).isEqualTo(AuditSeverity.WARN);
        assertThat(row.getComment()).isNull();
        assertThat(row.getResponsePayload().has("answeredByApproval")).isFalse();
        PdpAuditLog decision = ledgerRow();
        assertThat(decision.getStatus()).isEqualTo(AuditStatus.DENIED);
        assertThat(decision.getPdpReason()).isEqualTo("The rules ask the person.");
        assertThat(decision.getPdpContext().has("answeredByApproval")).isFalse();
    }

    @Test
    @DisplayName("an allow and a deny are written exactly as before")
    void allowAndDeny_asBefore() {
        audit.auditPdpDecisionRendered("corr-2", "session-1", "advisor", "t", "toolCall", "ALLOW", "permit", "ok",
                "broker", context("ALLOW"), 1L, "req-2", "advisor", LocalDateTime.now(), 1);
        GatewayAuditLog allow = row();
        assertThat(allow.getStatus()).isEqualTo(AuditStatus.SUCCESS);
        assertThat(allow.getSeverity()).isEqualTo(AuditSeverity.INFO);
        assertThat(allow.getComment()).isNull();
        assertThat(ledgerRow().getPdpReason()).isEqualTo("ok");

        GatewayAuditLogRepository otherRows = mock(GatewayAuditLogRepository.class);
        PdpAuditLogRepository otherLedger = mock(PdpAuditLogRepository.class);
        new GatewayAuditService(otherRows, otherLedger).auditPdpDecisionRendered("corr-3", "session-1", "advisor",
                "t", "toolCall", "DENY", "forbid", "no", "broker", context("DENY"), 1L, "req-3", "advisor",
                LocalDateTime.now(), 1);
        ArgumentCaptor<GatewayAuditLog> deny = ArgumentCaptor.forClass(GatewayAuditLog.class);
        verify(otherRows).save(deny.capture());
        assertThat(deny.getValue().getStatus()).isEqualTo(AuditStatus.DENIED);
        assertThat(deny.getValue().getComment()).isNull();
    }

    @Test
    @DisplayName("an answered decision with no reason gets the note alone; a missing hold reads 'unknown'")
    void answered_edges() {
        audit.auditPdpDecisionAnsweredByApproval("corr-4", "s", "advisor", "t", "toolCall", "REQUIRE_APPROVAL",
                "x", null, "broker", context("REQUIRE_APPROVAL"), 1L, "r", "advisor", LocalDateTime.now(), 1, null);
        assertThat(ledgerRow().getPdpReason()).isEqualTo("Answered by the person's approval (ref unknown).");
        assertThat(row().getStatus()).isEqualTo(AuditStatus.SUCCESS);
    }
}
