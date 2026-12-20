package com.ws.wsAgenticSecurityGateway.audit.service;

import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.entity.PdpAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import org.slf4j.MDC;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Build order step 56: a step's decision in On, and a person's answer, are written now, before the gateway acts: the
 * same rows as the background ones, saved and flushed on the caller's thread in one transaction. When they can't be
 * saved, nothing of them is kept, the loss is counted for the tenant, and the caller is told so it refuses.
 */
class GatewayAuditServiceMustWriteTest {

    private static final UUID RUN = UUID.fromString("0b6f3c2a-1d4e-4f5a-8b7c-9d0e1f2a3b4c");
    private static final Instant FROM = Instant.now().minusSeconds(120);

    private final GatewayAuditLogRepository repository = mock(GatewayAuditLogRepository.class);
    private final PdpAuditLogRepository ledger = mock(PdpAuditLogRepository.class);
    private final GatewayAuditService audit = new GatewayAuditService(repository, ledger);
    private final AuditGapTracker gaps = new AuditGapTracker();
    private final MustWriteRecordsTest.NotingTransactions tm = new MustWriteRecordsTest.NotingTransactions();

    @BeforeEach
    void setUp() {
        MDC.clear();
        TenantContext.set("acme");
        audit.setGapTracker(gaps);
        audit.setMustWriteRecords(new MustWriteRecords(tm, gaps, Duration.ofSeconds(5)));
        MDC.put(GatewayAuditService.MDC_INTENT_MODE, "ON");
        MDC.put(GatewayAuditService.MDC_MODE_VERSION, "4");
        MDC.put(GatewayAuditService.MDC_MODE_SOURCE, "STORED");
        MDC.put(GatewayAuditService.MDC_RUN_ID, RUN.toString());
    }

    @AfterEach
    void tearDown() {
        MDC.clear();
        TenantContext.clear();
    }

    private void decideNow(String answeredBy) {
        audit.recordPdpDecisionNow(AuditGapTracker.Reason.STEP_REFUSED, "corr-1", "session-1", "advisor",
                "alphavantage_GLOBAL_QUOTE", "toolCall", "ALLOW", "fin-allow-quotes", "matched", "alphavantage",
                Map.of("decision", "ALLOW"), 3L, "req-1", "advisor", LocalDateTime.now(), 4, answeredBy);
    }

    @Test
    @DisplayName("a decision in line: both rows, built as in the background, saved and flushed in one transaction, the "
            + "ledger first")
    void decisionBothRows() {
        decideNow(null);
        ArgumentCaptor<PdpAuditLog> p = ArgumentCaptor.forClass(PdpAuditLog.class);
        ArgumentCaptor<GatewayAuditLog> g = ArgumentCaptor.forClass(GatewayAuditLog.class);
        InOrder order = inOrder(ledger, repository);
        order.verify(ledger).saveAndFlush(p.capture());
        order.verify(repository).saveAndFlush(g.capture());
        verify(ledger, never()).save(any());
        verify(repository, never()).save(any());
        assertThat(tm.events).containsExactly("begin", "commit");

        assertThat(p.getValue().getIntentMode()).isEqualTo("ON");
        assertThat(p.getValue().getRunId()).isEqualTo(RUN);
        assertThat(p.getValue().getWsTenantName()).isEqualTo("acme");
        assertThat(g.getValue().getPdpDecision()).isEqualTo("ALLOW");
        assertThat(g.getValue().getRunId()).isEqualTo(RUN);
        assertThat(g.getValue().getWsTenantName()).isEqualTo("acme");
        assertThat(g.getValue().getComment()).isNull();
        assertThat(gaps.total()).isZero();
    }

    @Test
    @DisplayName("an approved run's decision names the approval that answered it, as the background row did")
    void decisionAnswered() {
        decideNow("hold-1");
        ArgumentCaptor<GatewayAuditLog> g = ArgumentCaptor.forClass(GatewayAuditLog.class);
        verify(repository).saveAndFlush(g.capture());
        assertThat(g.getValue().getComment()).contains("ref hold-1");
        assertThat(String.valueOf(g.getValue().getResponsePayload())).contains("answeredByApproval");
    }

    @Test
    @DisplayName("a decision whose second row can't be saved: neither is kept, the loss is counted for the tenant, and "
            + "the caller is told")
    void decisionNotSaved() {
        when(repository.saveAndFlush(any())).thenThrow(new IllegalStateException("database down"));
        assertThatThrownBy(() -> decideNow(null)).isInstanceOf(RecordNotSavedException.class);
        verify(ledger).saveAndFlush(any());
        assertThat(tm.events).containsExactly("begin", "rollback");
        assertThat(gaps.countsBetween("acme", FROM, Instant.now().plusSeconds(60))).singleElement()
                .satisfies(c -> {
                    assertThat(c.reason()).isEqualTo(AuditGapTracker.Reason.STEP_REFUSED);
                    assertThat(c.tenant()).isEqualTo("acme");
                });
    }

    @Test
    @DisplayName("an answer in line: saved and flushed with its own run stamp, never the step's")
    void answerNow() {
        audit.recordIntentApprovalNow(AuditGapTracker.Reason.ANSWER_REFUSED, AuditEventType.INTENT_HOLD_ANSWERED,
                AuditStatus.SUCCESS, "acme", "trace", "corr", "amit", "sub", "alphavantage_GLOBAL_QUOTE",
                "alphavantage", Map.of("answer", "APPROVE"), "The person approved this action", LocalDateTime.now(),
                RunStamp.NONE);
        ArgumentCaptor<GatewayAuditLog> g = ArgumentCaptor.forClass(GatewayAuditLog.class);
        verify(repository).saveAndFlush(g.capture());
        verify(repository, never()).save(any());
        assertThat(g.getValue().getEventType()).isEqualTo(AuditEventType.INTENT_HOLD_ANSWERED);
        assertThat(g.getValue().getRunId()).as("an answer outside the step").isNull();
        assertThat(g.getValue().getWsTenantName()).isEqualTo("acme");
        assertThat(tm.events).containsExactly("begin", "commit");
    }

    @Test
    @DisplayName("an answer that can't be saved: counted as a refused answer, and the caller is told")
    void answerNotSaved() {
        when(repository.saveAndFlush(any())).thenThrow(new IllegalStateException("database down"));
        assertThatThrownBy(() -> audit.recordIntentApprovalNow(AuditGapTracker.Reason.ANSWER_REFUSED,
                AuditEventType.INTENT_HOLD_ANSWERED, AuditStatus.SUCCESS, "acme", "trace", "corr", "amit", "sub",
                "alphavantage_GLOBAL_QUOTE", "alphavantage", Map.of("answer", "APPROVE"), "approved",
                LocalDateTime.now(), RunStamp.NONE)).isInstanceOf(RecordNotSavedException.class);
        assertThat(gaps.countsBetween("acme", FROM, Instant.now().plusSeconds(60))).singleElement()
                .satisfies(c -> assertThat(c.reason()).isEqualTo(AuditGapTracker.Reason.ANSWER_REFUSED));
    }

    @Test
    @DisplayName("without Spring the writer still saves in line, with no transaction of its own")
    void withoutSpring() {
        GatewayAuditService plain = new GatewayAuditService(repository, ledger);
        plain.recordPdpDecisionNow(AuditGapTracker.Reason.SAVE_FAILED, "corr-1", "session-1", "advisor", "tool",
                "toolCall", "DENY", "rule", "no", "server", Map.of(), 1L, "req", "advisor", LocalDateTime.now(), 1,
                null);
        verify(ledger).saveAndFlush(any());
        verify(repository).saveAndFlush(any());
    }
}
