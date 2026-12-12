package com.ws.wsAgenticSecurityGateway.audit.service;

import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditModule;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditSeverity;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.entity.PdpAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.intent.model.WouldHave;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.slf4j.MDC;

import java.time.LocalDateTime;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * Watch only's records (engine plan M0b, step 7): a decision row keeps Off's decision in its usual columns, exactly as
 * Off writes it, and On's answer only in the would-have columns (all six on the ledger, the decision on the gateway's
 * record). Rows of the other states carry no would-have. A dashboard call that went ahead in Watch only is recorded as
 * a success that On would have refused, never with its inputs.
 */
class GatewayAuditServiceWatchTest {

    private final GatewayAuditLogRepository repository = mock(GatewayAuditLogRepository.class);
    private final PdpAuditLogRepository ledger = mock(PdpAuditLogRepository.class);
    private final GatewayAuditService audit = new GatewayAuditService(repository, ledger);

    @BeforeEach
    void setUp() {
        MDC.clear();
    }

    @AfterEach
    void tearDown() {
        MDC.clear();
        TenantContext.clear();
    }

    private PdpAuditLog ledgerRow() {
        ArgumentCaptor<PdpAuditLog> saved = ArgumentCaptor.forClass(PdpAuditLog.class);
        verify(ledger).save(saved.capture());
        return saved.getValue();
    }

    private GatewayAuditLog gatewayRow() {
        ArgumentCaptor<GatewayAuditLog> saved = ArgumentCaptor.forClass(GatewayAuditLog.class);
        verify(repository).save(saved.capture());
        return saved.getValue();
    }

    @Test
    @DisplayName("a Watch only decision: Off's decision in the usual columns, On's answer in the would-have columns")
    void watchedDecision() {
        MDC.put(GatewayAuditService.MDC_INTENT_MODE, "WATCH");
        WouldHave would = new WouldHave("REQUIRE_APPROVAL", "intent-change-in-research,fin-ask", "an order in research",
                1_234, "HELD", "CHANGE_IN_RESEARCH");

        audit.auditPdpDecisionWatched("corr-1", "session-1", "advisor", "broker_place_order", "toolCall", "ALLOW",
                "allow-all", "matched", "broker", Map.of("decision", "ALLOW"), 3L, "req-1", "advisor",
                LocalDateTime.now(), 4, would);

        PdpAuditLog p = ledgerRow();
        assertThat(p.getPdpDecision()).isEqualTo("ALLOW");
        assertThat(p.getPdpPolicyId()).isEqualTo("allow-all");
        assertThat(p.getIntentMode()).isEqualTo("WATCH");
        assertThat(p.getWouldDecision()).isEqualTo("REQUIRE_APPROVAL");
        assertThat(p.getWouldPolicyId()).isEqualTo("intent-change-in-research,fin-ask");
        assertThat(p.getWouldReason()).isEqualTo("an order in research");
        assertThat(p.getWouldDurationUs()).isEqualTo(1_234);
        assertThat(p.getWouldHold()).isEqualTo("HELD");
        assertThat(p.getWouldCard()).isEqualTo("CHANGE_IN_RESEARCH");

        GatewayAuditLog g = gatewayRow();
        assertThat(g.getPdpDecision()).isEqualTo("ALLOW");
        assertThat(g.getStatus()).as("Off's decision decides the row's status").isEqualTo(AuditStatus.SUCCESS);
        assertThat(g.getWouldDecision()).isEqualTo("REQUIRE_APPROVAL");
    }

    @Test
    @DisplayName("Off's and On's decisions carry no would-have")
    void otherStatesCarryNone() {
        audit.auditPdpDecisionRendered("corr-1", "session-1", "advisor", "broker_place_order", "toolCall", "DENY",
                "intent-loop", "loop", "broker", Map.of(), 3L, "req-1", "advisor", LocalDateTime.now(), 4);

        PdpAuditLog p = ledgerRow();
        assertThat(p.getWouldDecision()).isNull();
        assertThat(p.getWouldPolicyId()).isNull();
        assertThat(p.getWouldReason()).isNull();
        assertThat(p.getWouldDurationUs()).isNull();
        assertThat(p.getWouldHold()).isNull();
        assertThat(p.getWouldCard()).isNull();
        assertThat(gatewayRow().getWouldDecision()).isNull();
    }

    @Test
    @DisplayName("a failed would-have check is recorded as an error, never as a decision")
    void failedCheck() {
        audit.auditPdpDecisionWatched("corr-1", "session-1", "advisor", "broker_news", "toolCall", "ALLOW",
                "allow-all", "matched", "broker", Map.of(), 3L, "req-1", "advisor", LocalDateTime.now(), 4,
                WouldHave.evalError(9_000L));

        PdpAuditLog p = ledgerRow();
        assertThat(p.getWouldDecision()).isEqualTo(WouldHave.ERROR);
        assertThat(p.getWouldReason()).isEqualTo(WouldHave.CHECK_FAILED);
        assertThat(p.getWouldDurationUs()).isEqualTo(9);
        assertThat(p.getPdpDecision()).isEqualTo("ALLOW");
    }

    @Test
    @DisplayName("a dashboard tool run that went ahead in Watch only: one INTENT row, a success On would have refused, "
            + "stamped Watch only, never the inputs, never in the ledger")
    void sideDoorWatched() {
        audit.auditIntentSideDoorWatched("amitdev.local", "broker", "place_order", "TOOL", "tools/call", "127.0.0.1",
                "http://localhost:8899");

        GatewayAuditLog row = gatewayRow();
        assertThat(row.getEventType()).isEqualTo(AuditEventType.INTENT_SIDE_DOOR_WATCHED);
        assertThat(row.getModule()).isEqualTo(AuditModule.INTENT);
        assertThat(row.getStatus()).isEqualTo(AuditStatus.SUCCESS);
        assertThat(row.getSeverity()).isEqualTo(AuditSeverity.INFO);
        assertThat(row.getWouldDecision()).isEqualTo("DENY");
        assertThat(row.getIntentMode()).isEqualTo("WATCH");
        assertThat(row.getRunId()).as("not part of any person's request").isNull();
        assertThat(row.getServerName()).isEqualTo("broker");
        assertThat(row.getCapabilityName()).isEqualTo("place_order");
        assertThat(row.getRequestPayload().size()).isEqualTo(3);
        assertThat(row.getRequestPayload().path("operation").asText()).isEqualTo("tools/call");
        assertThat(row.getComment()).isEqualTo("A direct tool run from the dashboard went ahead in Watch only; with "
                + "task checks on it would have been refused");
        verifyNoInteractions(ledger);
    }

    @Test
    @DisplayName("a watched resource read and any other action get their own plain comment; long values are cut")
    void sideDoorWatchedComments() {
        audit.auditIntentSideDoorWatched("t", "s".repeat(300), "n".repeat(400), "RESOURCE", "resources/read",
                "1".repeat(100), "o".repeat(1000));
        GatewayAuditLog row = gatewayRow();
        assertThat(row.getComment()).isEqualTo("A direct resource read from the dashboard went ahead in Watch only; "
                + "with task checks on it would have been refused");
        assertThat(row.getServerName()).hasSize(128);
        assertThat(row.getCapabilityName()).hasSize(256);
        assertThat(row.getSourceIp()).hasSize(64);
        assertThat(row.getRequestPayload().path("origin").asText()).hasSize(256);

        GatewayAuditLogRepository other = mock(GatewayAuditLogRepository.class);
        new GatewayAuditService(other, ledger).auditIntentSideDoorWatched(null, null, null, null, "somethingNew",
                "127.0.0.1", null);
        ArgumentCaptor<GatewayAuditLog> action = ArgumentCaptor.forClass(GatewayAuditLog.class);
        verify(other).save(action.capture());
        assertThat(action.getValue().getComment()).isEqualTo("A dashboard action went ahead in Watch only; with task "
                + "checks on it would have been refused");
        assertThat(action.getValue().getWsTenantName()).isEqualTo("system");
    }
}
