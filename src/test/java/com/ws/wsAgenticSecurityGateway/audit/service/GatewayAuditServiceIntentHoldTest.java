package com.ws.wsAgenticSecurityGateway.audit.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditModule;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditSeverity;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * The hold record (intent-authZ MVP, piece 8): one gateway audit row per hold outcome, in the INTENT module, naming the
 * hold and nothing about the call's arguments or the person's words. Never written to the policy decision ledger.
 */
class GatewayAuditServiceIntentHoldTest {

    private final GatewayAuditLogRepository repository = mock(GatewayAuditLogRepository.class);
    private final PdpAuditLogRepository ledger = mock(PdpAuditLogRepository.class);
    private final GatewayAuditService audit = new GatewayAuditService(repository, ledger);

    private GatewayAuditLog write(AuditEventType type, String correlationId, String protocol) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("holdId", "4b1c0a2e-0000-4000-8000-000000000001");
        payload.put("outcome", "HELD");
        payload.put("kind", "CALL");
        payload.put("taskId", "7cc06588-0000-4000-8000-000000000002");
        LocalDateTime at = LocalDateTime.of(2026, 11, 29, 15, 30);
        audit.auditIntentHold(type, "amitdev.local", "trace-1", correlationId, "session-1", "advisor",
                "alphavantage_GLOBAL_QUOTE", "TOOL", "alphavantage", protocol, -33020, payload,
                "Held for the person's approval (ref 4b1c0a2e-0000-4000-8000-000000000001).", at, 7,
                RunStamp.inState("ON"));
        ArgumentCaptor<GatewayAuditLog> saved = ArgumentCaptor.forClass(GatewayAuditLog.class);
        verify(repository).save(saved.capture());
        return saved.getValue();
    }

    @Test
    @DisplayName("a held step: one INTENT row, DENIED, with the hold's reference and the agent's reply")
    void created() {
        GatewayAuditLog row = write(AuditEventType.INTENT_HOLD_CREATED, "corr-1", "MCP");

        assertThat(row.getEventType()).isEqualTo(AuditEventType.INTENT_HOLD_CREATED);
        assertThat(row.getModule()).isEqualTo(AuditModule.INTENT);
        assertThat(row.getStatus()).isEqualTo(AuditStatus.DENIED);
        assertThat(row.getSeverity()).isEqualTo(AuditSeverity.WARN);
        assertThat(row.getWsTenantName()).isEqualTo("amitdev.local");
        assertThat(row.getTraceId()).isEqualTo("trace-1");
        assertThat(row.getCorrelationId()).isEqualTo("corr-1");
        assertThat(row.getSessionId()).isEqualTo("session-1");
        assertThat(row.getAgentName()).isEqualTo("advisor");
        assertThat(row.getCapabilityName()).isEqualTo("alphavantage_GLOBAL_QUOTE");
        assertThat(row.getCapabilityType()).isEqualTo("TOOL");
        assertThat(row.getServerName()).isEqualTo("alphavantage");
        assertThat(row.getProtocol()).isEqualTo("MCP");
        assertThat(row.getProtocolMethod()).isEqualTo("intent/hold");
        assertThat(row.getErrorCode()).isEqualTo(-33020);
        assertThat(row.getComment()).contains("ref 4b1c0a2e");
        assertThat(row.getTimestamp()).isEqualTo(LocalDateTime.of(2026, 11, 29, 15, 30));
        assertThat(row.getEventSequence()).isEqualTo(7);

        JsonNode payload = row.getRequestPayload();
        List<String> fields = new ArrayList<>();
        payload.fieldNames().forEachRemaining(fields::add);
        assertThat(fields).containsExactly("holdId", "outcome", "kind", "taskId");
        verifyNoInteractions(ledger);
    }

    @Test
    @DisplayName("a reused hold is information only; a missing protocol or correlation id is filled in")
    void reusedAndDefaults() {
        GatewayAuditLog row = write(AuditEventType.INTENT_HOLD_REUSED, null, null);
        assertThat(row.getSeverity()).isEqualTo(AuditSeverity.INFO);
        assertThat(row.getProtocol()).isEqualTo("MCP");
        assertThat(row.getCorrelationId()).isNotBlank();
    }

    @Test
    @DisplayName("build order step 71: a step answered with the approved result is a success, information only")
    void served() {
        GatewayAuditLog row = write(AuditEventType.INTENT_HOLD_SERVED, "corr-2", "MCP");
        assertThat(row.getStatus()).isEqualTo(com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus.SUCCESS);
        assertThat(row.getSeverity()).isEqualTo(AuditSeverity.INFO);
        assertThat(row.getEventType()).isEqualTo(AuditEventType.INTENT_HOLD_SERVED);
    }

    @Test
    @DisplayName("piece 9: the person's answer is one INTENT row naming who answered, in the hold's tenant and trace, "
            + "with ids and codes only")
    void approval() {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("holdId", "4b1c0a2e-0000-4000-8000-000000000001");
        payload.put("answer", "APPROVE");
        payload.put("runCorrelationId", "corr-run");
        LocalDateTime at = LocalDateTime.of(2026, 11, 29, 19, 5);
        audit.auditIntentApproval(AuditEventType.INTENT_HOLD_ANSWERED, AuditStatus.SUCCESS, "amitdev.local",
                "trace-held", "corr-run", "amit", "person-sub", "alphavantage_GLOBAL_QUOTE", "alphavantage", payload,
                "The person approved this action", at, RunStamp.NONE);
        ArgumentCaptor<GatewayAuditLog> saved = ArgumentCaptor.forClass(GatewayAuditLog.class);
        verify(repository).save(saved.capture());
        GatewayAuditLog row = saved.getValue();

        assertThat(row.getEventType()).isEqualTo(AuditEventType.INTENT_HOLD_ANSWERED);
        assertThat(row.getModule()).isEqualTo(AuditModule.INTENT);
        assertThat(row.getStatus()).isEqualTo(AuditStatus.SUCCESS);
        assertThat(row.getSeverity()).isEqualTo(AuditSeverity.INFO);
        assertThat(row.getWsTenantName()).isEqualTo("amitdev.local");
        assertThat(row.getTraceId()).isEqualTo("trace-held");
        assertThat(row.getCorrelationId()).isEqualTo("corr-run");
        assertThat(row.getUserIdentity()).isEqualTo("amit");
        assertThat(row.getAuthIdentity()).isEqualTo("person-sub");
        assertThat(row.getTokenType()).isEqualTo("HUMAN_DELEGATED");
        assertThat(row.getSessionId()).isNull();
        assertThat(row.getCapabilityName()).isEqualTo("alphavantage_GLOBAL_QUOTE");
        assertThat(row.getCapabilityType()).isEqualTo("TOOL");
        assertThat(row.getServerName()).isEqualTo("alphavantage");
        assertThat(row.getProtocolMethod()).isEqualTo("intent/approval");
        assertThat(row.getTimestamp()).isEqualTo(at);
        List<String> fields = new ArrayList<>();
        row.getRequestPayload().fieldNames().forEachRemaining(fields::add);
        assertThat(fields).containsExactly("holdId", "answer", "runCorrelationId");
        verifyNoInteractions(ledger);
    }

    @Test
    @DisplayName("piece 9: a refused answer or a failed run is a warning; with no person named, no identity is set")
    void approvalRefusedAndRun() {
        audit.auditIntentApproval(AuditEventType.INTENT_HOLD_RUN, AuditStatus.FAILURE, "amitdev.local", null, null,
                null, null, null, null, Map.of("outcome", "FAILED"), "The approved action didn't go through",
                LocalDateTime.now(), RunStamp.inState("ON"));
        ArgumentCaptor<GatewayAuditLog> saved = ArgumentCaptor.forClass(GatewayAuditLog.class);
        verify(repository).save(saved.capture());
        GatewayAuditLog row = saved.getValue();
        assertThat(row.getSeverity()).isEqualTo(AuditSeverity.WARN);
        assertThat(row.getStatus()).isEqualTo(AuditStatus.FAILURE);
        assertThat(row.getTokenType()).isNull();
        assertThat(row.getCapabilityType()).isNull();
        assertThat(row.getCorrelationId()).isNotBlank();
    }
}
