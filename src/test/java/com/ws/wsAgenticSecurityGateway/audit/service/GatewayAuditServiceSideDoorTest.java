package com.ws.wsAgenticSecurityGateway.audit.service;

import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditModule;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditSeverity;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.slf4j.MDC;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * The side-door record (intent-authZ MVP, piece 14): one INTENT row per refused dashboard tool run or resource read,
 * naming the server, the tool or resource and where the call came from, never its inputs. Every value from the request
 * is cut to its column, so the row can't fail to save. Never written to the policy decision ledger.
 */
class GatewayAuditServiceSideDoorTest {

    private final GatewayAuditLogRepository repository = mock(GatewayAuditLogRepository.class);
    private final PdpAuditLogRepository ledger = mock(PdpAuditLogRepository.class);
    private final GatewayAuditService audit = new GatewayAuditService(repository, ledger);

    @AfterEach
    void clear() {
        TenantContext.clear();
        MDC.clear();
    }

    private GatewayAuditLog saved() {
        ArgumentCaptor<GatewayAuditLog> row = ArgumentCaptor.forClass(GatewayAuditLog.class);
        verify(repository).save(row.capture());
        return row.getValue();
    }

    @Test
    @DisplayName("a refused tool run: one INTENT row, DENIED, WARN, the door and operation, never the inputs")
    void row_shape_neverInputs() {
        audit.auditIntentSideDoorRefused("amitdev.local", "broker", "place_order", "TOOL", "tools/call",
                "127.0.0.1", "http://localhost:8899");
        GatewayAuditLog row = saved();

        assertThat(row.getEventType()).isEqualTo(AuditEventType.INTENT_SIDE_DOOR_REFUSED);
        assertThat(row.getModule()).isEqualTo(AuditModule.INTENT);
        assertThat(row.getStatus()).isEqualTo(AuditStatus.DENIED);
        assertThat(row.getSeverity()).isEqualTo(AuditSeverity.WARN);
        assertThat(row.getWsTenantName()).isEqualTo("amitdev.local");
        assertThat(row.getServerName()).isEqualTo("broker");
        assertThat(row.getCapabilityName()).isEqualTo("place_order");
        assertThat(row.getCapabilityType()).isEqualTo("TOOL");
        assertThat(row.getProtocol()).isEqualTo("MCP");
        assertThat(row.getProtocolMethod()).isEqualTo("intent/side-door");
        assertThat(row.getSourceIp()).isEqualTo("127.0.0.1");
        assertThat(row.getCorrelationId()).isNotBlank();
        assertThat(row.getRequestPayload().path("door").asText()).isEqualTo("dashboard");
        assertThat(row.getRequestPayload().path("operation").asText()).isEqualTo("tools/call");
        assertThat(row.getRequestPayload().path("origin").asText()).isEqualTo("http://localhost:8899");
        assertThat(row.getRequestPayload().size()).isEqualTo(3);
        assertThat(row.getComment()).isEqualTo("A direct tool run from the dashboard was refused: task checks are on");
        verifyNoInteractions(ledger);
    }

    @Test
    @DisplayName("a refused resource read, and any other refused action, get their own plain comment")
    void comments() {
        audit.auditIntentSideDoorRefused("t", "broker", "demo://x", "RESOURCE", "resources/read", "127.0.0.1", null);
        GatewayAuditLog row = saved();
        assertThat(row.getComment()).isEqualTo(
                "A direct resource read from the dashboard was refused: task checks are on");
        assertThat(row.getRequestPayload().path("origin").asText()).isEmpty();

        GatewayAuditLogRepository otherRepository = mock(GatewayAuditLogRepository.class);
        new GatewayAuditService(otherRepository, ledger)
                .auditIntentSideDoorRefused("t", null, null, null, "somethingNew", "127.0.0.1", null);
        ArgumentCaptor<GatewayAuditLog> action = ArgumentCaptor.forClass(GatewayAuditLog.class);
        verify(otherRepository).save(action.capture());
        assertThat(action.getValue().getComment()).isEqualTo("A dashboard action was refused: task checks are on");
        assertThat(action.getValue().getCapabilityType()).isNull();
        assertThat(action.getValue().getRequestPayload().path("operation").asText()).isEqualTo("somethingNew");
    }

    @Test
    @DisplayName("long values from the request are cut to their columns, so the row always saves")
    void longValues_cutToColumns() {
        audit.auditIntentSideDoorRefused("t".repeat(300), "s".repeat(300), "n".repeat(400), "TOOL", "tools/call",
                "1".repeat(100), "o".repeat(1000));
        GatewayAuditLog row = saved();
        assertThat(row.getWsTenantName()).hasSize(255);
        assertThat(row.getServerName()).hasSize(128);
        assertThat(row.getCapabilityName()).hasSize(256);
        assertThat(row.getSourceIp()).hasSize(64);
        assertThat(row.getRequestPayload().path("origin").asText()).hasSize(256);
    }

    @Test
    @DisplayName("with no tenant named, the row falls back to the system tenant (never fails)")
    void noTenant_fallsBackToSystem() {
        audit.auditIntentSideDoorRefused(null, "broker", "place_order", "TOOL", "tools/call", "127.0.0.1", null);
        assertThat(saved().getWsTenantName()).isEqualTo("system");
    }
}
