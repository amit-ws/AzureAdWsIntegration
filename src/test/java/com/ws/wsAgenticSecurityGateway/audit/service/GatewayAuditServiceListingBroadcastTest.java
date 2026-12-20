package com.ws.wsAgenticSecurityGateway.audit.service;

import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

/**
 * Build order step 41: when what agents are shown for a tool changes because a label was approved or changed, the doors
 * work out every server's listings again and tell the agents. That notice has no one server, and its record is kept
 * all the same (it was lost before: the record couldn't be written without a server's name).
 */
class GatewayAuditServiceListingBroadcastTest {

    private final GatewayAuditLogRepository repository = mock(GatewayAuditLogRepository.class);
    private final GatewayAuditService audit = new GatewayAuditService(repository, mock(PdpAuditLogRepository.class));

    private GatewayAuditLog broadcast(String reason, String server) {
        audit.auditNotificationBroadcast(reason, server, 0, 1, 0, 0, 0, 0, 0, 0, 0, true, false, false,
                List.of("news"));
        ArgumentCaptor<GatewayAuditLog> row = ArgumentCaptor.forClass(GatewayAuditLog.class);
        verify(repository).save(row.capture());
        return row.getValue();
    }

    @Test
    @DisplayName("a notice for every server is recorded without a server, with what changed and who was told")
    void everyServer() {
        GatewayAuditLog r = broadcast("labels changed", null);
        assertThat(r.getEventType()).isEqualTo(AuditEventType.REGISTRY_NOTIFICATION_BROADCAST);
        assertThat(r.getServerName()).isNull();
        assertThat(r.getRequestPayload().toString()).isEqualTo("{\"reason\":\"labels changed\",\"changes\":{"
                + "\"tools\":{\"added\":0,\"updated\":1,\"removed\":0},"
                + "\"prompts\":{\"added\":0,\"updated\":0,\"removed\":0},"
                + "\"resources\":{\"added\":0,\"updated\":0,\"removed\":0}},"
                + "\"notificationsSent\":[\"tools\"],\"notifiedAgents\":[\"news\"]}");
    }

    @Test
    @DisplayName("a notice for one server names it, as before")
    void oneServer() {
        GatewayAuditLog r = broadcast("tools changed", "broker");
        assertThat(r.getServerName()).isEqualTo("broker");
        assertThat(r.getRequestPayload().toString())
                .startsWith("{\"reason\":\"tools changed\",\"serverConfigName\":\"broker\",\"changes\":{");
    }

    @Test
    @DisplayName("a notice without a reason is recorded too")
    void noReason() {
        GatewayAuditLog r = broadcast(null, null);
        assertThat(r.getRequestPayload().toString()).startsWith("{\"changes\":{");
    }
}
