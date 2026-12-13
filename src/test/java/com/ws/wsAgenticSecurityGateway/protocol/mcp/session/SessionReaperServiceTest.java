package com.ws.wsAgenticSecurityGateway.protocol.mcp.session;

import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentSessionEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayAgentSessionRepository;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.InOrder;
import org.springframework.context.ApplicationEventPublisher;

import java.time.LocalDateTime;
import java.util.List;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * When the gateway closes an idle session it says so, so the session door forgets the id too (engine plan, M0b
 * step 11): before, the id stayed usable at the door with no agent behind it.
 */
class SessionReaperServiceTest {

    private final GatewayAgentSessionRepository sessions = mock(GatewayAgentSessionRepository.class);
    private final AgentRegistryService registry = mock(AgentRegistryService.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final ApplicationEventPublisher events = mock(ApplicationEventPublisher.class);

    private SessionReaperService reaper() {
        SessionLifecycleProperties properties = new SessionLifecycleProperties();
        properties.setIdleTimeoutMinutes(10);
        return new SessionReaperService(sessions, registry, audit, properties, events);
    }

    @Test
    @DisplayName("an idle session is closed, recorded, and then announced as ended so the door forgets it")
    void idleSessionIsAnnouncedAsEnded() {
        GatewayAgentSessionEntity idle = GatewayAgentSessionEntity.builder()
                .sessionId("s-9")
                .connectedAt(LocalDateTime.now().minusMinutes(25))
                .lastRequestAt(LocalDateTime.now().minusMinutes(20))
                .build();
        when(sessions.findStaleConnectedSessions(any())).thenReturn(List.of(idle));

        reaper().reapIdleSessions();

        InOrder order = inOrder(sessions, registry, audit, events);
        order.verify(sessions).markDisconnected("s-9");
        order.verify(registry).disconnectSession("s-9");
        order.verify(audit).auditServerSessionIdleReaped(eq("s-9"), isNull(), anyLong());
        order.verify(events).publishEvent(new McpSessionEndedEvent("s-9"));
    }

    @Test
    @DisplayName("with no idle session nothing is announced")
    void nothingIdleNothingAnnounced() {
        when(sessions.findStaleConnectedSessions(any())).thenReturn(List.of());

        reaper().reapIdleSessions();

        verify(events, never()).publishEvent(any(Object.class));
    }
}
