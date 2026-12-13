package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.common.crypto.KnownSecrets;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.capability.service.McpCapabilityRegistrar;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.repository.GatewayMcpServerSessionRepository;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.repository.GatewayServerConfigRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.context.ApplicationEventPublisher;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * A server's connect, re-list and disconnect records file under the server's own tenant. Startup, the re-list
 * thread and shutdown carry no tenant of their own; before, their records fell to "system", where the tenant's
 * admins can't see them.
 */
class McpSessionManagerTenantTest {

    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final McpSessionManager manager = new McpSessionManager(audit, mock(McpCapabilityRegistrar.class),
            mock(GatewayMcpServerSessionRepository.class), mock(ApplicationEventPublisher.class),
            mock(GatewayServerConfigRepository.class));
    private final List<String> tenantsSeen = new ArrayList<>();

    @AfterEach
    void reset() {
        TenantContext.clear();
        KnownSecrets.forgetAllForTests();
    }

    private static McpServerConfig config() {
        McpServerConfig config = new McpServerConfig();
        config.setUrl("http://localhost:11010/mcp/");
        config.setHeaders(Map.of());
        return config;
    }

    @Test
    @DisplayName("a connect that fails at startup is recorded under the server's tenant, and the thread is left clean")
    void startupFailureFilesUnderTheServersTenant() {
        doAnswer(inv -> tenantsSeen.add(TenantContext.get())).when(audit)
                .auditClientSessionInitFailed(any(), anyString(), anyString(), anyLong());
        try (StubbedMcpClient server = new StubbedMcpClient(List.of())) {
            when(server.client.initialize()).thenThrow(new RuntimeException("HTTP 401"));
            assertThatThrownBy(() -> manager.connect("broker", config(), "amitdev.local"))
                    .isInstanceOf(RuntimeException.class);
        }
        assertThat(tenantsSeen).containsExactly("amitdev.local");
        assertThat(TenantContext.get()).as("startup thread left as it was").isNull();
    }

    @Test
    @DisplayName("a request's own tenant is put back after the connect")
    void requestTenantIsRestored() throws Exception {
        TenantContext.set("other.tenant");
        try (StubbedMcpClient server = new StubbedMcpClient(List.of(StubbedMcpClient.tool("GET_QUOTE", Map.of())))) {
            doAnswer(inv -> tenantsSeen.add(TenantContext.get())).when(audit)
                    .auditClientToolsListFetched(any(), anyString(), org.mockito.ArgumentMatchers.anyInt(), any(), anyLong());
            manager.connect("broker", config(), "amitdev.local");
        }
        assertThat(tenantsSeen).containsExactly("amitdev.local");
        assertThat(TenantContext.get()).isEqualTo("other.tenant");
    }

    @Test
    @DisplayName("a re-list after a change notice records under the session's tenant, off any request thread")
    void relistFilesUnderTheSessionsTenant() throws Exception {
        McpSession session;
        try (StubbedMcpClient server = new StubbedMcpClient(List.of(StubbedMcpClient.tool("GET_QUOTE", Map.of())))) {
            manager.connect("broker", config(), "amitdev.local");
            session = manager.getSession("broker");
            doAnswer(inv -> tenantsSeen.add(TenantContext.get())).when(audit)
                    .auditClientNotificationReceived(any(), anyString(), anyString());
            manager.relistAfterNotice("broker", session, List.of(McpSessionManager.TOOLS_CHANGED));
        }
        assertThat(tenantsSeen).containsExactly("amitdev.local");
        assertThat(TenantContext.get()).isNull();
    }

    @Test
    @DisplayName("a disconnect records under the session's tenant")
    void disconnectFilesUnderTheSessionsTenant() throws Exception {
        try (StubbedMcpClient server = new StubbedMcpClient(List.of(StubbedMcpClient.tool("GET_QUOTE", Map.of())))) {
            manager.connect("broker", config(), "amitdev.local");
        }
        doAnswer(inv -> tenantsSeen.add(TenantContext.get())).when(audit)
                .auditClientSessionDisconnectedSync(any(), anyString());
        manager.disconnect("broker");
        assertThat(tenantsSeen).containsExactly("amitdev.local");
        assertThat(TenantContext.get()).isNull();
    }
}
