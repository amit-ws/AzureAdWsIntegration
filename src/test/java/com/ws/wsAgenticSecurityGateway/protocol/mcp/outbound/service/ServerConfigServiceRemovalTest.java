package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.service;

import com.ws.wsAgenticSecurityGateway.common.crypto.TestCrypto;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilityOwnerRemovedEvent;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSessionManager;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.dto.ServerConfigRequest;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.entity.GatewayServerConfigEntity;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.repository.GatewayServerConfigRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Only an admin's delete marks what a server declared as removed (engine M2, design decision 7): an update, a
 * disable, a reconnect or a disconnect leaves those records as they are.
 */
class ServerConfigServiceRemovalTest {

    private final GatewayServerConfigRepository repo = mock(GatewayServerConfigRepository.class);
    private final McpSessionManager sessionManager = mock(McpSessionManager.class);
    private final List<Object> published = new ArrayList<>();
    private final ServerConfigService service = new ServerConfigService(repo, sessionManager,
            mock(GatewayAuditService.class), TestCrypto.crypto(),
            new ObjectMapper(), published::add);

    @BeforeEach
    void setUp() {
        TenantContext.set("acme");
        GatewayServerConfigEntity entity = GatewayServerConfigEntity.builder().wsTenantName("acme")
                .serverName("tools").type("http").url("https://tools.example/mcp").enabled(true).autoConnect(true)
                .timeoutSeconds(30).build();
        when(repo.findByServerNameAndWsTenantName(eq("tools"), anyString())).thenReturn(Optional.of(entity));
        when(repo.save(any(GatewayServerConfigEntity.class))).thenAnswer(i -> i.getArgument(0));
        when(sessionManager.isConnected(anyString())).thenReturn(true);
    }

    @AfterEach
    void clear() {
        TenantContext.clear();
    }

    @Test
    void anAdminDeleteMarksTheServerRemoved() {
        service.deleteServerConfig("tools");

        assertThat(published).singleElement().isInstanceOfSatisfying(CapabilityOwnerRemovedEvent.class, e -> {
            assertThat(e.tenant()).isEqualTo("acme");
            assertThat(e.protocol()).isEqualTo("MCP");
            assertThat(e.owner()).isEqualTo("tools");
            assertThat(e.sequence()).isPositive();
            assertThat(e.removedAt()).isNotNull();
        });
    }

    @Test
    void anUpdateADisableOrAReconnectMarksNothing() {
        service.updateServerConfig("tools", ServerConfigRequest.builder().timeoutSeconds(45).build());
        service.reconnectServer("tools");
        service.setEnabled("tools", false);

        assertThat(published).noneMatch(e -> e instanceof CapabilityOwnerRemovedEvent);
    }
}
