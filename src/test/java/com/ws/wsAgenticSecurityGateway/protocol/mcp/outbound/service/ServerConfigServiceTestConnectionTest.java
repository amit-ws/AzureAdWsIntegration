package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.service;

import com.ws.wsAgenticSecurityGateway.common.crypto.TestCrypto;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpServerConfig;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSessionManager;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.dto.ServerConfigRequest;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.dto.ServerConfigTestResponse;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.entity.GatewayServerConfigEntity;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.repository.GatewayServerConfigRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Keys from the gateway's own settings ({@code ${env:...}}) go only to a saved server's own saved address (engine plan,
 * build order step 4). Test Connection on an unsaved form that names one, in its address, headers or settings, is
 * refused before anything is sent and the refusal is recorded; testing a saved server still fills them in, for its
 * saved address only.
 */
class ServerConfigServiceTestConnectionTest {

    // Set in every environment the tests run in, so the saved test's fill-in can be checked against the real value.
    private static final String KEY = "PATH";

    private final GatewayServerConfigRepository repo = mock(GatewayServerConfigRepository.class);
    private final McpSessionManager sessionManager = mock(McpSessionManager.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final SecretCryptoService crypto = TestCrypto.crypto();
    private final ObjectMapper json = new ObjectMapper();
    private final ServerConfigService service =
            new ServerConfigService(repo, sessionManager, audit, crypto, json, event -> { });

    @BeforeEach
    void setUp() throws Exception {
        TenantContext.set("acme");
        when(sessionManager.probe(any())).thenReturn(new McpSessionManager.ProbeResult(12, "srv", "1.0", 3, 0, 0));
    }

    @AfterEach
    void clear() {
        TenantContext.clear();
    }

    private static ServerConfigRequest.ServerConfigRequestBuilder form() {
        return ServerConfigRequest.builder().serverName("new-server").type("http").url("https://tools.example.com/mcp");
    }

    @Test
    void anUnsavedTestThatNamesAKeyIsRefusedBeforeAnythingIsSent() throws Exception {
        List<ServerConfigRequest> naming = List.of(
                form().headers(Map.of("Authorization", "Bearer ${env:" + KEY + "}")).build(),
                form().headers(Map.of("${env:" + KEY + "}", "x")).build(),
                form().url("https://tools.example.com/mcp?apikey=${env:" + KEY + "}").build(),
                form().serverConfig(Map.of("auth", Map.of("token", List.of("${env:" + KEY + "}")))).build());
        for (ServerConfigRequest request : naming) {
            assertThatThrownBy(() -> service.testConnection(request))
                    .isInstanceOf(IllegalArgumentException.class)
                    .hasMessage(ServerConfigService.UNSAVED_TEST_NAMES_A_KEY);
        }
        verify(sessionManager, never()).probe(any());
        verify(audit, org.mockito.Mockito.times(4)).auditServerConfigTested(eq("new-server"), anyString(), eq(false),
                contains("Test refused: it named a key from the gateway's settings"));
    }

    @Test
    void anUnsavedTestSendsWhatWasTypedAndNothingMore() throws Exception {
        ServerConfigTestResponse r = service.testConnection(
                form().headers(Map.of("Authorization", "Bearer typed-in-for-this-test")).build());

        assertThat(r.isOk()).isTrue();
        ArgumentCaptor<McpServerConfig> sent = ArgumentCaptor.forClass(McpServerConfig.class);
        verify(sessionManager).probe(sent.capture());
        assertThat(sent.getValue().getUrl()).isEqualTo("https://tools.example.com/mcp");
        assertThat(sent.getValue().getHeaders()).containsExactly(Map.entry("Authorization", "Bearer typed-in-for-this-test"));
    }

    @Test
    void aSavedServerStillGetsItsKeyAtItsOwnSavedAddress() throws Exception {
        GatewayServerConfigEntity saved = GatewayServerConfigEntity.builder()
                .serverName("broker").type("http").url("http://127.0.0.1:11010/mcp")
                .headers(json.valueToTree(Map.of("X-Api-Key", "${env:" + KEY + "}")))
                .timeoutSeconds(30).wsTenantName("acme").build();
        when(repo.findByServerNameAndWsTenantName("broker", "acme")).thenReturn(Optional.of(saved));

        ServerConfigTestResponse r = service.testConnection("broker");

        assertThat(r.isOk()).isTrue();
        ArgumentCaptor<McpServerConfig> sent = ArgumentCaptor.forClass(McpServerConfig.class);
        verify(sessionManager).probe(sent.capture());
        assertThat(sent.getValue().getUrl()).isEqualTo("http://127.0.0.1:11010/mcp");
        assertThat(sent.getValue().getHeaders()).containsEntry("X-Api-Key", System.getenv(KEY));
    }
}
