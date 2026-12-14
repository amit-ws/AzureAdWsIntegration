package com.ws.wsAgenticSecurityGateway.protocol.mcp.inbound;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayAgentSessionRepository;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilityRegistryChangedEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import io.modelcontextprotocol.common.McpTransportContext;
import io.modelcontextprotocol.server.McpServerFeatures;
import io.modelcontextprotocol.server.McpStatelessServerFeatures;
import io.modelcontextprotocol.server.McpStatelessSyncServer;
import io.modelcontextprotocol.server.McpSyncServer;
import io.modelcontextprotocol.server.McpSyncServerExchange;
import io.modelcontextprotocol.server.transport.HttpServletStatelessServerTransport;
import io.modelcontextprotocol.server.transport.HttpServletStreamableServerTransportProvider;
import io.modelcontextprotocol.spec.McpSchema;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.lang.reflect.Field;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * No output schema reaches agents before M5 (M2 Stage 6, O7). The library makes a tool's answer carry a structured
 * part only when the listed tool has an output schema, and turns a text-only answer into an error otherwise. The doors
 * list none, even for a tool whose server declares one, so its text-only answer reaches the agent as that text.
 * The stdio door lists tools through the same {@link ListedTool} at startup.
 */
class DoorsListNoOutputSchemaTest {

    private final CapabilityRegistryService registry = new CapabilityRegistryService();
    private final ToolCallOrchestrator orchestrator = mock(ToolCallOrchestrator.class);
    private final McpSyncServer httpServer = mock(McpSyncServer.class);
    private final McpStatelessSyncServer statelessServer = mock(McpStatelessSyncServer.class);
    private HttpMcpServerInitializer httpDoor;
    private StatelessMcpServerInitializer statelessDoor;

    private static final McpSchema.CallToolResult TEXT_ONLY =
            new McpSchema.CallToolResult(List.of(new McpSchema.TextContent("Order 42 placed")), false);

    @BeforeEach
    void setUp() throws Exception {
        httpDoor = new HttpMcpServerInitializer(mock(HttpServletStreamableServerTransportProvider.class), registry,
                orchestrator, mock(AgentRegistryService.class), mock(GatewayAuditService.class),
                mock(GatewayAgentSessionRepository.class), new ObjectMapper());
        set(httpDoor, "server", httpServer);
        statelessDoor = new StatelessMcpServerInitializer(mock(HttpServletStatelessServerTransport.class), registry,
                orchestrator, mock(StatelessIdentityService.class), new ObjectMapper());
        set(statelessDoor, "server", statelessServer);

        registry.registerServerCapabilities("broker", List.of(CapabilityDescriptor.builder()
                .publicName("broker_place_order").originalName("place_order").serverConfigName("broker")
                .type(CapabilityDescriptor.CapabilityType.TOOL).description("Place an order")
                .inputSchema("{\"type\":\"object\",\"properties\":{\"symbol\":{\"type\":\"string\"}}}").build()));
        CapabilityRegistryChangedEvent changed = new CapabilityRegistryChangedEvent("SERVER_CONNECTED", "broker");
        httpDoor.onCapabilityRegistryChanged(changed);
        statelessDoor.onCapabilityRegistryChanged(changed);
    }

    private static void set(Object target, String field, Object value) throws Exception {
        Field f = target.getClass().getDeclaredField(field);
        f.setAccessible(true);
        f.set(target, value);
    }

    @Test
    @DisplayName("the registry keeps no output schema for a tool, so no door can list one")
    void registryKeepsNone() {
        assertThat(Arrays.stream(CapabilityDescriptor.class.getDeclaredFields()).map(Field::getName))
                .noneMatch(name -> name.toLowerCase().contains("outputschema"));
        McpSchema.Tool listed = ListedTool.of(registry.lookupByPublicName("broker_place_order").orElseThrow());
        assertThat(listed.outputSchema()).isNull();
        assertThat(listed.name()).isEqualTo("broker_place_order");
        assertThat(listed.inputSchema().properties()).containsKey("symbol");
    }

    @Test
    @DisplayName("the HTTP door lists no output schema, and a text-only answer comes back through it as that text")
    void httpDoor() {
        ArgumentCaptor<McpServerFeatures.SyncToolSpecification> spec =
                ArgumentCaptor.forClass(McpServerFeatures.SyncToolSpecification.class);
        verify(httpServer, atLeastOnce()).addTool(spec.capture());
        assertThat(spec.getValue().tool().outputSchema()).isNull();

        McpSyncServerExchange exchange = mock(McpSyncServerExchange.class);
        when(exchange.transportContext()).thenReturn(McpTransportContext.EMPTY);
        when(orchestrator.orchestrate(any(), eq("broker_place_order"), any())).thenReturn(TEXT_ONLY);
        McpSchema.CallToolResult answer = spec.getValue().callHandler().apply(exchange,
                new McpSchema.CallToolRequest("broker_place_order", Map.of("symbol", "ACME")));
        assertThat(answer.content()).containsExactly(new McpSchema.TextContent("Order 42 placed"));
        assertThat(answer.isError()).isFalse();
        assertThat(answer.structuredContent()).isNull();
    }

    @Test
    @DisplayName("the stateless door lists no output schema")
    void statelessDoor() {
        ArgumentCaptor<McpStatelessServerFeatures.SyncToolSpecification> spec =
                ArgumentCaptor.forClass(McpStatelessServerFeatures.SyncToolSpecification.class);
        verify(statelessServer, atLeastOnce()).addTool(spec.capture());
        assertThat(spec.getValue().tool().outputSchema()).isNull();
    }
}
