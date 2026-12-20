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
 * No output schema reaches agents unless an admin approved it (M2 Stage 6, O7; build order step 41). The library makes
 * a tool's answer carry a structured part only when the listed tool has an output schema, and turns a text-only answer
 * into an error otherwise. Without a listing that says so, the doors list none, even for a tool whose server declares
 * one, so its text-only answer reaches the agent as that text. With one (the gateway's approved wording), a door lists
 * what it shows, and lists a tool again when what it shows changes. The stdio door lists tools through the same
 * {@link ListedTool} at startup.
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
    @DisplayName("as a tool declares itself, a door lists no title and no output schema, even when it declares them")
    void plainListsNone() {
        CapabilityDescriptor declared = CapabilityDescriptor.builder().publicName("broker_place_order")
                .originalName("place_order").serverConfigName("broker").type(CapabilityDescriptor.CapabilityType.TOOL)
                .title("Place order").description("Place an order")
                .inputSchema("{\"type\":\"object\",\"properties\":{\"symbol\":{\"type\":\"string\"}}}")
                .outputSchema("{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"string\"}}}").build();
        McpSchema.Tool listed = ListedTool.of(declared);
        assertThat(listed.outputSchema()).isNull();
        assertThat(listed.title()).isNull();
        assertThat(listed.name()).isEqualTo("broker_place_order");
        assertThat(listed.description()).isEqualTo("Place an order");
        assertThat(listed.inputSchema().properties()).containsKey("symbol");
        assertThat(ListedTool.of(registry.lookupByPublicName("broker_place_order").orElseThrow()).outputSchema())
                .isNull();
    }

    /** A listing as the gateway's approved wording gives it: an approved title, description and output schema. */
    private static final ToolListing APPROVED = d -> new ToolListing.View("Place order", "Places an order.",
            d.getInputSchema(), "{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"string\"}}}");

    @Test
    @DisplayName("Build order step 41: the HTTP door lists what the listing shows, again only when that changes, and "
            + "tells agents the list changed")
    void httpDoorListsWhatTheListingShows() {
        org.mockito.Mockito.clearInvocations(httpServer);
        httpDoor.setToolListing(APPROVED);
        httpDoor.onToolListingChanged(new com.ws.wsAgenticSecurityGateway.capabilityRegistry.event
                .ToolListingChangedEvent("labels changed", null));
        ArgumentCaptor<McpServerFeatures.SyncToolSpecification> spec =
                ArgumentCaptor.forClass(McpServerFeatures.SyncToolSpecification.class);
        verify(httpServer).removeTool("broker_place_order");
        verify(httpServer).addTool(spec.capture());
        verify(httpServer).notifyToolsListChanged();
        McpSchema.Tool listed = spec.getValue().tool();
        assertThat(listed.title()).isEqualTo("Place order");
        assertThat(listed.description()).isEqualTo("Places an order.");
        assertThat(listed.outputSchema()).containsKey("properties");

        org.mockito.Mockito.clearInvocations(httpServer);
        httpDoor.onToolListingChanged(new com.ws.wsAgenticSecurityGateway.capabilityRegistry.event
                .ToolListingChangedEvent("labels changed", null));
        verify(httpServer, org.mockito.Mockito.never()).addTool(any());
        verify(httpServer, org.mockito.Mockito.never()).notifyToolsListChanged();

        // A listing that fails shows the tool as it declares itself, as before.
        httpDoor.setToolListing(d -> {
            throw new IllegalStateException("broken");
        });
        httpDoor.onToolListingChanged(new com.ws.wsAgenticSecurityGateway.capabilityRegistry.event
                .ToolListingChangedEvent("labels changed", null));
        verify(httpServer).addTool(spec.capture());
        assertThat(spec.getValue().tool().outputSchema()).isNull();
        assertThat(spec.getValue().tool().description()).isEqualTo("Place an order");
    }

    @Test
    @DisplayName("Build order step 41: the stateless door lists what the listing shows, again only when that changes")
    void statelessDoorListsWhatTheListingShows() {
        org.mockito.Mockito.clearInvocations(statelessServer);
        statelessDoor.setToolListing(APPROVED);
        statelessDoor.onToolListingChanged(new com.ws.wsAgenticSecurityGateway.capabilityRegistry.event
                .ToolListingChangedEvent("labels changed", null));
        ArgumentCaptor<McpStatelessServerFeatures.SyncToolSpecification> spec =
                ArgumentCaptor.forClass(McpStatelessServerFeatures.SyncToolSpecification.class);
        verify(statelessServer).addTool(spec.capture());
        assertThat(spec.getValue().tool().title()).isEqualTo("Place order");
        assertThat(spec.getValue().tool().outputSchema()).containsKey("properties");
        org.mockito.Mockito.clearInvocations(statelessServer);
        statelessDoor.onToolListingChanged(new com.ws.wsAgenticSecurityGateway.capabilityRegistry.event
                .ToolListingChangedEvent("labels changed", null));
        verify(statelessServer, org.mockito.Mockito.never()).addTool(any());
    }

    @Test
    @DisplayName("Build order step 41: a listing signature tells every part apart")
    void signatures() {
        // Text that could pass for the boundary between two parts never makes two listings read the same.
        for (String sep : new String[]{"|", ";", ":", ",", "\n", "-;"}) {
            ToolListing.View a = new ToolListing.View("a" + sep + "b", "c", "{}", null);
            ToolListing.View b = new ToolListing.View("a", "b" + sep + "c", "{}", null);
            assertThat(a.signature("t")).as(sep).isNotEqualTo(b.signature("t"));
            assertThat(new ToolListing.View("x", "y" + sep, "{}", null).signature("t")).as(sep)
                    .isNotEqualTo(new ToolListing.View("x", "y", sep + "{}", null).signature("t"));
        }
        assertThat(new ToolListing.View(null, "-", "{}", null).signature("t"))
                .isNotEqualTo(new ToolListing.View("-", null, "{}", null).signature("t"));
        assertThat(new ToolListing.View(null, "", "{}", null).signature("t"))
                .isNotEqualTo(new ToolListing.View("", null, "{}", null).signature("t"));
        assertThat(new ToolListing.View("x", "y", "{}", "{}").signature("t"))
                .isEqualTo(new ToolListing.View("x", "y", "{}", "{}").signature("t"));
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
