package com.ws.wsAgenticSecurityGateway.protocol.mcp.inbound;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.AgentCapabilityProfile;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.AgentCapabilityProfileAssignment;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.AgentCapabilityProfileRule;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.AgentCapabilityProfileAssignmentRepository;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.AgentCapabilityProfileRepository;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayAgentSessionRepository;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilityRegistryChangedEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.A2aAgentIngestionService;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.A2aIngestionForTests;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.A2aCapabilityRegistrar;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.AgentCardFetcher;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.outbound.A2aAgentDirectory;
import io.modelcontextprotocol.server.McpStatelessSyncServer;
import io.modelcontextprotocol.server.McpSyncServer;
import io.modelcontextprotocol.server.transport.HttpServletStatelessServerTransport;
import io.modelcontextprotocol.server.transport.HttpServletStreamableServerTransportProvider;
import org.a2aproject.sdk.jsonrpc.common.json.JsonUtil;
import org.a2aproject.sdk.spec.AgentCard;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.context.ApplicationEventPublisher;

import java.lang.reflect.Field;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * What the two MCP doors and the grant cache do when an admin adds an agent (engine M2, plan step 28, design V2 and risk
 * 21). An agent whose name no tool server has changes nothing an MCP client sees: no list-changed notice. An agent named
 * like a connected tool server takes that server's tools away at once, since the shared registry serves only the one
 * registered last: both doors drop them, the HTTP door sends one tools notice and records its broadcast, and no grant
 * keeps them. Clashing names are not refused, as before.
 */
class DoorsStaySilentOnAgentChangesTest {

    private static final UUID AGENT = UUID.fromString("00000000-0000-0000-0000-0000000000a1");
    private static final UUID PROFILE = UUID.fromString("00000000-0000-0000-0000-0000000000b1");

    private final CapabilityRegistryService registry = new CapabilityRegistryService();
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final AgentRegistryService agents = mock(AgentRegistryService.class);
    private final McpSyncServer httpServer = mock(McpSyncServer.class);
    private final McpStatelessSyncServer statelessServer = mock(McpStatelessSyncServer.class);
    private final AgentCapabilityProfileRepository profiles = mock(AgentCapabilityProfileRepository.class);
    private final AgentCapabilityProfileAssignmentRepository assignments =
            mock(AgentCapabilityProfileAssignmentRepository.class);
    private final AgentCardFetcher fetcher = mock(AgentCardFetcher.class);

    private HttpMcpServerInitializer httpDoor;
    private StatelessMcpServerInitializer statelessDoor;
    private AgentCapabilityFilterService grants;
    private A2aAgentIngestionService ingestion;

    @BeforeEach
    void setUp() throws Exception {
        httpDoor = new HttpMcpServerInitializer(mock(HttpServletStreamableServerTransportProvider.class), registry,
                mock(ToolCallOrchestrator.class), agents, audit, mock(GatewayAgentSessionRepository.class),
                new ObjectMapper());
        set(httpDoor, "server", httpServer);
        statelessDoor = new StatelessMcpServerInitializer(mock(HttpServletStatelessServerTransport.class), registry,
                mock(ToolCallOrchestrator.class), mock(StatelessIdentityService.class), new ObjectMapper());
        set(statelessDoor, "server", statelessServer);
        grants = new AgentCapabilityFilterService(profiles, assignments, registry, agents);

        AgentCapabilityProfileRule rule = AgentCapabilityProfileRule.builder()
                .serverConfigName("helpdesk").capabilityType("ALL").mode("INCLUDE_ALL").build();
        when(profiles.findById(PROFILE)).thenReturn(Optional.of(
                AgentCapabilityProfile.builder().id(PROFILE).rules(List.of(rule)).build()));
        when(assignments.findAll()).thenReturn(List.of(
                AgentCapabilityProfileAssignment.builder().agentId(AGENT).profileId(PROFILE).build()));
        when(agents.getConnectedSessions()).thenReturn(List.of());
        when(agents.getA2aAgentByUrl(anyString())).thenReturn(Optional.empty());
        when(agents.getA2aAgent(anyString())).thenReturn(Optional.empty());
        when(agents.registerA2aEndpoint(anyString(), anyString())).thenAnswer(inv ->
                GatewayAgentEntity.builder().agentName(inv.getArgument(0)).wsTenantName("t").build());

        ApplicationEventPublisher publisher = event -> {
            if (event instanceof CapabilityRegistryChangedEvent changed) {
                grants.onCapabilityRegistryChanged(changed);
                httpDoor.onCapabilityRegistryChanged(changed);
                statelessDoor.onCapabilityRegistryChanged(changed);
            }
        };
        ingestion = A2aIngestionForTests.service(mock(A2aAgentDirectory.class),
                new A2aCapabilityRegistrar(registry, audit), agents, audit, fetcher, publisher);

        registry.registerServerCapabilities("helpdesk", List.of(tool("helpdesk", "lookup"), tool("helpdesk", "update")));
        publisher.publishEvent(new CapabilityRegistryChangedEvent("SERVER_CONNECTED", "helpdesk"));
        assertThat(grants.getAllowedCapabilities(AGENT, "TOOL"))
                .containsExactlyInAnyOrder("helpdesk_lookup", "helpdesk_update");
        clearInvocations(httpServer, statelessServer, audit);
    }

    @Test
    void anAgentNoToolServerIsNamedLikeChangesNothingAClientSees() throws Exception {
        when(fetcher.fetch(anyString())).thenReturn(card("news", "sentiment"));

        ingestion.ingest("news", "http://127.0.0.1:9/news");

        verify(httpServer, never()).notifyToolsListChanged();
        verify(httpServer, never()).notifyPromptsListChanged();
        verify(httpServer, never()).notifyResourcesListChanged();
        verify(httpServer, never()).removeTool(anyString());
        verify(statelessServer, never()).removeTool(anyString());
        verify(audit, never()).auditNotificationBroadcast(anyString(), anyString(), anyInt(), anyInt(), anyInt(),
                anyInt(), anyInt(), anyInt(), anyInt(), anyInt(), anyInt(), anyBoolean(), anyBoolean(), anyBoolean(),
                anyList());
        assertThat(grants.getAllowedCapabilities(AGENT, "TOOL"))
                .containsExactlyInAnyOrder("helpdesk_lookup", "helpdesk_update");
        assertThat(registry.lookupByPublicName("news.sentiment")).isPresent();
    }

    @Test
    void anAgentNamedLikeAConnectedToolServerTakesItsToolsAwayAtOnce() throws Exception {
        when(fetcher.fetch(anyString())).thenReturn(card("helpdesk", "triage"));

        ingestion.ingest("helpdesk", "http://127.0.0.1:9/helpdesk");

        verify(httpServer).removeTool("helpdesk_lookup");
        verify(httpServer).removeTool("helpdesk_update");
        verify(httpServer, times(1)).notifyToolsListChanged();
        verify(audit, times(1)).auditNotificationBroadcast(eq("A2A_AGENT_ADDED"), eq("helpdesk"), eq(0), eq(0), eq(2),
                eq(0), eq(0), eq(0), eq(0), eq(0), eq(0), eq(true), eq(false), eq(false), anyList());
        verify(statelessServer).removeTool("helpdesk_lookup");
        verify(statelessServer).removeTool("helpdesk_update");
        assertThat(grants.getAllowedCapabilities(AGENT, "TOOL")).isEmpty();
        assertThat(grants.getAllowedCapabilities(AGENT, "SKILL")).containsExactly("helpdesk.triage");
    }

    private static CapabilityDescriptor tool(String server, String name) {
        return CapabilityDescriptor.builder()
                .publicName(server + "_" + name)
                .originalName(name)
                .serverConfigName(server)
                .type(CapabilityDescriptor.CapabilityType.TOOL)
                .description("Does " + name)
                .inputSchema("{\"type\":\"object\",\"properties\":{}}")
                .build();
    }

    private static AgentCardFetcher.Fetched card(String name, String skill) throws Exception {
        String url = "http://127.0.0.1:9/" + name;
        String raw = "{\"name\":\"" + name + "\",\"description\":\"An agent.\",\"version\":\"1.0.0\","
                + "\"url\":\"" + url + "\",\"preferredTransport\":\"JSONRPC\","
                + "\"capabilities\":{\"streaming\":false,\"pushNotifications\":false,\"extendedAgentCard\":false},"
                + "\"defaultInputModes\":[\"text/plain\"],\"defaultOutputModes\":[\"text/plain\"],"
                + "\"skills\":[{\"id\":\"" + skill + "\",\"name\":\"" + skill + "\",\"description\":\"Does it.\","
                + "\"tags\":[\"t\"]}],"
                + "\"supportedInterfaces\":[{\"protocolBinding\":\"JSONRPC\",\"url\":\"" + url + "\","
                + "\"protocolVersion\":\"1.0\"}]}";
        return new AgentCardFetcher.Fetched(raw, JsonUtil.fromJson(raw, AgentCard.class));
    }

    private static void set(Object target, String field, Object value) throws Exception {
        Field f = target.getClass().getDeclaredField(field);
        f.setAccessible(true);
        f.set(target, value);
    }
}
