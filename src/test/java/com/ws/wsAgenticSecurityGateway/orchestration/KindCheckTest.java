package com.ws.wsAgenticSecurityGateway.orchestration;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.orchestration.adapter.McpAdapter;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityResult;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.ClientInfo;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestContext;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import com.ws.wsAgenticSecurityGateway.pdp.service.CedarPolicyEngine;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyContextBuilder;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.inbound.ToolCallOrchestrator;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSessionManager;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.service.McpClientService;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import com.ws.wsAgenticSecurityGateway.sts.service.ActChainBuilder;
import com.ws.wsAgenticSecurityGateway.sts.service.HopTokenMinter;
import io.modelcontextprotocol.common.McpTransportContext;
import io.modelcontextprotocol.server.McpSyncServerExchange;
import io.modelcontextprotocol.spec.McpSchema;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Each door finds only its own kind of capability (engine plan M2 Stage 8, design Decision 23). The registry is one map
 * keyed by public name, so before Stage 8 a tool's name sent to the agent door as a skill found the tool, and the other
 * way round. A name that belongs to another kind now reads as not found, with the same words and record as a name
 * nobody registered; a registered caller's capability profile is still checked first.
 */
class KindCheckTest {

    private final CapabilityRegistryService registryService = mock(CapabilityRegistryService.class);
    private final McpClientService mcpClientService = mock(McpClientService.class);
    private final GatewayAuditService auditService = mock(GatewayAuditService.class);
    private final McpSessionManager mcpSessionManager = mock(McpSessionManager.class);
    private final AgentRegistryService agentRegistryService = mock(AgentRegistryService.class);
    private final AgentCapabilityFilterService capabilityFilterService = mock(AgentCapabilityFilterService.class);
    private final CedarPolicyEngine cedarPolicyEngine = mock(CedarPolicyEngine.class);
    private final PolicyContextBuilder policyContextBuilder = mock(PolicyContextBuilder.class);
    private final McpSyncServerExchange exchange = mock(McpSyncServerExchange.class);

    private HopOrchestrator hopOrchestrator;
    private ToolCallOrchestrator orchestrator;

    private static final String TOOL = "alphavantage_GLOBAL_QUOTE";
    private static final String SKILL = "market-data.quote";
    private static final String PROMPT = "alphavantage_brief";
    private static final String RESOURCE = "alphavantage_readme";

    @BeforeEach
    void setUp() {
        ActChainBuilder actChainBuilder = mock(ActChainBuilder.class);
        when(actChainBuilder.fromTransportContext(any(), any())).thenReturn(new ActChain(List.of()));
        hopOrchestrator = new HopOrchestrator(registryService, auditService, mock(InFlightRequestRegistry.class),
                new ObjectMapper(), agentRegistryService, capabilityFilterService, cedarPolicyEngine,
                policyContextBuilder, List.of(new McpAdapter(mcpClientService, mcpSessionManager)),
                mock(HopTokenMinter.class), actChainBuilder,
                mock(com.ws.wsAgenticSecurityGateway.postprocessor.service.EgressClassificationService.class));
        orchestrator = new ToolCallOrchestrator(hopOrchestrator);
        when(exchange.transportContext()).thenReturn(McpTransportContext.EMPTY);
        when(exchange.sessionId()).thenReturn("test-session");
        when(agentRegistryService.getAgentIdForSession(any())).thenReturn(null);
        when(mcpSessionManager.isConnected(any())).thenReturn(true);
        when(cedarPolicyEngine.evaluate(any(), any(), any(), any()))
                .thenReturn(PolicyEvaluationResult.allow(Set.of("test-policy"), 1L));
        PolicyEvaluationRequest request = PolicyEvaluationRequest.builder().agentName("test-agent").build();
        when(policyContextBuilder.buildForToolCall(any(), any(), any(), any(), any(), any(), any(), any())).thenReturn(request);
        when(policyContextBuilder.buildForSkillInvocation(any(), any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(request);

        registered(TOOL, CapabilityDescriptor.CapabilityType.TOOL, "alphavantage", "GLOBAL_QUOTE");
        registered(SKILL, CapabilityDescriptor.CapabilityType.SKILL, "market-data", "quote");
        registered(PROMPT, CapabilityDescriptor.CapabilityType.PROMPT, "alphavantage", "brief");
        registered(RESOURCE, CapabilityDescriptor.CapabilityType.RESOURCE, "alphavantage", "file://readme");
    }

    private void registered(String name, CapabilityDescriptor.CapabilityType kind, String server, String original) {
        when(registryService.lookupByPublicName(name)).thenReturn(Optional.of(CapabilityDescriptor.builder()
                .publicName(name).originalName(original).serverConfigName(server).type(kind).build()));
    }

    private static Hop skillHop(String name, String caller) {
        RequestContext rc = caller == null ? RequestContext.empty()
                : new RequestContext(new ClientInfo(caller, null), null, null);
        return new Hop(CapabilityType.SKILL, name, Map.of("input", "x"), null, rc);
    }

    private void recordedNotFound(String words) {
        verify(auditService).auditOrchestrationError(anyString(), any(), eq(null), anyString(),
                eq(GatewayErrorCode.CAPABILITY_NOT_FOUND), eq(words), any(), any(), any(), any());
    }

    @Test
    @DisplayName("a tool call naming a skill, a prompt or a resource reads as not found, with today's words; nothing sent")
    void toolDoorFindsOnlyTools() {
        for (String name : List.of(SKILL, PROMPT, RESOURCE)) {
            McpSchema.CallToolResult result = orchestrator.orchestrate(exchange, name, Map.of());
            assertThat(result.isError()).as(name).isTrue();
            assertThat(((McpSchema.TextContent) result.content().get(0)).text())
                    .isEqualTo("[-33001] Capability not found in registry: tool '" + name + "'");
            recordedNotFound("Tool '" + name + "' not found in capability registry");
        }
        verifyNoInteractions(mcpClientService);
        verify(cedarPolicyEngine, never()).evaluate(any(), any(), any(), any());
    }

    @Test
    @DisplayName("a tool's name sent to the agent door as a skill, from an unregistered caller, reads as not found")
    void agentDoorFindsOnlySkills() {
        for (String name : List.of(TOOL, PROMPT, RESOURCE)) {
            CapabilityResult result = hopOrchestrator.handle(skillHop(name, null));
            assertThat(result.error()).as(name).isTrue();
            assertThat(result.summary()).isEqualTo("[-33001] Capability not found in registry: skill '" + name + "'");
            recordedNotFound("Skill '" + name + "' not found in capability registry");
        }
        verifyNoInteractions(mcpClientService);
        verify(cedarPolicyEngine, never()).evaluate(any(), any(), any(), any());
    }

    @Test
    @DisplayName("a registered caller whose profile doesn't allow the name is still refused by its profile, before any lookup")
    void registeredCallerProfileFirst() {
        UUID agent = UUID.randomUUID();
        when(agentRegistryService.resolveAgentIdByName("advisor")).thenReturn(agent);
        when(capabilityFilterService.isCapabilityAllowed(agent, TOOL, "SKILL")).thenReturn(false);
        CapabilityResult result = hopOrchestrator.handle(skillHop(TOOL, "advisor"));
        assertThat(result.error()).isTrue();
        assertThat(result.summary()).startsWith("[" + GatewayErrorCode.CAPABILITY_NOT_ALLOWED.getCode() + "]");
        verify(registryService, never()).lookupByPublicName(TOOL);
    }

    @Test
    @DisplayName("a prompt or a resource request naming another kind reads as not found, with today's words")
    void promptAndResourceDoorsFindOnlyTheirOwn() {
        assertThatThrownBy(() -> orchestrator.orchestrateGetPrompt(exchange, TOOL, Map.of()))
                .hasMessage("[-33001] Capability not found in registry: prompt '" + TOOL + "'");
        recordedNotFound("Prompt '" + TOOL + "' not found in capability registry");
        assertThatThrownBy(() -> orchestrator.orchestrateReadResource(exchange, SKILL, "file://readme"))
                .hasMessage("[-33001] Capability not found in registry: resource '" + SKILL + "'");
        recordedNotFound("Resource '" + SKILL + "' not found in capability registry");
        verifyNoInteractions(mcpClientService);
    }

    @Test
    @DisplayName("each door still finds its own kind")
    void ownKindStillFound() {
        when(mcpClientService.callToolResult(any(), eq("alphavantage"), eq("GLOBAL_QUOTE"), any(), any(), any()))
                .thenReturn(new McpSchema.CallToolResult(List.of(), false));
        assertThat(orchestrator.orchestrate(exchange, TOOL, Map.of()).isError()).isFalse();
        hopOrchestrator.handle(skillHop(SKILL, null));
        verify(policyContextBuilder).buildForSkillInvocation(any(), eq(SKILL), eq("market-data"), eq("quote"), any(),
                any(), any(), any());
        verify(auditService, never()).auditOrchestrationError(anyString(), any(), any(), anyString(),
                eq(GatewayErrorCode.CAPABILITY_NOT_FOUND), anyString(), any(), any(), any(), any());
    }
}
