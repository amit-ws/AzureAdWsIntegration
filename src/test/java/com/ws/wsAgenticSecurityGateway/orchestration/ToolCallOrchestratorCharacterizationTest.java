package com.ws.wsAgenticSecurityGateway.orchestration;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityResult;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.inbound.ToolCallOrchestrator;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.orchestration.adapter.McpAdapter;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import com.ws.wsAgenticSecurityGateway.sts.service.ActChainBuilder;
import com.ws.wsAgenticSecurityGateway.sts.service.HopTokenMinter;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import com.ws.wsAgenticSecurityGateway.pdp.service.CedarPolicyEngine;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyContextBuilder;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSessionManager;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.SessionMissingException;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.service.McpClientService;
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
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Characterization tests pinning the OBSERVABLE behavior of the MCP orchestration path
 * (public API: {@link ToolCallOrchestrator}). Written against the pre-refactor monolith and
 * kept green through the Stage-0 spine/adapter split — after the facade rewire they exercise
 * the full refactored chain (facade -> {@link HopOrchestrator} spine -> MCP adapter -> mocked
 * client) through the same public methods, which is the definition of "MCP stays green".
 *
 * <p>Spine dependencies are mocked; the MCP adapter is real (wrapping the mocked
 * McpClientService); the small Lombok DTOs are built for real. The MCP exchange is stubbed
 * minimally (empty transport context, a session id, null client info — all handled
 * gracefully) so the tests exercise the real control flow.
 */
class ToolCallOrchestratorCharacterizationTest {

    private final CapabilityRegistryService registryService = mock(CapabilityRegistryService.class);
    private final McpClientService mcpClientService = mock(McpClientService.class);
    private final GatewayAuditService auditService = mock(GatewayAuditService.class);
    private final InFlightRequestRegistry inFlight = mock(InFlightRequestRegistry.class);
    private final ObjectMapper objectMapper = new ObjectMapper();
    private final McpSessionManager mcpSessionManager = mock(McpSessionManager.class);
    private final AgentRegistryService agentRegistryService = mock(AgentRegistryService.class);
    private final AgentCapabilityFilterService capabilityFilterService = mock(AgentCapabilityFilterService.class);
    private final CedarPolicyEngine cedarPolicyEngine = mock(CedarPolicyEngine.class);
    private final PolicyContextBuilder policyContextBuilder = mock(PolicyContextBuilder.class);

    private final McpSyncServerExchange exchange = mock(McpSyncServerExchange.class);

    private ToolCallOrchestrator orchestrator;

    private static final String TOOL_PUBLIC = "github_create_issue";
    private static final String SERVER = "github";
    private static final String ORIGINAL = "create_issue";

    @BeforeEach
    void setUp() {
        McpAdapter adapter = new McpAdapter(mcpClientService, mcpSessionManager);
        HopTokenMinter hopTokenMinter = mock(HopTokenMinter.class); // returns null -> mint skipped (open mode)
        ActChainBuilder actChainBuilder = mock(ActChainBuilder.class);
        when(actChainBuilder.fromTransportContext(any(), any())).thenReturn(new ActChain(List.of()));
        HopOrchestrator hopOrchestrator = new HopOrchestrator(registryService, auditService, inFlight,
                objectMapper, agentRegistryService, capabilityFilterService,
                cedarPolicyEngine, policyContextBuilder, java.util.List.of(adapter), hopTokenMinter, actChainBuilder,
                mock(com.ws.wsAgenticSecurityGateway.postprocessor.service.EgressClassificationService.class));
        orchestrator = new ToolCallOrchestrator(hopOrchestrator);

        when(exchange.transportContext()).thenReturn(McpTransportContext.EMPTY);
        when(exchange.sessionId()).thenReturn("test-session");
        when(exchange.getClientInfo()).thenReturn(null);

        // Default: no per-agent capability profile → capability filter is skipped.
        when(agentRegistryService.getAgentIdForSession(any())).thenReturn(null);

        // Default PDP: build a request and ALLOW.
        PolicyEvaluationRequest request = PolicyEvaluationRequest.builder().agentName("test-agent").build();
        when(policyContextBuilder.buildForToolCall(any(), any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(request);
        when(policyContextBuilder.buildForPromptGet(any(), any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(request);
        when(policyContextBuilder.buildForResourceRead(any(), any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(request);
        when(cedarPolicyEngine.evaluate(any(), any(), any(), any()))
                .thenReturn(PolicyEvaluationResult.allow(Set.of("test-policy"), 1L));
    }

    private CapabilityDescriptor toolDescriptor() {
        return CapabilityDescriptor.builder()
                .publicName(TOOL_PUBLIC).originalName(ORIGINAL).serverConfigName(SERVER)
                .type(CapabilityDescriptor.CapabilityType.TOOL).build();
    }

    @Test
    @DisplayName("tool happy path → resolves name, forwards to client, returns non-error result")
    void toolCall_happyPath() {
        when(registryService.lookupByPublicName(TOOL_PUBLIC)).thenReturn(Optional.of(toolDescriptor()));
        when(mcpSessionManager.isConnected(SERVER)).thenReturn(true);
        when(mcpClientService.callToolResult(any(), eq(SERVER), eq(ORIGINAL), any(), any(), any()))
                .thenReturn(new McpSchema.CallToolResult(List.of(), false));

        McpSchema.CallToolResult result =
                orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));

        assertThat(result.isError()).isFalse();
        verify(mcpClientService).callToolResult(any(), eq(SERVER), eq(ORIGINAL), any(), any(), any());
    }

    private McpSchema.CallToolResult answered(McpSchema.CallToolResult upstream) {
        when(registryService.lookupByPublicName(TOOL_PUBLIC)).thenReturn(Optional.of(toolDescriptor()));
        when(mcpSessionManager.isConnected(SERVER)).thenReturn(true);
        when(mcpClientService.callToolResult(any(), eq(SERVER), eq(ORIGINAL), any(), any(), any())).thenReturn(upstream);
        return orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));
    }

    @Test
    @DisplayName("the tool's own error passes through flagged, with its text and the gateway's tool-error mark (M2 Stage 6)")
    void toolCall_toolErrorPassesThrough() {
        McpSchema.CallToolResult result = answered(new McpSchema.CallToolResult(
                List.of(new McpSchema.TextContent("Rejected: market closed")), true));
        assertThat(result.isError()).isTrue();
        assertThat(result.content()).containsExactly(new McpSchema.TextContent("Rejected: market closed"));
        assertThat(result.meta()).isEqualTo(Map.of(ToolCallOrchestrator.TOOL_ERROR_KEY, true));
    }

    @Test
    @DisplayName("build order step 56: a step refused because its record couldn't be saved is an error with the "
            + "gateway's words and its not-run mark; other refusals carry no mark")
    void toolCall_notRecordedIsMarked() {
        HopOrchestrator pipeline = mock(HopOrchestrator.class);
        ToolCallOrchestrator door = new ToolCallOrchestrator(pipeline);
        when(pipeline.handle(any())).thenReturn(CapabilityResult.notRecorded("[-33025] not saved"));
        McpSchema.CallToolResult result = door.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));
        assertThat(result.isError()).isTrue();
        assertThat(result.content()).containsExactly(new McpSchema.TextContent("[-33025] not saved"));
        assertThat(result.meta()).isEqualTo(Map.of(ToolCallOrchestrator.NOT_RUN_KEY,
                ToolCallOrchestrator.NOT_RECORDED));

        when(pipeline.handle(any())).thenReturn(CapabilityResult.error("[-33001] blocked"));
        McpSchema.CallToolResult blocked = door.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));
        assertThat(blocked.isError()).isTrue();
        assertThat(blocked.meta()).isNullOrEmpty();
    }

    @Test
    @DisplayName("the structured part passes through; the tool's own _meta does not, and no mark on a normal answer")
    void toolCall_structuredPassesThrough() {
        McpSchema.CallToolResult result = answered(new McpSchema.CallToolResult(
                List.of(new McpSchema.TextContent("Quote ready")), false, Map.of("price", 101.5),
                Map.of(ToolCallOrchestrator.TOOL_ERROR_KEY, true, "vendor", "x")));
        assertThat(result.isError()).isFalse();
        assertThat(result.structuredContent()).isEqualTo(Map.of("price", 101.5));
        assertThat(result.meta()).as("upstream _meta is never passed on, so a tool can't set the mark").isNull();
    }

    @Test
    @DisplayName("a tool that returns no blocks gives an empty list, not an internal error")
    void toolCall_nullContentBecomesEmpty() {
        McpSchema.CallToolResult result = answered(new McpSchema.CallToolResult(null, false, Map.of("ok", true), null));
        assertThat(result.content()).isEmpty();
        assertThat(result.isError()).isFalse();
        assertThat(result.structuredContent()).isEqualTo(Map.of("ok", true));
    }

    @Test
    @DisplayName("a tool declaring an output schema upstream but answering with text: that text, not an error, no "
            + "structured part (O7)")
    void toolCall_textOnlyAnswerPassesAsText() {
        McpSchema.CallToolResult result = answered(new McpSchema.CallToolResult(
                List.of(new McpSchema.TextContent("{\"echo\":\"hi\"}")), false));
        assertThat(result.isError()).isFalse();
        assertThat(result.content()).containsExactly(new McpSchema.TextContent("{\"echo\":\"hi\"}"));
        assertThat(result.structuredContent()).isNull();
        assertThat(result.meta()).isNull();
    }

    @Test
    @DisplayName("the gateway's own refusal is unchanged: one text block, flagged, no structured part and no mark")
    void toolCall_refusalUnchanged() {
        when(registryService.lookupByPublicName(TOOL_PUBLIC)).thenReturn(Optional.empty());
        McpSchema.CallToolResult result = orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of());
        assertThat(result.isError()).isTrue();
        assertThat(result.content()).hasSize(1);
        assertThat(((McpSchema.TextContent) result.content().get(0)).text()).startsWith("[");
        assertThat(result.structuredContent()).isNull();
        assertThat(result.meta()).isNull();
    }

    @Test
    @DisplayName("the southbound call runs with the hop's tenant in MDC, so its async audit row is filed under it; "
            + "nothing is left behind")
    void toolCall_tenantForAsyncAuditRows() {
        when(registryService.lookupByPublicName(TOOL_PUBLIC)).thenReturn(Optional.of(toolDescriptor()));
        when(mcpSessionManager.isConnected(SERVER)).thenReturn(true);
        when(auditService.resolveTenant(any())).thenReturn("tenant-a");
        java.util.concurrent.atomic.AtomicReference<String> seen = new java.util.concurrent.atomic.AtomicReference<>();
        when(mcpClientService.callToolResult(any(), eq(SERVER), eq(ORIGINAL), any(), any(), any()))
                .thenAnswer(inv -> {
                    seen.set(org.slf4j.MDC.get("wsTenant"));
                    return new McpSchema.CallToolResult(List.of(), false);
                });

        orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));

        assertThat(seen.get()).isEqualTo("tenant-a");
        assertThat(org.slf4j.MDC.get("wsTenant")).isNull();
    }

    @Test
    @DisplayName("a tenant the caller already put in MDC is kept during the hop and still there after it")
    void toolCall_callersTenantKept() {
        when(registryService.lookupByPublicName(TOOL_PUBLIC)).thenReturn(Optional.of(toolDescriptor()));
        when(mcpSessionManager.isConnected(SERVER)).thenReturn(true);
        when(auditService.resolveTenant(any())).thenReturn("tenant-a");
        java.util.concurrent.atomic.AtomicReference<String> seen = new java.util.concurrent.atomic.AtomicReference<>();
        when(mcpClientService.callToolResult(any(), eq(SERVER), eq(ORIGINAL), any(), any(), any()))
                .thenAnswer(inv -> {
                    seen.set(org.slf4j.MDC.get("wsTenant"));
                    return new McpSchema.CallToolResult(List.of(), false);
                });
        org.slf4j.MDC.put("wsTenant", "outer");
        try {
            orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));
            assertThat(seen.get()).isEqualTo("outer");
            assertThat(org.slf4j.MDC.get("wsTenant")).isEqualTo("outer");
        } finally {
            org.slf4j.MDC.remove("wsTenant");
        }
    }

    @Test
    @DisplayName("no tenant known → nothing put in MDC (the audit row keeps its old fallback)")
    void toolCall_noTenantNothingSet() {
        when(registryService.lookupByPublicName(TOOL_PUBLIC)).thenReturn(Optional.of(toolDescriptor()));
        when(mcpSessionManager.isConnected(SERVER)).thenReturn(true);
        java.util.concurrent.atomic.AtomicReference<String> seen =
                new java.util.concurrent.atomic.AtomicReference<>("unset");
        when(mcpClientService.callToolResult(any(), eq(SERVER), eq(ORIGINAL), any(), any(), any()))
                .thenAnswer(inv -> {
                    seen.set(org.slf4j.MDC.get("wsTenant"));
                    return new McpSchema.CallToolResult(List.of(), false);
                });

        orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));

        assertThat(seen.get()).isNull();
        assertThat(org.slf4j.MDC.get("wsTenant")).isNull();
    }

    @Test
    @DisplayName("tool capability denied → error result, southbound call never made")
    void toolCall_capabilityDenied() {
        UUID agentId = UUID.randomUUID();
        when(agentRegistryService.getAgentIdForSession(any())).thenReturn(agentId);
        when(capabilityFilterService.isCapabilityAllowed(agentId, TOOL_PUBLIC, "TOOL")).thenReturn(false);

        McpSchema.CallToolResult result =
                orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));

        assertThat(result.isError()).isTrue();
        verify(mcpClientService, never()).callToolResult(any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("tool not found in registry → error result, no southbound call")
    void toolCall_notFound() {
        when(registryService.lookupByPublicName(TOOL_PUBLIC)).thenReturn(Optional.empty());

        McpSchema.CallToolResult result =
                orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));

        assertThat(result.isError()).isTrue();
        verify(mcpClientService, never()).callToolResult(any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("tool PDP denied → error result, no southbound call")
    void toolCall_pdpDenied() {
        when(registryService.lookupByPublicName(TOOL_PUBLIC)).thenReturn(Optional.of(toolDescriptor()));
        when(cedarPolicyEngine.evaluate(any(), any(), any(), any()))
                .thenReturn(PolicyEvaluationResult.deny(Set.of("blocking-policy"), "not permitted", 1L));

        McpSchema.CallToolResult result =
                orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));

        assertThat(result.isError()).isTrue();
        verify(mcpClientService, never()).callToolResult(any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("tool server not connected → error result, no southbound call")
    void toolCall_serverNotConnected() {
        when(registryService.lookupByPublicName(TOOL_PUBLIC)).thenReturn(Optional.of(toolDescriptor()));
        when(mcpSessionManager.isConnected(SERVER)).thenReturn(false);

        McpSchema.CallToolResult result =
                orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));

        assertThat(result.isError()).isTrue();
        verify(mcpClientService, never()).callToolResult(any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("tool governance: deprovisioned agent → denied at orchestrator (defense-in-depth), no southbound call")
    void toolCall_governanceDeprovisioned() {
        when(registryService.lookupByPublicName(TOOL_PUBLIC)).thenReturn(Optional.of(toolDescriptor()));
        when(mcpSessionManager.isConnected(SERVER)).thenReturn(true);
        when(agentRegistryService.getAgentLifecycleStatusForSession(any())).thenReturn("DEPROVISIONED");

        McpSchema.CallToolResult result =
                orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));

        assertThat(result.isError()).isTrue();
        verify(mcpClientService, never()).callToolResult(any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("prompt happy path → resolves name, delegates to client.getPrompt")
    void promptGet_happyPath() {
        CapabilityDescriptor d = CapabilityDescriptor.builder()
                .publicName("github_summary").originalName("summary").serverConfigName(SERVER)
                .type(CapabilityDescriptor.CapabilityType.PROMPT).build();
        when(registryService.lookupByPublicName("github_summary")).thenReturn(Optional.of(d));
        when(mcpSessionManager.isConnected(SERVER)).thenReturn(true);
        when(mcpClientService.getPrompt(eq(SERVER), eq("summary"), any()))
                .thenReturn(new McpSchema.GetPromptResult("test", List.of()));

        orchestrator.orchestrateGetPrompt(exchange, "github_summary", Map.of("k", "v"));

        verify(mcpClientService).getPrompt(eq(SERVER), eq("summary"), any());
    }

    @Test
    @DisplayName("resource happy path → resolves uri, delegates to client.readResource")
    void resourceRead_happyPath() {
        CapabilityDescriptor d = CapabilityDescriptor.builder()
                .publicName("github_readme").originalName("readme").serverConfigName(SERVER)
                .resourceUri("file://readme")
                .type(CapabilityDescriptor.CapabilityType.RESOURCE).build();
        when(registryService.lookupByPublicName("github_readme")).thenReturn(Optional.of(d));
        when(mcpSessionManager.isConnected(SERVER)).thenReturn(true);
        when(mcpClientService.readResource(any(), eq(SERVER), eq("file://readme"), any(), any()))
                .thenReturn(List.of());

        McpSchema.ReadResourceResult result =
                orchestrator.orchestrateReadResource(exchange, "github_readme", "file://readme");

        assertThat(result).isNotNull();
        verify(mcpClientService).readResource(any(), eq(SERVER), eq("file://readme"), any(), any());
    }

    // ── A call that never left says so on its error record (build order step 69's live check) ───────────────────

    private CapabilityDescriptor prompt() {
        return CapabilityDescriptor.builder().publicName("github_summary").originalName("summary")
                .serverConfigName(SERVER).type(CapabilityDescriptor.CapabilityType.PROMPT).build();
    }

    private CapabilityDescriptor resource() {
        return CapabilityDescriptor.builder().publicName("github_readme").originalName("readme")
                .serverConfigName(SERVER).resourceUri("file://readme")
                .type(CapabilityDescriptor.CapabilityType.RESOURCE).build();
    }

    /** The one error record the step wrote: its code and whether it says the call never left. */
    private void recorded(GatewayErrorCode code, boolean notSent) {
        org.mockito.ArgumentCaptor<GatewayErrorCode> codes = org.mockito.ArgumentCaptor.forClass(GatewayErrorCode.class);
        org.mockito.ArgumentCaptor<Boolean> marks = org.mockito.ArgumentCaptor.forClass(Boolean.class);
        verify(auditService).auditOrchestrationError(any(), any(), eq(SERVER), any(), codes.capture(), any(), any(),
                any(), any(), any(), marks.capture());
        assertThat(codes.getValue()).isEqualTo(code);
        assertThat(marks.getValue()).as("the record says the call never left").isEqualTo(notSent);
    }

    private static void quietly(Runnable call) {
        try {
            call.run();
        } catch (RuntimeException expected) {
            // prompts and resources report a failure by throwing
        }
    }

    @Test
    @DisplayName("not sent, on the record: a tool, prompt or resource whose server isn't connected")
    void notConnectedIsMarked() {
        when(mcpSessionManager.isConnected(SERVER)).thenReturn(false);
        when(registryService.lookupByPublicName(TOOL_PUBLIC)).thenReturn(Optional.of(toolDescriptor()));
        orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));
        recorded(GatewayErrorCode.SERVER_UNAVAILABLE, true);

        org.mockito.Mockito.clearInvocations(auditService);
        when(registryService.lookupByPublicName("github_summary")).thenReturn(Optional.of(prompt()));
        quietly(() -> orchestrator.orchestrateGetPrompt(exchange, "github_summary", Map.of("k", "v")));
        recorded(GatewayErrorCode.SERVER_UNAVAILABLE, true);

        org.mockito.Mockito.clearInvocations(auditService);
        when(registryService.lookupByPublicName("github_readme")).thenReturn(Optional.of(resource()));
        quietly(() -> orchestrator.orchestrateReadResource(exchange, "github_readme", "file://readme"));
        recorded(GatewayErrorCode.SERVER_UNAVAILABLE, true);
    }

    @Test
    @DisplayName("not sent, on the record: a tool, prompt or resource whose server session was gone at the send")
    void sessionGoneIsMarked() {
        when(mcpSessionManager.isConnected(SERVER)).thenReturn(true);
        SessionMissingException gone = new SessionMissingException(SERVER);
        when(registryService.lookupByPublicName(TOOL_PUBLIC)).thenReturn(Optional.of(toolDescriptor()));
        when(mcpClientService.callToolResult(any(), eq(SERVER), any(), any(), any(), any())).thenThrow(gone);
        orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));
        recorded(GatewayErrorCode.SERVER_UNAVAILABLE, true);

        org.mockito.Mockito.clearInvocations(auditService);
        when(registryService.lookupByPublicName("github_summary")).thenReturn(Optional.of(prompt()));
        when(mcpClientService.getPrompt(eq(SERVER), eq("summary"), any())).thenThrow(gone);
        quietly(() -> orchestrator.orchestrateGetPrompt(exchange, "github_summary", Map.of("k", "v")));
        recorded(GatewayErrorCode.SERVER_UNAVAILABLE, true);

        org.mockito.Mockito.clearInvocations(auditService);
        when(registryService.lookupByPublicName("github_readme")).thenReturn(Optional.of(resource()));
        when(mcpClientService.readResource(any(), eq(SERVER), eq("file://readme"), any(), any())).thenThrow(gone);
        quietly(() -> orchestrator.orchestrateReadResource(exchange, "github_readme", "file://readme"));
        recorded(GatewayErrorCode.SERVER_UNAVAILABLE, true);
    }

    @Test
    @DisplayName("no mark: a tool whose server said it's unavailable for another reason, and one that timed out")
    void otherFailuresCarryNoMark() {
        when(mcpSessionManager.isConnected(SERVER)).thenReturn(true);
        when(registryService.lookupByPublicName(TOOL_PUBLIC)).thenReturn(Optional.of(toolDescriptor()));
        when(mcpClientService.callToolResult(any(), eq(SERVER), any(), any(), any(), any()))
                .thenThrow(new IllegalArgumentException("unknown server"));
        orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));
        recorded(GatewayErrorCode.SERVER_UNAVAILABLE, false);

        org.mockito.Mockito.clearInvocations(auditService);
        org.mockito.Mockito.reset(mcpClientService);
        when(mcpClientService.callToolResult(any(), eq(SERVER), any(), any(), any(), any()))
                .thenThrow(new RuntimeException("read timed out"));
        orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "y"));
        // It may have run: its record carries no mark.
        verify(auditService).auditOrchestrationError(any(), any(), eq(SERVER), any(),
                eq(GatewayErrorCode.ORCHESTRATION_FAILURE), any(), any(), any(), any(), any());
        verify(auditService, never()).auditOrchestrationError(any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), eq(true));
    }
}
