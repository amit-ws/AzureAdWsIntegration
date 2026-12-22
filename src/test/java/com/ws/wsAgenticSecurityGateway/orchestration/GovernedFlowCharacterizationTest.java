package com.ws.wsAgenticSecurityGateway.orchestration;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.wording.FinanceWording;
import com.ws.wsAgenticSecurityGateway.intent.setup.TestLabels;
import com.ws.wsAgenticSecurityGateway.audit.service.RunStamp;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.inbound.ToolCallOrchestrator;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.orchestration.adapter.McpAdapter;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import com.ws.wsAgenticSecurityGateway.pdp.service.CedarPolicyEngine;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyContextBuilder;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import com.ws.wsAgenticSecurityGateway.sts.service.ActChainBuilder;
import com.ws.wsAgenticSecurityGateway.sts.service.HopTokenMinter;
import com.ws.wsAgenticSecurityGateway.sts.service.StsMintException;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSessionManager;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.service.McpClientService;
import com.ws.wsAgenticSecurityGateway.support.Steps;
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

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Characterization tests for the GOVERNED request flow — the safety net for the structural refactor
 * (see {@code docs/others/structural-refactor-plan.md}).
 *
 * <p>These pin behaviour that later refactor bands are most likely to disturb and that
 * {@code ToolCallOrchestratorCharacterizationTest} does not already cover:
 * <ul>
 *   <li><b>Fail-closed STS minting</b> — if the delegation token cannot be minted, the hop must be
 *       DENIED and the southbound call must never happen. A refactor that accidentally turned this
 *       fail-open would be a silent security regression, so it is pinned for all three capability types.</li>
 *   <li><b>Prompt and resource denial paths</b> — the existing suite only covers their happy paths,
 *       yet Bands 3–4 move and re-type exactly these handlers.</li>
 *   <li><b>The mint is actually invoked</b> for a governed hop (Band 4 re-parameterises ScopeDeriver
 *       and the act_chain plumbing).</li>
 * </ul>
 *
 * <p>Note the asymmetry being pinned: tool denials RETURN an error {@code CallToolResult}, while prompt
 * and resource denials THROW. That is existing behaviour, and characterizing it means a refactor cannot
 * quietly change it.
 *
 * <p>Spine dependencies are mocked; the MCP adapter is real (wrapping the mocked client), so these
 * exercise the real control flow through the public facade.
 */
class GovernedFlowCharacterizationTest {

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
    private final HopTokenMinter hopTokenMinter = mock(HopTokenMinter.class);

    private final McpSyncServerExchange exchange = mock(McpSyncServerExchange.class);

    private ToolCallOrchestrator orchestrator;
    private HopOrchestrator hopOrchestrator;

    private static final String SERVER = "github";
    private static final String TOOL_PUBLIC = "github_create_issue";
    private static final String TOOL_ORIGINAL = "create_issue";
    private static final String PROMPT_PUBLIC = "github_summary";
    private static final String PROMPT_ORIGINAL = "summary";
    private static final String RESOURCE_PUBLIC = "github_readme";
    private static final String RESOURCE_URI = "file://readme";

    @BeforeEach
    void setUp() {
        McpAdapter adapter = new McpAdapter(mcpClientService, mcpSessionManager);
        ActChainBuilder actChainBuilder = mock(ActChainBuilder.class);
        // A signed-in person behind every step, as on every governed call (build order step 65 refuses a step
        // with none before its request is read).
        when(actChainBuilder.fromTransportContext(any(), any())).thenReturn(new ActChain(List.of(
                com.ws.wsAgenticSecurityGateway.sts.model.Principal.human("person-1", "person", "KEYCLOAK", true))));

        hopOrchestrator = new HopOrchestrator(registryService, auditService, inFlight,
                objectMapper, agentRegistryService, capabilityFilterService,
                cedarPolicyEngine, policyContextBuilder, java.util.List.of(adapter), hopTokenMinter, actChainBuilder,
                mock(com.ws.wsAgenticSecurityGateway.postprocessor.service.EgressClassificationService.class));
        orchestrator = new ToolCallOrchestrator(hopOrchestrator);

        when(exchange.transportContext()).thenReturn(McpTransportContext.EMPTY);
        when(exchange.sessionId()).thenReturn("test-session");
        when(exchange.getClientInfo()).thenReturn(null);

        // Defaults: no capability profile, target connected, PDP allows.
        when(agentRegistryService.getAgentIdForSession(any())).thenReturn(null);
        when(mcpSessionManager.isConnected(SERVER)).thenReturn(true);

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

    private void givenTool() {
        when(registryService.lookupByPublicName(TOOL_PUBLIC)).thenReturn(Optional.of(
                CapabilityDescriptor.builder()
                        .publicName(TOOL_PUBLIC).originalName(TOOL_ORIGINAL).serverConfigName(SERVER)
                        .type(CapabilityDescriptor.CapabilityType.TOOL).build()));
    }

    private void givenPrompt() {
        when(registryService.lookupByPublicName(PROMPT_PUBLIC)).thenReturn(Optional.of(
                CapabilityDescriptor.builder()
                        .publicName(PROMPT_PUBLIC).originalName(PROMPT_ORIGINAL).serverConfigName(SERVER)
                        .type(CapabilityDescriptor.CapabilityType.PROMPT).build()));
    }

    private void givenResource() {
        when(registryService.lookupByPublicName(RESOURCE_PUBLIC)).thenReturn(Optional.of(
                CapabilityDescriptor.builder()
                        .publicName(RESOURCE_PUBLIC).originalName("readme").serverConfigName(SERVER)
                        .resourceUri(RESOURCE_URI)
                        .type(CapabilityDescriptor.CapabilityType.RESOURCE).build()));
    }

    // ── Fail-closed STS minting (security-critical) ────────────────────────────────────────

    @Test
    @DisplayName("tool: STS mint failure → FAIL-CLOSED (error result, southbound call never made)")
    void toolCall_stsMintFailure_failsClosed() {
        givenTool();
        when(hopTokenMinter.mintForHop(any(), any(), any(), any(), any(), anyInt()))
                .thenThrow(new StsMintException("no signing key for tenant"));

        McpSchema.CallToolResult result =
                orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));

        assertThat(result.isError()).isTrue();
        verify(mcpClientService, never()).callToolResult(any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("prompt: STS mint failure → FAIL-CLOSED (throws, southbound call never made)")
    void promptGet_stsMintFailure_failsClosed() {
        givenPrompt();
        when(hopTokenMinter.mintForHop(any(), any(), any(), any(), any(), anyInt()))
                .thenThrow(new StsMintException("no signing key for tenant"));

        assertThatThrownBy(() -> orchestrator.orchestrateGetPrompt(exchange, PROMPT_PUBLIC, Map.of()))
                .isInstanceOf(RuntimeException.class);

        verify(mcpClientService, never()).getPrompt(any(), any(), any());
    }

    @Test
    @DisplayName("resource: STS mint failure → FAIL-CLOSED (throws, southbound call never made)")
    void resourceRead_stsMintFailure_failsClosed() {
        givenResource();
        when(hopTokenMinter.mintForHop(any(), any(), any(), any(), any(), anyInt()))
                .thenThrow(new StsMintException("no signing key for tenant"));

        assertThatThrownBy(() -> orchestrator.orchestrateReadResource(exchange, RESOURCE_PUBLIC, RESOURCE_URI))
                .isInstanceOf(RuntimeException.class);

        verify(mcpClientService, never()).readResource(any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("tool: a governed hop mints an OBO token for the resolved session")
    void toolCall_mintsOboTokenForHop() {
        givenTool();
        when(mcpClientService.callToolResult(any(), eq(SERVER), eq(TOOL_ORIGINAL), any(), any(), any()))
                .thenReturn(new McpSchema.CallToolResult(List.of(), false));

        orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));

        verify(hopTokenMinter).mintForHop(any(), eq("test-session"), any(), any(), any(), anyInt());
    }

    // ── Prompt / resource denial paths (only happy paths were covered before) ──────────────

    @Test
    @DisplayName("prompt: PDP denied → throws, southbound call never made")
    void promptGet_pdpDenied() {
        givenPrompt();
        when(cedarPolicyEngine.evaluate(any(), any(), any(), any()))
                .thenReturn(PolicyEvaluationResult.deny(Set.of("blocking-policy"), "not permitted", 1L));

        assertThatThrownBy(() -> orchestrator.orchestrateGetPrompt(exchange, PROMPT_PUBLIC, Map.of()))
                .isInstanceOf(RuntimeException.class);

        verify(mcpClientService, never()).getPrompt(any(), any(), any());
    }

    @Test
    @DisplayName("resource: PDP denied → throws, southbound call never made")
    void resourceRead_pdpDenied() {
        givenResource();
        when(cedarPolicyEngine.evaluate(any(), any(), any(), any()))
                .thenReturn(PolicyEvaluationResult.deny(Set.of("blocking-policy"), "not permitted", 1L));

        assertThatThrownBy(() -> orchestrator.orchestrateReadResource(exchange, RESOURCE_PUBLIC, RESOURCE_URI))
                .isInstanceOf(RuntimeException.class);

        verify(mcpClientService, never()).readResource(any(), any(), any(), any(), any());
    }

    // ── Intent front door (intent-authZ MVP, piece 5) ───────────────────────────────────────────────

    @Test
    @DisplayName("front door: runs at each decision point, after the delegation chain and before the policy check, "
            + "with the same tenant the policy check uses")
    void frontDoor_runsBeforePolicyCheck() {
        com.ws.wsAgenticSecurityGateway.intent.service.FrontDoorTaskBinder binder =
                mock(com.ws.wsAgenticSecurityGateway.intent.service.FrontDoorTaskBinder.class);
        hopOrchestrator.setFrontDoorTaskBinder(binder);
        when(auditService.resolveTenant("test-session")).thenReturn("tenant-x");
        when(cedarPolicyEngine.evaluate(any(), any(), any(), any()))
                .thenReturn(PolicyEvaluationResult.deny(Set.of("blocking-policy"), "not permitted", 1L));

        givenTool();
        orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));
        org.mockito.InOrder tool = org.mockito.Mockito.inOrder(binder, cedarPolicyEngine);
        tool.verify(binder).bind(any(), any(), eq("tenant-x"));
        tool.verify(cedarPolicyEngine).evaluate(eq("tenant-x"), any(), eq(CedarPolicyEngine.RuleView.FULL), any());

        givenPrompt();
        assertThatThrownBy(() -> orchestrator.orchestrateGetPrompt(exchange, PROMPT_PUBLIC, Map.of()))
                .isInstanceOf(RuntimeException.class);
        givenResource();
        assertThatThrownBy(() -> orchestrator.orchestrateReadResource(exchange, RESOURCE_PUBLIC, RESOURCE_URI))
                .isInstanceOf(RuntimeException.class);
        org.mockito.Mockito.verify(binder, org.mockito.Mockito.times(3)).bind(any(), any(), eq("tenant-x"));
        org.mockito.Mockito.verify(cedarPolicyEngine, org.mockito.Mockito.times(3)).evaluate(eq("tenant-x"), any(),
                eq(CedarPolicyEngine.RuleView.FULL), any());
    }

    // ── Third answer: REQUIRE_APPROVAL, and fail-closed on anything that is not a clear ALLOW ──────
    // (intent-authZ MVP, piece 1). Before this, the four decision sites stopped only on the exact string
    // "DENY", so any other decision value would have executed the call.

    @Test
    @DisplayName("tool: REQUIRE_APPROVAL → error result with -33020, southbound call never made")
    void toolCall_requireApproval_notExecuted() {
        givenTool();
        when(cedarPolicyEngine.evaluate(any(), any(), any(), any()))
                .thenReturn(PolicyEvaluationResult.requireApproval(Set.of("ask-on-write"), 1L));

        McpSchema.CallToolResult result =
                orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));

        assertThat(result.isError()).isTrue();
        assertThat(((McpSchema.TextContent) result.content().get(0)).text()).contains("-33020");
        verify(mcpClientService, never()).callToolResult(any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("tool: an unknown decision value fails CLOSED (southbound call never made)")
    void toolCall_unknownDecision_failsClosed() {
        givenTool();
        when(cedarPolicyEngine.evaluate(any(), any(), any(), any()))
                .thenReturn(PolicyEvaluationResult.builder().decision("MAYBE").reason("odd").build());

        McpSchema.CallToolResult result =
                orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));

        assertThat(result.isError()).isTrue();
        assertThat(((McpSchema.TextContent) result.content().get(0)).text()).contains("-33003");
        verify(mcpClientService, never()).callToolResult(any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("prompt: REQUIRE_APPROVAL → throws with -33020, southbound call never made")
    void promptGet_requireApproval_notExecuted() {
        givenPrompt();
        when(cedarPolicyEngine.evaluate(any(), any(), any(), any()))
                .thenReturn(PolicyEvaluationResult.requireApproval(Set.of("ask-on-write"), 1L));

        assertThatThrownBy(() -> orchestrator.orchestrateGetPrompt(exchange, PROMPT_PUBLIC, Map.of()))
                .isInstanceOf(RuntimeException.class)
                .hasMessageContaining("-33020");

        verify(mcpClientService, never()).getPrompt(any(), any(), any());
    }

    @Test
    @DisplayName("resource: REQUIRE_APPROVAL → throws with -33020, southbound call never made")
    void resourceRead_requireApproval_notExecuted() {
        givenResource();
        when(cedarPolicyEngine.evaluate(any(), any(), any(), any()))
                .thenReturn(PolicyEvaluationResult.requireApproval(Set.of("ask-on-write"), 1L));

        assertThatThrownBy(() -> orchestrator.orchestrateReadResource(exchange, RESOURCE_PUBLIC, RESOURCE_URI))
                .isInstanceOf(RuntimeException.class)
                .hasMessageContaining("-33020");

        verify(mcpClientService, never()).readResource(any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("prompt: deprovisioned agent → denied at orchestrator, southbound call never made")
    void promptGet_governanceDeprovisioned() {
        givenPrompt();
        when(agentRegistryService.getAgentLifecycleStatusForSession(any())).thenReturn("DEPROVISIONED");

        assertThatThrownBy(() -> orchestrator.orchestrateGetPrompt(exchange, PROMPT_PUBLIC, Map.of()))
                .isInstanceOf(RuntimeException.class);

        verify(mcpClientService, never()).getPrompt(any(), any(), any());
    }

    @Test
    @DisplayName("resource: deprovisioned agent → denied at orchestrator, southbound call never made")
    void resourceRead_governanceDeprovisioned() {
        givenResource();
        when(agentRegistryService.getAgentLifecycleStatusForSession(any())).thenReturn("DEPROVISIONED");

        assertThatThrownBy(() -> orchestrator.orchestrateReadResource(exchange, RESOURCE_PUBLIC, RESOURCE_URI))
                .isInstanceOf(RuntimeException.class);

        verify(mcpClientService, never()).readResource(any(), any(), any(), any(), any());
    }

    // ── Intent step facts (intent-authZ MVP, piece 7) ──────────────────────────────────────────────────

    /** Intent on: a real facts service over a stubbed valid task, and a front door that puts the task on each hop. */
    private com.ws.wsAgenticSecurityGateway.intent.service.TaskStateRegistry intentOn(
            java.util.List<java.util.Map<String, Object>> evaluated) {
        return intentOn(evaluated, false);
    }

    /** The same, in a request that asked for something to be sent (or not). */
    private com.ws.wsAgenticSecurityGateway.intent.service.TaskStateRegistry intentOn(
            java.util.List<java.util.Map<String, Object>> evaluated, boolean sendAsked) {
        return intentOn(evaluated, sendAsked, null);
    }

    /**
     * The same, in a request whose words also ask for data about no one value, {@code scope} (build order step 86), or
     * don't, for null.
     */
    private com.ws.wsAgenticSecurityGateway.intent.service.TaskStateRegistry intentOn(
            java.util.List<java.util.Map<String, Object>> evaluated, boolean sendAsked,
            com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot scope) {
        com.ws.wsAgenticSecurityGateway.intent.IntentProperties props =
                new com.ws.wsAgenticSecurityGateway.intent.IntentProperties();
        com.ws.wsAgenticSecurityGateway.intent.service.TaskStateRegistry registry =
                new com.ws.wsAgenticSecurityGateway.intent.service.TaskStateRegistry(props);
        com.ws.wsAgenticSecurityGateway.intent.service.TaskStore store =
                mock(com.ws.wsAgenticSecurityGateway.intent.service.TaskStore.class);
        long exp = java.time.Instant.now().getEpochSecond() + 900;
        com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec spec = com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.spec(
                com.ws.wsAgenticSecurityGateway.intent.model.TaskMode.READ, true, java.util.List.of(), null, null,
                sendAsked, null, new com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo(
                        com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod.MODEL, null, "m", "h", "p", "v"));
        if (scope != null) {
            spec = com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.wide(spec, scope);
        }
        com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope env = new com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope(
                1, TASK_ID.toString(), "tenant-x",
                new com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope.Owner("p", "idp", "agent-console", null),
                "turn", "w", spec, exp - 900, exp);
        when(store.check(any(), any(), any(), any(), any(), any(), org.mockito.ArgumentMatchers.anyBoolean()))
                .thenReturn(new com.ws.wsAgenticSecurityGateway.intent.model.TaskCheck(
                        com.ws.wsAgenticSecurityGateway.intent.model.TaskCheck.Result.VALID,
                        new com.ws.wsAgenticSecurityGateway.intent.model.StoredTask(TASK_ID, env, "ACTIVE", "t")));
        registry.register(TASK_ID, java.time.Instant.ofEpochSecond(exp));
        intentProps = props;
        intentRegistry = registry;
        intentLabelStore = TestLabels.fake();
        intentLabels = intentLabelStore.catalog(registryService);
        com.ws.wsAgenticSecurityGateway.intent.service.IntentFactsService intentFacts =
                new com.ws.wsAgenticSecurityGateway.intent.service.IntentFactsService(props, store, registry,
                        intentLabels);
        intentFacts.setKinds(TestKinds.financeEverywhere());
        intentFacts.setWording(FinanceWording.renderer()); // the finance demo's words (build order step 52)
        hopOrchestrator.setIntentFactsService(intentFacts);

        com.ws.wsAgenticSecurityGateway.intent.service.FrontDoorTaskBinder binder =
                mock(com.ws.wsAgenticSecurityGateway.intent.service.FrontDoorTaskBinder.class);
        org.mockito.Mockito.doAnswer(inv -> {
            com.ws.wsAgenticSecurityGateway.orchestration.model.Hop h = inv.getArgument(0);
            h.setTaskRef(new com.ws.wsAgenticSecurityGateway.intent.model.TaskRef(TASK_ID, TASK_S256));
            return null;
        }).when(binder).bind(any(), any(), any());
        hopOrchestrator.setFrontDoorTaskBinder(binder);
        when(auditService.resolveTenant(any())).thenReturn("tenant-x");

        // Snapshot what the policy engine sees at the moment it evaluates (the request object is shared).
        when(cedarPolicyEngine.evaluate(any(), any(), any(), any())).thenAnswer(inv -> {
            PolicyEvaluationRequest r = inv.getArgument(1);
            evaluated.add(r == null || r.getCustomAttributes() == null
                    ? null : new java.util.HashMap<>(r.getCustomAttributes()));
            return PolicyEvaluationResult.allow(Set.of("test-policy"), 1L);
        });
        return registry;
    }

    private static final java.util.UUID TASK_ID = java.util.UUID.randomUUID();
    private static final String TASK_S256 = com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson.s256("t");
    private com.ws.wsAgenticSecurityGateway.intent.IntentProperties intentProps;
    private com.ws.wsAgenticSecurityGateway.intent.service.TaskStateRegistry intentRegistry;
    private com.ws.wsAgenticSecurityGateway.intent.service.ToolLabelCatalog intentLabels;
    private TestLabels.Fake intentLabelStore;

    private int stepsUsed(com.ws.wsAgenticSecurityGateway.intent.service.TaskStateRegistry registry) {
        return registry.get(TASK_ID, java.time.Instant.now().plusSeconds(900)).stepsUsed();
    }

    private void givenSkill() {
        when(registryService.lookupByPublicName("news.sentiment")).thenReturn(Optional.of(
                CapabilityDescriptor.builder()
                        .publicName("news.sentiment").originalName("sentiment").serverConfigName("news")
                        .type(CapabilityDescriptor.CapabilityType.SKILL).build()));
        when(policyContextBuilder.buildForSkillInvocation(any(), any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(PolicyEvaluationRequest.builder().agentName("advisor").build());
    }

    private com.ws.wsAgenticSecurityGateway.orchestration.model.Hop skillHop() {
        return new com.ws.wsAgenticSecurityGateway.orchestration.model.Hop(
                com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType.SKILL, "news.sentiment",
                Map.of("input", "x"), null,
                com.ws.wsAgenticSecurityGateway.orchestration.model.RequestContext.empty());
    }

    @Test
    @DisplayName("intent facts reach the request record and the policy engine at all four decision points "
            + "(tool, prompt, resource, skill), already in place when each is called")
    void intentFacts_reachPolicyEngine_atAllFourSites() {
        java.util.List<java.util.Map<String, Object>> evaluated = new java.util.ArrayList<>();
        intentOn(evaluated);
        // The request record is written on another thread, so the facts must be in place when it is called:
        // snapshot them at call time (the request object is shared and changed later).
        java.util.List<java.util.Map<String, Object>> recorded = new java.util.ArrayList<>();
        org.mockito.Mockito.doAnswer(inv -> {
            Object r = inv.getArgument(6);
            recorded.add(r instanceof PolicyEvaluationRequest p && p.getCustomAttributes() != null
                    ? new java.util.HashMap<>(p.getCustomAttributes()) : null);
            return null;
        }).when(auditService).auditPdpEvaluationRequested(any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), any());
        when(mcpClientService.callToolResult(any(), eq(SERVER), eq(TOOL_ORIGINAL), any(), any(), any())).thenReturn(new McpSchema.CallToolResult(List.of(), false));

        givenTool();
        orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));
        givenPrompt();
        try { orchestrator.orchestrateGetPrompt(exchange, PROMPT_PUBLIC, Map.of()); } catch (RuntimeException ignored) { }
        givenResource();
        try { orchestrator.orchestrateReadResource(exchange, RESOURCE_PUBLIC, RESOURCE_URI); } catch (RuntimeException ignored) { }
        givenSkill();
        hopOrchestrator.handle(skillHop());

        assertThat(evaluated).hasSize(4);
        assertThat(recorded).hasSize(4);
        for (java.util.List<java.util.Map<String, Object>> seen : List.of(evaluated, recorded)) {
            for (java.util.Map<String, Object> facts : seen) {
                assertThat(facts).containsEntry("intentOn", true).containsEntry("intentTaskValid", true)
                        .containsEntry("intentTaskId", TASK_ID.toString()).containsKey("intentStepsUsed");
            }
        }
    }

    @Test
    @DisplayName("intent: a denied step gives its count back, at every decision point")
    void intentCounts_releasedOnDeny() {
        java.util.List<java.util.Map<String, Object>> evaluated = new java.util.ArrayList<>();
        com.ws.wsAgenticSecurityGateway.intent.service.TaskStateRegistry registry = intentOn(evaluated);
        org.mockito.Mockito.doReturn(PolicyEvaluationResult.deny(Set.of("blocking-policy"), "not permitted", 1L))
                .when(cedarPolicyEngine).evaluate(any(), any(), any(), any());

        givenTool();
        orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));
        givenPrompt();
        assertThatThrownBy(() -> orchestrator.orchestrateGetPrompt(exchange, PROMPT_PUBLIC, Map.of()))
                .isInstanceOf(RuntimeException.class);
        givenResource();
        assertThatThrownBy(() -> orchestrator.orchestrateReadResource(exchange, RESOURCE_PUBLIC, RESOURCE_URI))
                .isInstanceOf(RuntimeException.class);
        givenSkill();
        hopOrchestrator.handle(skillHop());

        assertThat(stepsUsed(registry)).isZero();
    }

    // ── The person's step list (intent-authZ MVP, piece 13) ─────────────────────────────────────────────

    private java.util.List<com.ws.wsAgenticSecurityGateway.intent.model.TaskStep> stepLog(
            com.ws.wsAgenticSecurityGateway.intent.service.TaskStateRegistry registry) {
        return registry.find(TASK_ID).orElseThrow().stepLog();
    }

    @Test
    @DisplayName("step list: each of the four decision points files its step with the rule's answer "
            + "(a refusal by another rule, in plain words)")
    void stepList_filedAtAllFourSites() {
        java.util.List<java.util.Map<String, Object>> evaluated = new java.util.ArrayList<>();
        com.ws.wsAgenticSecurityGateway.intent.service.TaskStateRegistry registry = intentOn(evaluated);
        org.mockito.Mockito.doReturn(PolicyEvaluationResult.deny(Set.of("blocking-policy"), "not permitted", 1L))
                .when(cedarPolicyEngine).evaluate(any(), any(), any(), any());

        givenTool();
        orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));
        givenPrompt();
        try { orchestrator.orchestrateGetPrompt(exchange, PROMPT_PUBLIC, Map.of()); } catch (RuntimeException ignored) { }
        givenResource();
        try { orchestrator.orchestrateReadResource(exchange, RESOURCE_PUBLIC, RESOURCE_URI); } catch (RuntimeException ignored) { }
        givenSkill();
        hopOrchestrator.handle(skillHop());

        java.util.List<com.ws.wsAgenticSecurityGateway.intent.model.TaskStep> log = stepLog(registry);
        assertThat(log).extracting(com.ws.wsAgenticSecurityGateway.intent.model.TaskStep::kind)
                .containsExactly("tool", "prompt", "resource", "agent");
        assertThat(log).allSatisfy(s -> {
            assertThat(s.status()).isEqualTo(com.ws.wsAgenticSecurityGateway.intent.model.TaskStep.Status.BLOCKED);
            assertThat(s.reason()).isEqualTo("an access rule blocked it");
        });
        assertThat(log.get(0).action()).isEqualTo(TOOL_ORIGINAL);
        assertThat(log.get(2).action()).as("a resource address is never shown").isNull();
    }

    @Test
    @DisplayName("step list: sent and fine; sent but the tool reported an error; sent but no clear answer; "
            + "allowed but the server isn't connected; allowed but the server couldn't be reached at the send")
    void stepList_sentOutcomes() {
        java.util.List<java.util.Map<String, Object>> evaluated = new java.util.ArrayList<>();
        com.ws.wsAgenticSecurityGateway.intent.service.TaskStateRegistry registry = intentOn(evaluated);
        givenTool();
        when(mcpClientService.callToolResult(any(), eq(SERVER), eq(TOOL_ORIGINAL), any(), any(), any()))
                .thenReturn(new McpSchema.CallToolResult(List.of(), false));
        orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "a"));
        when(mcpClientService.callToolResult(any(), eq(SERVER), eq(TOOL_ORIGINAL), any(), any(), any()))
                .thenReturn(new McpSchema.CallToolResult(List.of(new McpSchema.TextContent("bad symbol")), true));
        McpSchema.CallToolResult toolError = orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "b"));
        assertThat(toolError.isError()).as("the wire result carries the tool's own error flag (M2 Stage 6)").isTrue();
        assertThat(toolError.content()).containsExactly(new McpSchema.TextContent("bad symbol"));
        assertThat(toolError.meta()).as("marked as the tool's own error, not the gateway's refusal")
                .containsEntry(ToolCallOrchestrator.TOOL_ERROR_KEY, true);
        when(mcpClientService.callToolResult(any(), eq(SERVER), eq(TOOL_ORIGINAL), any(), any(), any()))
                .thenThrow(new RuntimeException("timeout"));
        orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "c"));
        when(mcpSessionManager.isConnected(SERVER)).thenReturn(false);
        orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "d"));
        // Step 50 live check: a server that went away since the last call can't be connected to at the send, so
        // nothing left the gateway; it read "sent, but no clear answer" before.
        when(mcpSessionManager.isConnected(SERVER)).thenReturn(true);
        when(mcpClientService.callToolResult(any(), eq(SERVER), eq(TOOL_ORIGINAL), any(), any(), any()))
                .thenThrow(new RuntimeException(new com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config
                        .ToolServerNotReachedException(
                        com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.LinkProblem.UNREACHABLE,
                        new java.net.ConnectException("Connection refused"))));
        McpSchema.CallToolResult unreachable = orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "e"));
        assertThat(unreachable.isError()).isTrue();
        assertThat(unreachable.content().toString()).contains("Nothing was sent to server '" + SERVER
                + "': the tool server couldn't be reached");

        java.util.List<com.ws.wsAgenticSecurityGateway.intent.model.TaskStep> log = stepLog(registry);
        assertThat(log).extracting(s -> s.status().name() + ":" + s.reason()).containsExactly(
                "DONE:null",
                "FAILED:it was sent, but the other side reported a problem",
                "FAILED:it was sent, but no clear answer came back",
                "NOT_RUN:it was allowed, but couldn't be sent (the service may not be connected)");
        assertThat(log.get(3).count()).as("the unreached call is that line again: not run").isEqualTo(2);
        // Runs reads the same facts from the records (build order step 69's live check): the two calls that never left
        // say so on their error record; the timed-out one, which may have run, doesn't.
        verify(auditService, org.mockito.Mockito.times(2)).auditOrchestrationError(any(), any(), eq(SERVER), any(),
                eq(com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode.SERVER_UNAVAILABLE), any(), any(),
                any(), any(), any(), eq(true));
        verify(auditService).auditOrchestrationError(any(), any(), eq(SERVER), any(),
                eq(com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode.ORCHESTRATION_FAILURE), any(), any(),
                any(), any(), any());
        verify(auditService, never()).auditOrchestrationError(any(), any(), any(), any(),
                eq(com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode.ORCHESTRATION_FAILURE), any(), any(),
                any(), any(), any(), eq(true));
    }

    @Test
    @DisplayName("step list: a step in Off files nothing")
    void stepList_intentOff() {
        java.util.List<java.util.Map<String, Object>> evaluated = new java.util.ArrayList<>();
        com.ws.wsAgenticSecurityGateway.intent.service.TaskStateRegistry registry = intentOn(evaluated);
        hopOrchestrator.setIntentModeSource(Steps.modes(IntentMode.OFF));
        givenTool();
        when(mcpClientService.callToolResult(any(), eq(SERVER), eq(TOOL_ORIGINAL), any(), any(), any()))
                .thenReturn(new McpSchema.CallToolResult(List.of(), false));
        orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));
        assertThat(stepLog(registry)).isEmpty();
    }

    @Test
    @DisplayName("intent: a held step (approval required) gives its count back")
    void intentCounts_releasedOnHold() {
        java.util.List<java.util.Map<String, Object>> evaluated = new java.util.ArrayList<>();
        com.ws.wsAgenticSecurityGateway.intent.service.TaskStateRegistry registry = intentOn(evaluated);
        org.mockito.Mockito.doReturn(PolicyEvaluationResult.requireApproval(Set.of("ask"), 1L))
                .when(cedarPolicyEngine).evaluate(any(), any(), any(), any());
        givenTool();
        orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));
        givenSkill();
        hopOrchestrator.handle(skillHop());
        assertThat(stepsUsed(registry)).isZero();
    }

    @Test
    @DisplayName("intent: an allowed step that is never sent (server down, token failure) gives its count back")
    void intentCounts_releasedWhenNotSent() {
        java.util.List<java.util.Map<String, Object>> evaluated = new java.util.ArrayList<>();
        com.ws.wsAgenticSecurityGateway.intent.service.TaskStateRegistry registry = intentOn(evaluated);
        givenTool();
        when(mcpSessionManager.isConnected(SERVER)).thenReturn(false);
        orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));
        assertThat(stepsUsed(registry)).as("server not connected").isZero();

        when(mcpSessionManager.isConnected(SERVER)).thenReturn(true);
        when(hopTokenMinter.mintForHop(any(), any(), any(), any(), any(), anyInt()))
                .thenThrow(new StsMintException("no signing key"));
        orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));
        assertThat(stepsUsed(registry)).as("token mint failed").isZero();
    }

    @Test
    @DisplayName("intent: a sent step keeps its count, even when the server then fails")
    void intentCounts_keptWhenSent() {
        java.util.List<java.util.Map<String, Object>> evaluated = new java.util.ArrayList<>();
        com.ws.wsAgenticSecurityGateway.intent.service.TaskStateRegistry registry = intentOn(evaluated);
        givenTool();
        when(mcpClientService.callToolResult(any(), eq(SERVER), eq(TOOL_ORIGINAL), any(), any(), any())).thenReturn(new McpSchema.CallToolResult(List.of(), false));
        orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));
        assertThat(stepsUsed(registry)).isEqualTo(1);

        when(mcpClientService.callToolResult(any(), eq(SERVER), eq(TOOL_ORIGINAL), any(), any(), any()))
                .thenThrow(new RuntimeException("server error"));
        orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "y"));
        assertThat(stepsUsed(registry)).isEqualTo(2);
    }

    @Test
    @DisplayName("a step in Off (service present): the policy request gets no facts, exactly as before")
    void intentOff_noFacts() {
        hopOrchestrator.setIntentModeSource(Steps.modes(IntentMode.OFF));
        com.ws.wsAgenticSecurityGateway.intent.IntentProperties off =
                new com.ws.wsAgenticSecurityGateway.intent.IntentProperties();
        hopOrchestrator.setIntentFactsService(new com.ws.wsAgenticSecurityGateway.intent.service.IntentFactsService(
                off, mock(com.ws.wsAgenticSecurityGateway.intent.service.TaskStore.class),
                new com.ws.wsAgenticSecurityGateway.intent.service.TaskStateRegistry(off),
                mock(com.ws.wsAgenticSecurityGateway.intent.service.ToolLabelCatalog.class)));
        org.mockito.ArgumentCaptor<PolicyEvaluationRequest> request =
                org.mockito.ArgumentCaptor.forClass(PolicyEvaluationRequest.class);
        givenTool();
        when(mcpClientService.callToolResult(any(), eq(SERVER), eq(TOOL_ORIGINAL), any(), any(), any())).thenReturn(new McpSchema.CallToolResult(List.of(), false));
        orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));
        verify(cedarPolicyEngine).evaluate(any(), request.capture(), eq(CedarPolicyEngine.RuleView.WITHOUT_INTENT), any());
        assertThat(request.getValue().getCustomAttributes()).isNull();
    }

    // ── Holds (intent-authZ MVP, piece 8) ──────────────────────────────────────────────────────────────

    private static final String OFF_TEXT = "[-33020] Waiting for approval: tool 'github_create_issue' on server "
            + "'github' — A person must approve this action before it can run. Do not retry it.";

    /**
     * Intent on with holds: every step is answered "ask a person"; holds are kept in memory. The request asked for
     * something to be sent: since M1 an unreviewed tool (github_create_issue here) counts as a send, refused outright
     * in a request that asked none.
     */
    private com.ws.wsAgenticSecurityGateway.intent.service.FakeHoldStore holdsOn() {
        return holdsOn(null);
    }

    /** The same, in a request whose words also ask for data about no one value (build order step 86). */
    private com.ws.wsAgenticSecurityGateway.intent.service.FakeHoldStore holdsOn(
            com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot scope) {
        intentOn(new java.util.ArrayList<>(), true, scope);
        org.mockito.Mockito.doReturn(PolicyEvaluationResult.requireApproval(Set.of("ask-rule"), 1L))
                .when(cedarPolicyEngine).evaluate(any(), any(), any(), any());
        com.ws.wsAgenticSecurityGateway.intent.service.FakeHoldStore store =
                new com.ws.wsAgenticSecurityGateway.intent.service.FakeHoldStore(intentProps);
        com.ws.wsAgenticSecurityGateway.intent.service.HoldService holdService =
                new com.ws.wsAgenticSecurityGateway.intent.service.HoldService(intentProps, store, keys(intentProps),
                        intentRegistry, intentLabels, auditService);
        holdService.setKinds(TestKinds.financeEverywhere());
        hopOrchestrator.setHoldService(holdService);
        return store;
    }

    private static com.ws.wsAgenticSecurityGateway.intent.service.HoldKeys keys(
            com.ws.wsAgenticSecurityGateway.intent.IntentProperties props) {
        return com.ws.wsAgenticSecurityGateway.intent.service.TestHoldKeys.of(
                com.ws.wsAgenticSecurityGateway.common.crypto.TestCrypto.crypto(), "governed-flow-test");
    }

    /** An approved label saying this tool or skill reads, under the server or agent the registry gives it. */
    private void labelRead(com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType type, String name) {
        // Build order step 83: the one input the tests' tool calls give ("title") is reviewed, as a search, so only
        // what each test sets up asks.
        labelRead(type, name, type == com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType.TOOL
                ? Map.of("title", com.ws.wsAgenticSecurityGateway.intent.model.LabelRole.QUERY) : Map.of());
    }

    private void labelRead(com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType type, String name,
                           Map<String, com.ws.wsAgenticSecurityGateway.intent.model.LabelRole> roles) {
        com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel label =
                new com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel(type, name,
                        com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect.READ, null, false, null, null, null,
                        false, "test").withInputs(roles, Map.of());
        Optional<CapabilityDescriptor> d = registryService.lookupByPublicName(name);
        if (d != null && d.isPresent()) {
            intentLabelStore.put(d.get().getServerConfigName(), d.get().getOriginalName(), label);
        } else {
            intentLabelStore.put(label); // not registered yet: under the server or agent its name starts with
        }
    }

    private static String text(McpSchema.CallToolResult result) {
        return ((McpSchema.TextContent) result.content().get(0)).text();
    }

    @Test
    @DisplayName("hold: an 'ask a person' tool call is held (-33020 with its ref), never sent, its count given back; "
            + "the same call again gets the same hold")
    void hold_toolCall_heldOnce() {
        com.ws.wsAgenticSecurityGateway.intent.service.FakeHoldStore store = holdsOn();
        givenTool();

        McpSchema.CallToolResult first = orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));
        assertThat(first.isError()).isTrue();
        assertThat(store.created).hasSize(1);
        java.util.UUID id = store.rows.keySet().iterator().next();
        assertThat(text(first)).startsWith("[-33020] Waiting for approval: tool 'github_create_issue' on server 'github'")
                .contains("Held for the person's approval (ref " + id + ")").doesNotContain("ask-rule");
        assertThat(first.meta()).as("build order step 88: the waiting handle beside the words").isEqualTo(Map.of(
                ToolCallOrchestrator.WAITING_KEY, Map.of("ref", id.toString())));
        com.ws.wsAgenticSecurityGateway.intent.model.NewHold held = store.created.get(0);
        assertThat(held.kind()).isEqualTo(com.ws.wsAgenticSecurityGateway.intent.model.HoldKind.CALL);
        assertThat(held.card()).isEqualTo(com.ws.wsAgenticSecurityGateway.intent.model.HoldCard.UNLABELLED);
        assertThat(held.publicName()).isEqualTo(TOOL_PUBLIC);
        assertThat(held.originalName()).isEqualTo(TOOL_ORIGINAL);
        assertThat(held.serverName()).isEqualTo(SERVER);
        assertThat(held.argsJson()).isEqualTo("{\"title\":\"x\"}");
        assertThat(held.pdpRequestJson()).contains("\"intentTaskValid\":true");
        assertThat(stepsUsed(intentRegistry)).isZero();

        McpSchema.CallToolResult again = orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));
        assertThat(text(again)).contains("-33020").contains("(ref " + id + ")");
        assertThat(again.meta()).isEqualTo(first.meta());
        assertThat(store.created).hasSize(1);
        verify(auditService).auditIntentHold(eq(com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType.INTENT_HOLD_REUSED),
                any(), any(), any(), any(), any(), eq(TOOL_PUBLIC), eq("TOOL"), eq(SERVER), any(), eq(-33020), any(),
                any(), any(), any(), any());

        orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "y"));
        assertThat(store.created).hasSize(2);
        verify(mcpClientService, never()).callToolResult(any(), any(), any(), any(), any(), any());
        verify(hopTokenMinter, never()).mintForHop(any(), any(), any(), any(), any(), anyInt());
    }

    @Test
    @DisplayName("hold: work handed to another agent is held too (build order step 87): the asking agent gets a task "
            + "waiting for the person (-33020 with its ref), the hold keeps the exact message, and nothing is sent")
    void hold_handoverWaits() {
        com.ws.wsAgenticSecurityGateway.intent.service.FakeHoldStore store = holdsOn();
        givenSkill();
        labelRead(com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType.SKILL, "news.sentiment");
        com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityResult skill = hopOrchestrator.handle(skillHop());
        assertThat(skill.error()).isTrue();
        assertThat(store.created).hasSize(1);
        java.util.UUID id = store.rows.keySet().iterator().next();
        assertThat(skill.summary()).startsWith("[-33020] Waiting for approval: skill 'news.sentiment' on server 'news'")
                .contains("(ref " + id + ")");
        assertThat(skill.waitingOn()).isEqualTo(id);
        assertThat(skill.waitingMessage()).contains("(ref " + id + ")").doesNotContain("ask-rule");
        com.ws.wsAgenticSecurityGateway.intent.model.NewHold held = store.created.get(0);
        assertThat(held.kind()).isEqualTo(com.ws.wsAgenticSecurityGateway.intent.model.HoldKind.CALL);
        assertThat(held.capabilityType()).isEqualTo("SKILL");
        assertThat(held.publicName()).isEqualTo("news.sentiment");
        assertThat(held.argsJson()).isEqualTo("{\"input\":\"x\"}");
        assertThat(stepsUsed(intentRegistry)).isZero();

        com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityResult again = hopOrchestrator.handle(skillHop());
        assertThat(again.waitingOn()).as("the same handover again waits on the same card").isEqualTo(id);
        assertThat(store.created).hasSize(1);
        verify(hopTokenMinter, never()).mintForHop(any(), any(), any(), any(), any(), anyInt());
    }

    @Test
    @DisplayName("hold: since build order step 88 a prompt and a resource read wait for the person like a tool call: "
            + "the caller is refused at once with the reference in its words and in the error's waiting handle; the "
            + "same step again gets the same reference; nothing is sent")
    void hold_promptsAndReadsWait() {
        com.ws.wsAgenticSecurityGateway.intent.service.FakeHoldStore store = holdsOn();
        givenPrompt();
        Throwable prompt = org.assertj.core.api.Assertions.catchThrowable(
                () -> orchestrator.orchestrateGetPrompt(exchange, PROMPT_PUBLIC, Map.of()));
        assertThat(prompt).isInstanceOf(io.modelcontextprotocol.spec.McpError.class)
                .hasMessageStartingWith("[-33020]").hasMessageContaining("Held for the person's approval (ref ");
        assertThat(store.created).hasSize(1);
        assertThat(store.created.get(0).capabilityType()).isEqualTo("PROMPT");
        java.util.UUID promptHold = waitingRef(prompt);
        assertThat(prompt.getMessage()).contains(promptHold.toString());
        Throwable again = org.assertj.core.api.Assertions.catchThrowable(
                () -> orchestrator.orchestrateGetPrompt(exchange, PROMPT_PUBLIC, Map.of()));
        assertThat(waitingRef(again)).as("the same prompt again").isEqualTo(promptHold);
        assertThat(store.created).hasSize(1);

        givenResource();
        Throwable read = org.assertj.core.api.Assertions.catchThrowable(
                () -> orchestrator.orchestrateReadResource(exchange, RESOURCE_PUBLIC, RESOURCE_URI));
        assertThat(read).isInstanceOf(io.modelcontextprotocol.spec.McpError.class)
                .hasMessageStartingWith("[-33020]");
        assertThat(store.created).hasSize(2);
        assertThat(store.created.get(1).capabilityType()).isEqualTo("RESOURCE");
        assertThat(waitingRef(read)).isNotEqualTo(promptHold);

        verify(mcpClientService, never()).getPrompt(any(), any(), any());
        verify(mcpClientService, never()).readResource(any(), any(), any(), any(), any());
    }

    /** Build order step 88: the hold a refused prompt or read waits on, from its error's waiting handle. */
    @SuppressWarnings("unchecked")
    private static java.util.UUID waitingRef(Throwable t) {
        assertThat(t).isInstanceOf(io.modelcontextprotocol.spec.McpError.class);
        Object data = ((io.modelcontextprotocol.spec.McpError) t).getJsonRpcError().data();
        assertThat(data).isInstanceOf(Map.class);
        Object handle = ((Map<String, Object>) data).get(ToolCallOrchestrator.WAITING_KEY);
        assertThat(handle).isInstanceOf(Map.class);
        return java.util.UUID.fromString((String) ((Map<String, Object>) handle).get("ref"));
    }

    @Test
    @DisplayName("hold: over the allowance, one 'continue?' is raised (carrying a tool call); a later step waits on it")
    void hold_budgetQuestion() {
        // Build order step 86: the tool's call reaches no value, so it runs only in a request that asks for data about
        // no one value, as this one does: only the request's step allowance asks.
        com.ws.wsAgenticSecurityGateway.intent.service.FakeHoldStore store =
                holdsOn(com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.slot("top movers"));
        org.mockito.Mockito.doReturn(PolicyEvaluationResult.requireApproval(
                Set.of(com.ws.wsAgenticSecurityGateway.intent.model.IntentRules.CALL_BUDGET), 1L))
                .when(cedarPolicyEngine).evaluate(any(), any(), any(), any());
        intentProps.setMaxCalls(1);
        intentRegistry.get(TASK_ID, java.time.Instant.now()).reserveStep();
        labelRead(com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType.TOOL, TOOL_PUBLIC);
        labelRead(com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType.SKILL, "news.sentiment");
        givenTool();

        McpSchema.CallToolResult asked = orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));
        assertThat(text(asked)).startsWith("[-33020]").contains("asked whether to continue")
                .contains("this call runs once");
        assertThat(store.created).hasSize(1);
        assertThat(store.created.get(0).kind()).isEqualTo(com.ws.wsAgenticSecurityGateway.intent.model.HoldKind.BUDGET);
        assertThat(store.created.get(0).hasCall()).isTrue();
        assertThat(intentRegistry.get(TASK_ID, java.time.Instant.now()).budgetQuestionPending()).isTrue();

        givenSkill();
        com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityResult waiting = hopOrchestrator.handle(skillHop());
        assertThat(waiting.summary()).startsWith("[-33020]").contains("Waiting for the person to allow more lookups");
        assertThat(store.created).hasSize(1);
        assertThat(stepsUsed(intentRegistry)).isEqualTo(1);
        verify(mcpClientService, never()).callToolResult(any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("Build order step 83: over the allowance with an input nobody reviewed, the step gets its own card "
            + "(no 'continue?'), which runs only it if approved")
    void hold_budgetAndUncoveredInput_ownCard() {
        com.ws.wsAgenticSecurityGateway.intent.service.FakeHoldStore store = holdsOn();
        org.mockito.Mockito.doReturn(PolicyEvaluationResult.requireApproval(
                Set.of(com.ws.wsAgenticSecurityGateway.intent.model.IntentRules.CALL_BUDGET,
                        com.ws.wsAgenticSecurityGateway.intent.model.IntentRules.UNCOVERED_INPUT), 1L))
                .when(cedarPolicyEngine).evaluate(any(), any(), any(), any());
        intentProps.setMaxCalls(1);
        intentRegistry.get(TASK_ID, java.time.Instant.now()).reserveStep();
        labelRead(com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType.TOOL, TOOL_PUBLIC, Map.of());
        givenTool();

        McpSchema.CallToolResult held = orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));
        assertThat(text(held)).startsWith("[-33020] Waiting for approval").doesNotContain("asked whether to continue");
        assertThat(store.created).hasSize(1);
        assertThat(store.created.get(0).kind()).isEqualTo(com.ws.wsAgenticSecurityGateway.intent.model.HoldKind.CALL);
        assertThat(store.created.get(0).card())
                .isEqualTo(com.ws.wsAgenticSecurityGateway.intent.model.HoldCard.UNCOVERED_INPUT);
        assertThat(intentRegistry.get(TASK_ID, java.time.Instant.now()).budgetQuestionPending()).isFalse();
        verify(mcpClientService, never()).callToolResult(any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("hold: if the hold can't be stored, the step is refused (-33003) and never sent")
    void hold_storeFailure_refused() {
        com.ws.wsAgenticSecurityGateway.intent.service.FakeHoldStore store = holdsOn();
        store.failCreate = new IllegalStateException("db down");
        givenTool();
        McpSchema.CallToolResult result = orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));
        assertThat(text(result)).startsWith("[-33003] Policy decision: access denied")
                .contains("couldn't be held for it, so it was not run").doesNotContain("db down");
        assertThat(result.meta()).as("not waiting: no waiting handle").isNull();
        verify(mcpClientService, never()).callToolResult(any(), any(), any(), any(), any(), any());
        assertThat(stepsUsed(intentRegistry)).isZero();
        // Build order step 88: a prompt that can't be held is refused as before, with no waiting handle either.
        givenPrompt();
        Throwable prompt = org.assertj.core.api.Assertions.catchThrowable(
                () -> orchestrator.orchestrateGetPrompt(exchange, PROMPT_PUBLIC, Map.of()));
        assertThat(prompt).hasMessageStartingWith("[-33003]").hasMessageContaining("couldn't be held for it");
        assertThat(prompt instanceof io.modelcontextprotocol.spec.McpError e ? e.getJsonRpcError().data() : null)
                .isNull();
    }

    @Test
    @DisplayName("hold: a step in Off, with or without the hold service, the agent gets exactly today's reply")
    void hold_intentOff_exactlyAsBefore() {
        hopOrchestrator.setIntentModeSource(Steps.modes(IntentMode.OFF));
        when(cedarPolicyEngine.evaluate(any(), any(), any(), any()))
                .thenReturn(PolicyEvaluationResult.requireApproval(Set.of("ask-on-write"), 1L));
        givenTool();
        assertThat(text(orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x")))).isEqualTo(OFF_TEXT);

        com.ws.wsAgenticSecurityGateway.intent.IntentProperties off =
                new com.ws.wsAgenticSecurityGateway.intent.IntentProperties();
        com.ws.wsAgenticSecurityGateway.intent.service.FakeHoldStore store =
                new com.ws.wsAgenticSecurityGateway.intent.service.FakeHoldStore(off);
        hopOrchestrator.setHoldService(new com.ws.wsAgenticSecurityGateway.intent.service.HoldService(off, store,
                keys(off), new com.ws.wsAgenticSecurityGateway.intent.service.TaskStateRegistry(off),
                mock(com.ws.wsAgenticSecurityGateway.intent.service.ToolLabelCatalog.class), auditService));
        assertThat(text(orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x")))).isEqualTo(OFF_TEXT);
        givenSkill();
        assertThat(hopOrchestrator.handle(skillHop()).summary()).isEqualTo("[-33020] Waiting for approval: skill "
                + "'news.sentiment' on server 'news' — A person must approve this action before it can run. "
                + "Do not retry it.");
        givenPrompt();
        assertThatThrownBy(() -> orchestrator.orchestrateGetPrompt(exchange, PROMPT_PUBLIC, Map.of()))
                .hasMessage("[-33020] Waiting for approval: A person must approve this action before it can run. "
                        + "Do not retry it.");
        givenResource();
        assertThatThrownBy(() -> orchestrator.orchestrateReadResource(exchange, RESOURCE_PUBLIC, RESOURCE_URI))
                .hasMessage("[-33020] Waiting for approval: A person must approve this action before it can run. "
                        + "Do not retry it.");
        assertThat(store.created).isEmpty();

        org.mockito.Mockito.doReturn(PolicyEvaluationResult.allow(Set.of("test-policy"), 1L))
                .when(cedarPolicyEngine).evaluate(any(), any(), any(), any());
        when(mcpClientService.callToolResult(any(), eq(SERVER), eq(TOOL_ORIGINAL), any(), any(), any())).thenReturn(new McpSchema.CallToolResult(List.of(), false));
        assertThat(orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x")).isError()).isFalse();
        verify(auditService, never()).auditIntentHold(any(), any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), any(), any(), any(), any(), any());
        verify(mcpClientService).callToolResult(any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("hold: an allowed call whose check against earlier answers fails is refused (-33003), never sent")
    void hold_allowedCall_checkFails_refused() {
        com.ws.wsAgenticSecurityGateway.intent.service.FakeHoldStore store = holdsOn();
        org.mockito.Mockito.doReturn(PolicyEvaluationResult.allow(Set.of("test-policy"), 1L))
                .when(cedarPolicyEngine).evaluate(any(), any(), any(), any());
        store.failFind = new IllegalStateException("db down");
        givenTool();
        McpSchema.CallToolResult result = orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));
        assertThat(text(result)).startsWith("[-33003]").contains("couldn't be checked against the person's earlier");
        verify(mcpClientService, never()).callToolResult(any(), any(), any(), any(), any(), any());
        assertThat(stepsUsed(intentRegistry)).isZero();
    }

    @Test
    @DisplayName("hold: once a call is held, the same call later allowed by the rules still runs only through its hold")
    void hold_allowedLater_runsOnlyThroughItsHold() {
        com.ws.wsAgenticSecurityGateway.intent.service.FakeHoldStore store = holdsOn();
        givenTool();
        orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));
        java.util.UUID id = store.rows.keySet().iterator().next();

        org.mockito.Mockito.doReturn(PolicyEvaluationResult.allow(Set.of("test-policy"), 1L))
                .when(cedarPolicyEngine).evaluate(any(), any(), any(), any());
        when(mcpClientService.callToolResult(any(), eq(SERVER), eq(TOOL_ORIGINAL), any(), any(), any())).thenReturn(new McpSchema.CallToolResult(List.of(), false));
        McpSchema.CallToolResult again = orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"));
        assertThat(text(again)).startsWith("[-33020] Waiting for approval").contains("(ref " + id + ")");
        verify(mcpClientService, never()).callToolResult(any(), any(), any(), any(), any(), any());
        assertThat(stepsUsed(intentRegistry)).isZero();

        store.set(id, com.ws.wsAgenticSecurityGateway.intent.model.HoldStatus.REJECTED, null);
        assertThat(text(orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "x"))))
                .startsWith("[-33003]").contains("The person declined this action (ref " + id + ")");
        verify(mcpClientService, never()).callToolResult(any(), any(), any(), any(), any(), any());

        assertThat(orchestrator.orchestrate(exchange, TOOL_PUBLIC, Map.of("title", "y")).isError())
                .as("a different call runs as usual").isFalse();
        verify(mcpClientService).callToolResult(any(), eq(SERVER), eq(TOOL_ORIGINAL), any(), any(), any());
        assertThat(stepsUsed(intentRegistry)).isEqualTo(1);
    }
}
