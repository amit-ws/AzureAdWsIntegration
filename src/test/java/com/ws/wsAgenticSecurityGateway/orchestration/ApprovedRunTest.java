package com.ws.wsAgenticSecurityGateway.orchestration;

import com.ws.wsAgenticSecurityGateway.audit.service.RecordNotSavedException;
import com.ws.wsAgenticSecurityGateway.audit.service.AuditGapTracker;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.service.TestHoldKeys;
import com.ws.wsAgenticSecurityGateway.common.crypto.TestCrypto;
import com.ws.wsAgenticSecurityGateway.intent.setup.TestLabels;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.mode.StepMode;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldRequest;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentReservation;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import com.ws.wsAgenticSecurityGateway.intent.model.NewHold;
import com.ws.wsAgenticSecurityGateway.intent.model.SealOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredTask;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskRef;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.model.WordsOutcome;
import com.ws.wsAgenticSecurityGateway.intent.service.FakeHoldStore;
import com.ws.wsAgenticSecurityGateway.intent.service.HoldKeys;
import com.ws.wsAgenticSecurityGateway.intent.service.HoldService;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentFactsService;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskStateRegistry;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskStore;
import com.ws.wsAgenticSecurityGateway.intent.service.ToolLabelCatalog;
import com.ws.wsAgenticSecurityGateway.intent.run.RunService;
import com.ws.wsAgenticSecurityGateway.intent.service.ApprovalService;
import com.ws.wsAgenticSecurityGateway.orchestration.adapter.McpAdapter;
import com.ws.wsAgenticSecurityGateway.orchestration.model.ApprovedCall;
import com.ws.wsAgenticSecurityGateway.orchestration.model.ApprovedRun;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestContext;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import com.ws.wsAgenticSecurityGateway.pdp.service.CedarPolicyEngine;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyContextBuilder;
import com.ws.wsAgenticSecurityGateway.postprocessor.service.EgressClassificationService;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSessionManager;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.service.McpClientService;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.session.SessionManager;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import com.ws.wsAgenticSecurityGateway.sts.model.MintedToken;
import com.ws.wsAgenticSecurityGateway.sts.model.Principal;
import com.ws.wsAgenticSecurityGateway.sts.service.ActChainBuilder;
import com.ws.wsAgenticSecurityGateway.sts.service.HopTokenMinter;
import com.ws.wsAgenticSecurityGateway.sts.service.StsMintException;
import com.ws.wsAgenticSecurityGateway.support.Steps;
import com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures;
import io.modelcontextprotocol.spec.McpSchema;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.InOrder;
import org.slf4j.MDC;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.BooleanSupplier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.calls;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Running a call the person approved, once (intent-authZ MVP, piece 9). Everything is checked again first, in order,
 * on the held call's own record (the agent by its id, its profile, the tool, fresh facts, the rules, the connection),
 * and nothing is claimed, minted or sent if any check refuses. After the claim the call is sent with the server's own
 * credentials and the outcome is honest: the tool's own error is FAILED, no clear answer is OUTCOME_UNKNOWN.
 */
class ApprovedRunTest {

    private static final String TENANT = "amitdev.local";
    private static final String SERVER = "alphavantage";
    private static final String TOOL = "alphavantage_GLOBAL_QUOTE";
    private static final String ORIGINAL = "GLOBAL_QUOTE";
    private static final String SUB = "person-sub";
    private static final String IDP = "http://localhost:8180/realms/ws-gateway";
    private static final UUID AGENT_ID = UUID.randomUUID();

    private final CapabilityRegistryService registryService = mock(CapabilityRegistryService.class);
    private final McpClientService mcpClientService = mock(McpClientService.class);
    private final GatewayAuditService auditService = mock(GatewayAuditService.class);
    private final InFlightRequestRegistry inFlight = mock(InFlightRequestRegistry.class);
    private final McpSessionManager mcpSessionManager = mock(McpSessionManager.class);
    private final AgentRegistryService agents = mock(AgentRegistryService.class);
    private final AgentCapabilityFilterService profiles = mock(AgentCapabilityFilterService.class);
    private final CedarPolicyEngine engine = mock(CedarPolicyEngine.class);
    private final PolicyContextBuilder policyContextBuilder = mock(PolicyContextBuilder.class);
    private final HopTokenMinter minter = mock(HopTokenMinter.class);
    private final ActChainBuilder actChainBuilder = mock(ActChainBuilder.class);
    private final IntentFactsService facts = mock(IntentFactsService.class);
    private final HoldService holds = mock(HoldService.class);
    private final SessionManager agentSessions = mock(SessionManager.class);
    private final EgressClassificationService egress = mock(EgressClassificationService.class);

    private McpAdapter adapter;
    private HopOrchestrator orchestrator;
    private UUID taskId;
    private TaskState state;
    private Map<String, Object> freshFacts;
    private final AtomicInteger claims = new AtomicInteger();
    private final AtomicReference<String> tenantAtEvaluate = new AtomicReference<>();
    private final AtomicReference<String> tenantAtMint = new AtomicReference<>();

    @BeforeEach
    void setUp() {
        adapter = spy(new McpAdapter(mcpClientService, mcpSessionManager));
        adapter.setSessionManager(agentSessions);
        orchestrator = new HopOrchestrator(registryService, auditService, inFlight, new ObjectMapper(), agents,
                profiles, engine, policyContextBuilder, List.of(adapter), minter, actChainBuilder, egress);
        orchestrator.setIntentFactsService(facts);
        orchestrator.setHoldService(holds);

        taskId = UUID.randomUUID();
        state = new TaskState(true, Instant.now().plusSeconds(900));
        freshFacts = new HashMap<>(Map.of(IntentFacts.TASK_VALID, true, IntentFacts.TASK_ID, taskId.toString()));
        doAnswer(inv -> {
            Hop hop = inv.getArgument(0);
            PolicyEvaluationRequest request = inv.getArgument(3);
            hop.setIntentReservation(new IntentReservation(taskId, state, "k", true, Map.of(), false, false, TOOL,
                    null));
            request.setCustomAttributes(new HashMap<>(freshFacts));
            return null;
        }).when(facts).applyForApprovedRun(any(), any(), any(), any(), any());

        when(agents.getAgent(AGENT_ID)).thenReturn(Optional.of(agent("ACTIVE", "APPROVED")));
        when(agents.findAgentsByName("advisor")).thenReturn(List.of(agent("ACTIVE", "APPROVED")));
        when(profiles.isCapabilityAllowed(AGENT_ID, TOOL, "TOOL")).thenReturn(true);
        when(registryService.lookupByPublicName(TOOL)).thenReturn(Optional.of(CapabilityDescriptor.builder()
                .publicName(TOOL).originalName(ORIGINAL).serverConfigName(SERVER).inputSchema("{\"properties\":{}}")
                .type(CapabilityDescriptor.CapabilityType.TOOL).build()));
        when(engine.evaluate(any(), any(), any(), any())).thenAnswer(inv -> {
            tenantAtEvaluate.set(TenantContext.get());
            return PolicyEvaluationResult.allow(Set.of("permit"), 1L);
        });
        when(mcpSessionManager.isConnected(SERVER)).thenReturn(true);
        when(minter.mintForHop(any(), any(), any(), any(), any(), anyInt())).thenAnswer(inv -> {
            tenantAtMint.set(TenantContext.get());
            return mock(MintedToken.class);
        });
        when(mcpClientService.callToolResult(any(), eq(SERVER), eq(ORIGINAL), any(), any(), any())).thenReturn(
                new McpSchema.CallToolResult(List.of(new McpSchema.TextContent("the quote")), false));
        TenantContext.set("caller-tenant");
        MDC.put("traceId", "caller-trace");
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
        MDC.clear();
    }

    private static GatewayAgentEntity agent(String status, String approval) {
        GatewayAgentEntity a = new GatewayAgentEntity();
        a.setId(AGENT_ID);
        a.setAgentName("advisor");
        a.setStatus(status);
        a.setApprovalStatus(approval);
        return a;
    }

    private ApprovedCall call(List<String> askedBy) {
        ActChain chain = new ActChain(List.of(Principal.human(SUB, "person", IDP, true),
                Principal.agent("id-advisor", "advisor", "KEYCLOAK", true)));
        PolicyEvaluationRequest request = PolicyEvaluationRequest.builder().agentName("advisor").action("toolCall")
                .resourceName(TOOL).serverName(SERVER).arguments(Map.of("symbol", "TSLA")).actChain(chain.toClaim())
                .agentApprovalStatus("STALE").build();
        return new ApprovedCall(UUID.randomUUID(), TENANT, new TaskRef(taskId, "s256"), TOOL, SERVER, ORIGINAL, "MCP",
                AGENT_ID, "session-1", chain, request, askedBy, "trace-held", "corr-held");
    }

    private Hop hop() {
        return new Hop(CapabilityType.TOOL, TOOL, Map.of("symbol", "TSLA"), null, RequestContext.empty());
    }

    private BooleanSupplier claim(boolean wins) {
        return () -> {
            claims.incrementAndGet();
            return wins;
        };
    }

    private ApprovedRun run() {
        return orchestrator.runApproved(call(List.of("admin-quotes")), hop(), claim(true));
    }

    private void nothingSent() {
        verify(minter, never()).mintForHop(any(), any(), any(), any(), any(), anyInt());
        verify(mcpClientService, never()).callToolResult(any(), any(), any(), any(), any(), any());
        verify(mcpClientService, never()).callTool(any(), any(), any(), any(), any(), any());
    }

    // ── Build order step 88: a held prompt or resource read ───────────────────────────────────────────────

    private static final String PROMPT = "ops_crew_brief";
    private static final String READ = "ops_flight_status";
    private static final String TEMPLATE = "flights://{flight}/status";

    private ApprovedCall stepCall(String publicName, String original, String action, Map<String, Object> args) {
        ActChain chain = new ActChain(List.of(Principal.human(SUB, "person", IDP, true),
                Principal.agent("id-advisor", "advisor", "KEYCLOAK", true)));
        PolicyEvaluationRequest request = PolicyEvaluationRequest.builder().agentName("advisor").action(action)
                .resourceName(publicName).serverName(SERVER).arguments(args).actChain(chain.toClaim()).build();
        return new ApprovedCall(UUID.randomUUID(), TENANT, new TaskRef(taskId, "s256"), publicName, SERVER, original,
                "MCP", AGENT_ID, "session-1", chain, request, List.of("ask-rule"), "trace-held", "corr-held");
    }

    private void givenPrompt(String original) {
        when(profiles.isCapabilityAllowed(AGENT_ID, PROMPT, "PROMPT")).thenReturn(true);
        when(registryService.lookupByPublicName(PROMPT)).thenReturn(Optional.of(CapabilityDescriptor.builder()
                .publicName(PROMPT).originalName(original).serverConfigName(SERVER)
                .type(CapabilityDescriptor.CapabilityType.PROMPT).build()));
    }

    private void givenRead(String address) {
        when(profiles.isCapabilityAllowed(AGENT_ID, READ, "RESOURCE")).thenReturn(true);
        when(registryService.lookupByPublicName(READ)).thenReturn(Optional.of(CapabilityDescriptor.builder()
                .publicName(READ).originalName("flight_status").resourceUri(address).serverConfigName(SERVER)
                .type(CapabilityDescriptor.CapabilityType.RESOURCE).build()));
    }

    @Test
    @DisplayName("Build order step 88: an approved prompt is checked again like a tool call, then fetched once with "
            + "its held inputs on the server's own credentials; a prompt that changed is never fetched")
    void approvedPrompt() {
        givenPrompt("crew_brief");
        McpSchema.GetPromptResult answer = new McpSchema.GetPromptResult("Brief", List.of(new McpSchema.PromptMessage(
                McpSchema.Role.USER, new McpSchema.TextContent("Summarise BA117"))));
        when(mcpClientService.getPrompt(SERVER, "crew_brief", Map.of("flight", "BA117"))).thenReturn(answer);
        Hop hop = new Hop(CapabilityType.PROMPT, PROMPT, Map.of("flight", "BA117"), null, RequestContext.empty());
        ApprovedCall call = stepCall(PROMPT, "crew_brief", "promptGet", Map.of("flight", "BA117"));

        ApprovedRun r = orchestrator.runApproved(call, hop, claim(true));
        assertThat(r.outcome()).isEqualTo(ApprovedRun.Outcome.DONE);
        assertThat(r.result().payload()).isSameAs(answer);
        assertThat(claims.get()).isEqualTo(1);
        String schema = com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.InputSchemas.of(
                registryService.lookupByPublicName(PROMPT).orElseThrow());
        verify(facts).applyForApprovedRun(eq(hop), eq(call.chain()), eq(TENANT), eq(call.request()), eq(schema));
        verify(engine).evaluate(eq(TENANT), eq(call.request()), eq(CedarPolicyEngine.RuleView.FULL), any());
        verify(adapter).getApprovedPrompt(hop);
        verify(adapter, never()).applyCredentials(any(), any());
        verify(mcpClientService).getPrompt(SERVER, "crew_brief", Map.of("flight", "BA117"));

        givenPrompt("crew_brief_v2");
        ApprovedRun changed = orchestrator.runApproved(stepCall(PROMPT, "crew_brief", "promptGet",
                Map.of("flight", "BA117")), new Hop(CapabilityType.PROMPT, PROMPT, Map.of("flight", "BA117"), null,
                RequestContext.empty()), claim(true));
        assertThat(changed.code()).isEqualTo("TOOL_CHANGED");
        assertThat(changed.reason()).isEqualTo("The prompt changed since this was held, so it won't be fetched.");
        assertThat(claims.get()).isEqualTo(1);
        verify(mcpClientService, org.mockito.Mockito.times(1)).getPrompt(any(), any(), any());
    }

    @Test
    @DisplayName("Build order step 88: an approved read through an address template reads the held address once, its "
            + "parts the read's inputs; an address that no longer fits, or a template that changed, is never read")
    void approvedTemplateRead() {
        givenRead(TEMPLATE);
        List<McpSchema.ResourceContents> contents = List.of(new McpSchema.TextResourceContents(
                "flights://BA117/status", "application/json", "{\"status\":\"on time\"}"));
        when(mcpClientService.readResource(any(), eq(SERVER), eq("flights://BA117/status"), any(), anyInt()))
                .thenReturn(contents);
        Hop hop = new Hop(CapabilityType.RESOURCE, READ, null, "flights://BA117/status", RequestContext.empty());
        ApprovedRun r = orchestrator.runApproved(stepCall(READ, TEMPLATE, "resourceRead",
                Map.of("uri", "flights://BA117/status")), hop, claim(true));
        assertThat(r.outcome()).isEqualTo(ApprovedRun.Outcome.DONE);
        assertThat(r.result().payload()).isEqualTo(contents);
        assertThat(hop.arguments()).as("the address's parts are the read's inputs").isEqualTo(Map.of("flight",
                "BA117"));
        verify(adapter).readApprovedResource(eq(hop), anyString(), any(), anyInt());
        verify(facts).applyForApprovedRun(eq(hop), any(), eq(TENANT), any(),
                eq(com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.InputSchemas.forAddress(TEMPLATE)
                        .toString()));

        ApprovedRun noFit = orchestrator.runApproved(stepCall(READ, TEMPLATE, "resourceRead",
                Map.of("uri", "trains://9/status")), new Hop(CapabilityType.RESOURCE, READ, null,
                "trains://9/status", RequestContext.empty()), claim(true));
        assertThat(noFit.code()).isEqualTo("TOOL_CHANGED");
        assertThat(noFit.reason()).isEqualTo("What this reads changed since it was held, so it won't be read.");

        givenRead("flights://{flight}/status/v2");
        ApprovedRun changed = orchestrator.runApproved(stepCall(READ, TEMPLATE, "resourceRead",
                Map.of("uri", "flights://BA117/status")), new Hop(CapabilityType.RESOURCE, READ, null,
                "flights://BA117/status", RequestContext.empty()), claim(true));
        assertThat(changed.code()).isEqualTo("TOOL_CHANGED");
        assertThat(claims.get()).isEqualTo(1);
        verify(mcpClientService, org.mockito.Mockito.times(1)).readResource(any(), any(), any(), any(), anyInt());
    }

    @Test
    @DisplayName("Build order step 88: an approved read of a plain address reads that address once")
    void approvedPlainRead() {
        givenRead("flights://board");
        List<McpSchema.ResourceContents> contents = List.of(new McpSchema.TextResourceContents("flights://board",
                "text/plain", "BA117 on time"));
        when(mcpClientService.readResource(any(), eq(SERVER), eq("flights://board"), any(), anyInt()))
                .thenReturn(contents);
        Hop hop = new Hop(CapabilityType.RESOURCE, READ, null, "flights://board", RequestContext.empty());
        ApprovedRun r = orchestrator.runApproved(stepCall(READ, "flights://board", "resourceRead",
                Map.of("uri", "flights://board")), hop, claim(true));
        assertThat(r.outcome()).isEqualTo(ApprovedRun.Outcome.DONE);
        assertThat(r.result().fullText()).contains("BA117 on time");
        assertThat(hop.originalName()).isEqualTo("flights://board");
    }

    // ── The happy path ─────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("every check runs, in order, before the claim; then the mint and one call with the exact arguments")
    void orderOfChecks() {
        Hop hop = hop();
        ApprovedCall call = call(List.of("admin-quotes"));
        ApprovedRun r = orchestrator.runApproved(call, hop, claim(true));

        assertThat(r.outcome()).isEqualTo(ApprovedRun.Outcome.DONE);
        assertThat(r.result().fullText()).isEqualTo("the quote");
        assertThat(r.traceId()).isEqualTo("trace-held");
        assertThat(claims.get()).isEqualTo(1);
        InOrder order = inOrder(agents, profiles, registryService, facts, engine, mcpSessionManager, minter, adapter,
                mcpClientService);
        order.verify(agents).getAgent(AGENT_ID);
        order.verify(profiles).isCapabilityAllowed(AGENT_ID, TOOL, "TOOL");
        order.verify(registryService).lookupByPublicName(TOOL);
        order.verify(facts).applyForApprovedRun(eq(hop), eq(call.chain()), eq(TENANT), eq(call.request()),
                eq("{\"properties\":{}}"));
        order.verify(engine).evaluate(eq(TENANT), eq(call.request()), eq(CedarPolicyEngine.RuleView.FULL), any());
        order.verify(mcpSessionManager, calls(1)).isConnected(SERVER);
        order.verify(minter).mintForHop(eq(hop), eq("session-1"), eq(call.chain()), eq("hold:" + call.holdId()),
                anyString(), anyInt());
        order.verify(adapter, calls(1)).clearCredentials(anyString());
        order.verify(adapter).callApprovedTool(eq(hop), any(), anyString(), any(), anyInt());
        order.verify(mcpClientService).callToolResult(anyString(), eq(SERVER), eq(ORIGINAL), any(), any(), any());
        verify(facts).finish(hop);

        assertThat(hop.taskRef()).isEqualTo(new TaskRef(taskId, "s256"));
        assertThat(hop.serverName()).isEqualTo(SERVER);
        assertThat(hop.dispatched()).isTrue();
        assertThat(hop.resultOk()).isTrue();
        assertThat(hop.approvedRun()).as("piece 13: an approved run is never filed as a new step").isTrue();
        assertThat(call.request().getAgentApprovalStatus()).as("refreshed").isEqualTo("APPROVED");
        assertThat(call.request().getCorrelationId()).isEqualTo(r.correlationId());
    }

    @Test
    @DisplayName("the run never uses the agent's session or credentials, never rebuilds its identity, never holds again")
    void neverTheAgentsCredentials() {
        run();
        verify(adapter, never()).applyCredentials(any(), any());
        verifyNoInteractions(agentSessions, actChainBuilder, policyContextBuilder);
        verify(holds, never()).hold(any());
        verify(holds, never()).priorHold(any());
        verify(agents, never()).getAgentStatusForSession(any());
        verify(agents, never()).recordRequest(any());
    }

    @Test
    @DisplayName("the run is in the hold's tenant and the held step's trace, and puts the caller's back afterwards")
    void tenantAndTrace() {
        run();
        assertThat(tenantAtEvaluate.get()).isEqualTo(TENANT);
        assertThat(tenantAtMint.get()).isEqualTo(TENANT);
        assertThat(TenantContext.get()).isEqualTo("caller-tenant");
        assertThat(MDC.get("traceId")).isEqualTo("caller-trace");
        assertThat(MDC.get("correlationId")).isNull();
        assertThat(MDC.get("protocol")).isNull();
    }

    @Test
    @DisplayName("the rules may ask again only what the person answered, or the call budget: then it runs")
    void asksWithinTheAnswer() {
        when(engine.evaluate(any(), any(), any(), any())).thenReturn(PolicyEvaluationResult.requireApproval(
                Set.of("admin-quotes", IntentRules.CALL_BUDGET), 1L));
        assertThat(run().outcome()).isEqualTo(ApprovedRun.Outcome.DONE);
    }

    @Test
    @DisplayName("an ask the person answered is recorded as answered by their approval (naming the hold), never as a "
            + "refusal")
    void answeredAsk_recordedAsAnswered() {
        when(engine.evaluate(any(), any(), any(), any())).thenReturn(PolicyEvaluationResult.requireApproval(Set.of("admin-quotes"),
                1L));
        ApprovedCall approved = call(List.of("admin-quotes"));
        assertThat(orchestrator.runApproved(approved, hop(), claim(true)).outcome())
                .isEqualTo(ApprovedRun.Outcome.DONE);
        // Build order step 56: written before the run goes ahead; a loss would refuse the run.
        verify(auditService).recordPdpDecisionNow(eq(AuditGapTracker.Reason.STEP_REFUSED), any(), eq("session-1"),
                eq("advisor"), eq(TOOL), eq("toolCall"), eq("REQUIRE_APPROVAL"), any(), any(), eq(SERVER), any(),
                anyLong(), any(), any(), any(), any(), eq(approved.holdId().toString()));
        verify(auditService, never()).auditPdpDecisionRendered(any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), anyLong(), any(), any(), any(), any());
        verify(auditService, never()).auditPdpDecisionAnsweredByApproval(any(), any(), any(), any(), any(), any(),
                any(), any(), any(), any(), anyLong(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("build order step 56: an approved run whose decision record can't be saved isn't run: nothing sent, "
            + "never claimed (the card still waits), and the person may try again")
    void recordNotSaved_notRun() {
        doThrow(new RecordNotSavedException("lost", new IllegalStateException("db down"))).when(auditService)
                .recordPdpDecisionNow(any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any(),
                        anyLong(), any(), any(), any(), any(), any());
        Hop hop = hop();
        ApprovedRun r = orchestrator.runApproved(call(List.of("admin-quotes")), hop, claim(true));

        assertThat(r.outcome()).isEqualTo(ApprovedRun.Outcome.NOT_RUN);
        assertThat(r.code()).isEqualTo("RECORD_NOT_SAVED");
        assertThat(r.tryAgain()).isTrue();
        assertThat(r.reason()).contains("couldn't save its record").contains("still waiting")
                .doesNotContain("db down").doesNotContain("\u2014");
        assertThat(claims.get()).as("never claimed, so the card still waits").isZero();
        assertThat(hop.recordNotSaved()).isTrue();
        nothingSent();
    }

    @Test
    @DisplayName("build order step 56: a re-check that refuses keeps its refusal when its record is lost (counted, "
            + "not retried as a lost record)")
    void recordNotSaved_refusalStands() {
        when(engine.evaluate(any(), any(), any(), any())).thenReturn(PolicyEvaluationResult.deny(Set.of("r"), 1L));
        doThrow(new RecordNotSavedException("lost", null)).when(auditService).recordPdpDecisionNow(any(), any(),
                any(), any(), any(), any(), any(), any(), any(), any(), any(), anyLong(), any(), any(), any(), any(),
                any());
        Hop hop = hop();
        ApprovedRun r = orchestrator.runApproved(call(List.of("admin-quotes")), hop, claim(true));

        assertThat(r.outcome()).isEqualTo(ApprovedRun.Outcome.NOT_RUN);
        assertThat(r.code()).isNotEqualTo("RECORD_NOT_SAVED");
        assertThat(hop.recordNotSaved()).isFalse();
        verify(auditService).recordPdpDecisionNow(eq(AuditGapTracker.Reason.SAVE_FAILED), any(), any(), any(),
                any(), any(), eq("DENY"), any(), any(), any(), any(), anyLong(), any(), any(), any(), any(), any());
        assertThat(claims.get()).isZero();
        nothingSent();
    }

    @Test
    @DisplayName("an allowed re-check, and an ask the person didn't answer, are recorded exactly as before")
    void otherDecisions_recordedAsBefore() {
        assertThat(run().outcome()).isEqualTo(ApprovedRun.Outcome.DONE);
        verify(auditService).recordPdpDecisionNow(eq(AuditGapTracker.Reason.STEP_REFUSED), any(), any(), any(),
                eq(TOOL), eq("toolCall"), eq("ALLOW"), any(), any(), eq(SERVER), any(), anyLong(), any(), any(), any(),
                any(), isNull());

        when(engine.evaluate(any(), any(), any(), any())).thenReturn(PolicyEvaluationResult.requireApproval(
                Set.of("admin-new-rule"), 1L));
        assertThat(run().code()).isEqualTo("RULES_ASK");
        // Not run either way, so a lost record of it is only counted.
        verify(auditService).recordPdpDecisionNow(eq(AuditGapTracker.Reason.SAVE_FAILED), any(), any(), any(),
                eq(TOOL), eq("toolCall"), eq("REQUIRE_APPROVAL"), any(), any(), eq(SERVER), any(), anyLong(), any(),
                any(), any(), any(), isNull());
        verify(auditService, never()).auditPdpDecisionRendered(any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), anyLong(), any(), any(), any(), any());
        verify(auditService, never()).auditPdpDecisionAnsweredByApproval(any(), any(), any(), any(), any(), any(),
                any(), any(), any(), any(), anyLong(), any(), any(), any(), any(), any());
    }

    // ── Refused before the claim: nothing is sent ──────────────────────────────────────────────────────────

    @Test
    @DisplayName("an agent that's gone, deprovisioned, blocked or not approved is refused (by its id, failing closed)")
    void agentRefused() {
        for (Optional<GatewayAgentEntity> a : List.of(Optional.<GatewayAgentEntity>empty(),
                Optional.of(agent("DEPROVISIONED", "APPROVED")), Optional.of(agent("ACTIVE", "BLOCKED")),
                Optional.of(agent("ACTIVE", "PENDING")), Optional.of(agent("ACTIVE", null)))) {
            when(agents.getAgent(AGENT_ID)).thenReturn(a);
            ApprovedRun r = run();
            assertThat(r.outcome()).isEqualTo(ApprovedRun.Outcome.NOT_RUN);
            assertThat(r.code()).isEqualTo("AGENT");
        }
        assertThat(claims.get()).isZero();
        nothingSent();
    }

    @Test
    @DisplayName("a profile that no longer allows the tool, or a tool that changed or is gone, is refused")
    void profileAndToolRefused() {
        when(profiles.isCapabilityAllowed(AGENT_ID, TOOL, "TOOL")).thenReturn(false);
        assertThat(run().code()).isEqualTo("PROFILE");
        when(profiles.isCapabilityAllowed(AGENT_ID, TOOL, "TOOL")).thenReturn(true);

        when(registryService.lookupByPublicName(TOOL)).thenReturn(Optional.empty());
        assertThat(run().code()).isEqualTo("TOOL_CHANGED");
        when(registryService.lookupByPublicName(TOOL)).thenReturn(Optional.of(CapabilityDescriptor.builder()
                .publicName(TOOL).originalName(ORIGINAL).serverConfigName("another-server")
                .type(CapabilityDescriptor.CapabilityType.TOOL).build()));
        assertThat(run().code()).isEqualTo("TOOL_CHANGED");
        when(registryService.lookupByPublicName(TOOL)).thenReturn(Optional.of(CapabilityDescriptor.builder()
                .publicName(TOOL).originalName("ANOTHER_TOOL").serverConfigName(SERVER)
                .type(CapabilityDescriptor.CapabilityType.TOOL).build()));
        assertThat(run().code()).isEqualTo("TOOL_CHANGED");
        // M2 Stage 8: the same name, server and original name, but now another kind of capability.
        when(registryService.lookupByPublicName(TOOL)).thenReturn(Optional.of(CapabilityDescriptor.builder()
                .publicName(TOOL).originalName(ORIGINAL).serverConfigName(SERVER).inputSchema("{\"properties\":{}}")
                .type(CapabilityDescriptor.CapabilityType.SKILL).build()));
        assertThat(run().code()).as("an approved run is only ever of a tool").isEqualTo("TOOL_CHANGED");
        assertThat(claims.get()).isZero();
        nothingSent();
    }

    @Test
    @DisplayName("fresh facts that find no valid task, or a fact no approval can lift, refuse; the counts are given back")
    void factsRefused() {
        freshFacts.put(IntentFacts.TASK_VALID, false);
        assertThat(run().code()).isEqualTo("FACT_TASK");
        freshFacts.put(IntentFacts.TASK_VALID, true);
        for (String fact : List.of(IntentFacts.WORDS_WRONG_PLACE, IntentFacts.SEND_NOT_ASKED, IntentFacts.OFF_TASK,
                IntentFacts.LOOP)) {
            freshFacts.put(fact, true);
            ApprovedRun r = run();
            assertThat(r.outcome()).isEqualTo(ApprovedRun.Outcome.NOT_RUN);
            assertThat(r.code()).startsWith("FACT_");
            freshFacts.put(fact, false);
        }
        verify(engine, never()).evaluate(any(), any(), any(), any());
        assertThat(claims.get()).isZero();
        nothingSent();
        verify(facts, org.mockito.Mockito.times(5)).finish(any());
    }

    @Test
    @DisplayName("the rules deny, or ask for something the person didn't answer: refused (no approval lifts a deny)")
    void rulesRefuse() {
        when(engine.evaluate(any(), any(), any(), any())).thenReturn(PolicyEvaluationResult.deny(Set.of("forbid-quotes"), 1L));
        assertThat(run().code()).isEqualTo("RULES_DENY");
        when(engine.evaluate(any(), any(), any(), any())).thenReturn(PolicyEvaluationResult.requireApproval(
                Set.of("admin-quotes", "admin-new-rule"), 1L));
        assertThat(run().code()).isEqualTo("RULES_ASK");
        when(engine.evaluate(any(), any(), any(), any())).thenReturn(PolicyEvaluationResult.requireApproval(Set.of(), 1L));
        assertThat(run().code()).isEqualTo("RULES_ASK");
        when(engine.evaluate(any(), any(), any(), any())).thenThrow(new IllegalStateException("engine down"));
        ApprovedRun error = run();
        assertThat(error.code()).isEqualTo("CHECK_ERROR");
        assertThat(error.tryAgain()).as("unexpected, so it may pass: the person may try again").isTrue();
        assertThat(claims.get()).isZero();
        nothingSent();
    }

    @Test
    @DisplayName("a server that isn't connected: nothing sent, and the person may try again")
    void serverDown() {
        when(mcpSessionManager.isConnected(SERVER)).thenReturn(false);
        ApprovedRun r = run();
        assertThat(r.code()).isEqualTo("SERVER_DOWN");
        assertThat(r.tryAgain()).isTrue();
        assertThat(claims.get()).isZero();
        nothingSent();
        verify(auditService).auditOrchestrationError(any(), any(), any(), any(),
                eq(com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode.SERVER_UNAVAILABLE), any(), any(),
                any(), any(), any(), eq(true));
    }

    @Test
    @DisplayName("a lost claim: nothing minted or sent, and the reserved counts are given back")
    void claimLost() {
        Hop hop = hop();
        ApprovedRun r = orchestrator.runApproved(call(List.of("admin-quotes")), hop, claim(false));
        assertThat(r.outcome()).isEqualTo(ApprovedRun.Outcome.NOT_CLAIMED);
        assertThat(r.claimed()).isFalse();
        nothingSent();
        assertThat(hop.dispatched()).isFalse();
        verify(facts).finish(hop);
    }

    @Test
    @DisplayName("no hold service or no facts service: refused as unavailable, nothing checked or claimed")
    void unavailable() {
        orchestrator.setHoldService(null);
        ApprovedRun r = run();
        assertThat(r.outcome()).isEqualTo(ApprovedRun.Outcome.NOT_RUN);
        assertThat(r.code()).isEqualTo("UNAVAILABLE");
        assertThat(r.reason()).isEqualTo("Approvals aren't available right now.");
        orchestrator.setHoldService(holds);
        orchestrator.setIntentFactsService(null);
        assertThat(run().code()).isEqualTo("UNAVAILABLE");
        assertThat(claims.get()).isZero();
        verifyNoInteractions(agents, profiles, registryService, engine, minter, mcpClientService);
    }

    @Test
    @DisplayName("the run is in On whatever state its tenant is in now, and decided with the intent rules")
    void runsInOnWhateverTheTenantsState() {
        orchestrator.setIntentModeSource(Steps.modes(IntentMode.OFF));
        Hop hop = hop();
        ApprovedRun r = orchestrator.runApproved(call(List.of("admin-quotes")), hop, claim(true));
        assertThat(r.outcome()).isEqualTo(ApprovedRun.Outcome.DONE);
        assertThat(hop.stepMode().mode()).isEqualTo(IntentMode.ON);
        assertThat(hop.stepMode().source()).isEqualTo(StepMode.Source.APPROVED_CARD);
        assertThat(hop.stepMode().tenant()).isEqualTo(TENANT);
        verify(engine).evaluate(eq(TENANT), any(), eq(CedarPolicyEngine.RuleView.FULL), any());
        verify(engine, never()).evaluate(any(), any(), eq(CedarPolicyEngine.RuleView.WITHOUT_INTENT), any());
    }

    // ── After the claim: always an honest outcome ──────────────────────────────────────────────────────────

    @Test
    @DisplayName("no delegation token (refused or none): FAILED, and nothing is sent")
    void noToken() {
        when(minter.mintForHop(any(), any(), any(), any(), any(), anyInt()))
                .thenThrow(new StsMintException("revoked session"));
        ApprovedRun r = run();
        assertThat(r.outcome()).isEqualTo(ApprovedRun.Outcome.FAILED);
        assertThat(r.code()).isEqualTo("NO_TOKEN");
        doReturn(null).when(minter).mintForHop(any(), any(), any(), any(), any(), anyInt());
        assertThat(run().code()).isEqualTo("NO_TOKEN");
        verify(mcpClientService, never()).callToolResult(any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("the tool's own error still ends FAILED/TOOL_ERROR, and its text now goes to the egress check like "
            + "every other answer (M2 Stage 6)")
    void toolErrorTextIsChecked() {
        when(mcpClientService.callToolResult(any(), eq(SERVER), eq(ORIGINAL), any(), any(), any())).thenReturn(
                new McpSchema.CallToolResult(List.of(new McpSchema.TextContent("Invalid API call")), true,
                        Map.of("detail", "symbol not found"), null));
        ApprovedRun failed = run();
        assertThat(failed.outcome()).isEqualTo(ApprovedRun.Outcome.FAILED);
        assertThat(failed.code()).isEqualTo("TOOL_ERROR");
        verify(egress).classifyAsync(any(), eq("Invalid API call\n{\"detail\":\"symbol not found\"}"));
        verify(inFlight).fail(any(), eq("the tool reported an error"));
    }

    @Test
    @DisplayName("the tool's own error is FAILED with its text (it was sent: whatever came back was read); no clear "
            + "answer is OUTCOME_UNKNOWN; a server gone at the last moment is FAILED, not sent")
    void honestOutcomes() {
        when(mcpClientService.callToolResult(any(), eq(SERVER), eq(ORIGINAL), any(), any(), any())).thenReturn(
                new McpSchema.CallToolResult(List.of(new McpSchema.TextContent("Invalid API call")), true));
        Hop hop = hop();
        ApprovedRun failed = orchestrator.runApproved(call(List.of("admin-quotes")), hop, claim(true));
        assertThat(failed.outcome()).isEqualTo(ApprovedRun.Outcome.FAILED);
        assertThat(failed.code()).isEqualTo("TOOL_ERROR");
        // An ok result marked as the tool's own failure (M2 Stage 6, O1); the person still sees the tool's text.
        assertThat(failed.result().error()).isFalse();
        assertThat(failed.result().downstreamFailed()).isTrue();
        assertThat(failed.result().summary()).isEqualTo("Invalid API call");
        assertThat(failed.result().fullText()).isEqualTo("Invalid API call");
        assertThat(hop.resultOk()).isFalse();
        assertThat(hop.notSentAfterAll()).isFalse();

        when(mcpClientService.callToolResult(any(), eq(SERVER), eq(ORIGINAL), any(), any(), any()))
                .thenThrow(new RuntimeException("read timed out"));
        Hop unknown = hop();
        ApprovedRun u = orchestrator.runApproved(call(List.of("admin-quotes")), unknown, claim(true));
        assertThat(u.outcome()).isEqualTo(ApprovedRun.Outcome.OUTCOME_UNKNOWN);
        assertThat(unknown.dispatched()).isTrue();

        when(mcpSessionManager.isConnected(SERVER)).thenReturn(true, false);
        ApprovedRun notSent = run();
        assertThat(notSent.outcome()).isEqualTo(ApprovedRun.Outcome.FAILED);
        assertThat(notSent.code()).isEqualTo("NOT_SENT");
    }

    @Test
    @DisplayName("M1: an approved run that never left (the server dropped, or its session went away just before the "
            + "send) is noted as not sent, so it marks no outside content; one that left and timed out is still sent")
    void approvedRunNotSentDoesNotSetTheMark() {
        when(mcpSessionManager.isConnected(SERVER)).thenReturn(true, false);
        Hop dropped = hop();
        assertThat(orchestrator.runApproved(call(List.of("admin-quotes")), dropped, claim(true)).code())
                .isEqualTo("NOT_SENT");
        assertThat(dropped.notSentAfterAll()).isTrue();

        when(mcpSessionManager.isConnected(SERVER)).thenReturn(true);
        when(mcpClientService.callToolResult(any(), eq(SERVER), eq(ORIGINAL), any(), any(), any()))
                .thenThrow(new com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.SessionMissingException(
                        SERVER));
        Hop gone = hop();
        orchestrator.runApproved(call(List.of("admin-quotes")), gone, claim(true));
        assertThat(gone.notSentAfterAll()).isTrue();

        when(mcpClientService.callToolResult(any(), eq(SERVER), eq(ORIGINAL), any(), any(), any()))
                .thenThrow(new RuntimeException(new com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config
                        .ToolServerNotReachedException(
                        com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.LinkProblem.UNREACHABLE,
                        new java.net.ConnectException("Connection refused"))));
        Hop unreachable = hop();
        assertThat(orchestrator.runApproved(call(List.of("admin-quotes")), unreachable, claim(true)).code())
                .as("the server couldn't be reached at the send, so nothing left (Step 50 live check)")
                .isEqualTo("NOT_SENT");
        assertThat(unreachable.notSentAfterAll()).isTrue();

        when(mcpClientService.callToolResult(any(), eq(SERVER), eq(ORIGINAL), any(), any(), any()))
                .thenThrow(new RuntimeException("read timed out"));
        Hop timedOut = hop();
        orchestrator.runApproved(call(List.of("admin-quotes")), timedOut, claim(true));
        assertThat(timedOut.dispatched()).isTrue();
        assertThat(timedOut.notSentAfterAll()).as("it may have run: it counts as sent").isFalse();
        // Runs reads it from the records (build order step 69's live check): each approved run that never left says so
        // on its error record; the timed-out one doesn't.
        org.mockito.ArgumentCaptor<Boolean> marks = org.mockito.ArgumentCaptor.forClass(Boolean.class);
        org.mockito.ArgumentCaptor<com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode> codes =
                org.mockito.ArgumentCaptor.forClass(com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode.class);
        verify(auditService, org.mockito.Mockito.atLeastOnce()).auditOrchestrationError(any(), any(), any(), any(),
                codes.capture(), any(), any(), any(), any(), any(), marks.capture());
        assertThat(marks.getAllValues()).as("not sent, gone, unreachable, then timed out")
                .containsExactly(true, true, true, false);
        assertThat(codes.getAllValues().get(codes.getAllValues().size() - 1))
                .isEqualTo(com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode.ORCHESTRATION_FAILURE);
    }

    // ── Runs (M0b step 6) ──────────────────────────────────────────────────────────────────────────────────

    private ApprovedCall callInRun(UUID run) {
        ApprovedCall c = call(List.of("admin-quotes"));
        return new ApprovedCall(c.holdId(), c.tenant(), c.taskRef(), c.publicName(), c.server(), c.original(),
                c.protocol(), c.agentId(), c.agentSessionId(), c.chain(), c.request(), c.askedBy(), c.traceId(),
                c.heldCorrelationId(), run);
    }

    @Test
    @DisplayName("M0b: the approved call runs under its request's run: on the step and in the log context, restored after")
    void runsUnderItsRun() {
        UUID run = UUID.randomUUID();
        RunService runs = mock(RunService.class);
        orchestrator.setRunService(runs);
        AtomicReference<String> mdcAtFacts = new AtomicReference<>();
        doAnswer(inv -> {
            Hop h = inv.getArgument(0);
            mdcAtFacts.set(MDC.get(HopOrchestrator.MDC_RUN_ID));
            h.setIntentReservation(new IntentReservation(taskId, state, "k", true, Map.of(), false, false, TOOL,
                    null));
            ((PolicyEvaluationRequest) inv.getArgument(3)).setCustomAttributes(new HashMap<>(freshFacts));
            return null;
        }).when(facts).applyForApprovedRun(any(), any(), any(), any(), any());
        MDC.put(HopOrchestrator.MDC_RUN_ID, "caller-run");
        Hop hop = hop();

        ApprovedRun r = orchestrator.runApproved(callInRun(run), hop, claim(true));

        assertThat(r.outcome()).isEqualTo(ApprovedRun.Outcome.DONE);
        assertThat(hop.runId()).isEqualTo(run);
        assertThat(hop.runOffSeen()).isFalse();
        assertThat(mdcAtFacts.get()).isEqualTo(run.toString());
        assertThat(MDC.get(HopOrchestrator.MDC_RUN_ID)).isEqualTo("caller-run");
        verify(runs).offSeen(run, TENANT);

        Hop noRun = hop();
        orchestrator.runApproved(call(List.of("admin-quotes")), noRun, claim(true));
        assertThat(noRun.runId()).isNull();
        assertThat(mdcAtFacts.get()).isNull();
    }

    @Test
    @DisplayName("M0b: a card whose request ran a step with checks off doesn't run, and says it was withdrawn")
    void offMarkedCardRefused() {
        UUID run = UUID.randomUUID();
        RunService runs = mock(RunService.class);
        when(runs.offSeen(run, TENANT)).thenReturn(true);
        orchestrator.setRunService(runs);
        freshFacts.put(IntentFacts.TASK_VALID, false); // what the facts say for such a step (IntentFactsServiceTest)
        Hop hop = hop();

        ApprovedRun r = orchestrator.runApproved(callInRun(run), hop, claim(true));

        assertThat(hop.runOffSeen()).isTrue();
        assertThat(r.outcome()).isEqualTo(ApprovedRun.Outcome.NOT_RUN);
        assertThat(r.code()).isEqualTo("FACT_TASK");
        assertThat(r.reason()).isEqualTo(ApprovalService.WITHDRAWN_OFF);
        assertThat(claims.get()).isZero();
        nothingSent();
    }

    // ── Unreviewed tools after M1 (engine plan M1 step 2): the real facts, not a stand-in ──────────────────

    private static final String ORDER = "broker_place_order";
    private static final String ORDER_SCHEMA = "{\"properties\":{\"symbol\":{},\"side\":{},\"quantity\":{}}}";

    private TaskStateRegistry registry;

    /** The real facts on this test's task (an order of 10 TSLA, sending asked or not), with the given reviews. */
    private IntentFactsService realFacts(boolean sendAsked, ToolLabelCatalog labels) {
        return realFacts(sendAsked, "10", labels);
    }

    /** As above, for an order of this many TSLA; null when the request doesn't say how many. */
    private IntentFactsService realFacts(boolean sendAsked, String quantity, ToolLabelCatalog labels) {
        IntentProperties props = new IntentProperties();
        registry = new TaskStateRegistry(props);
        TaskStore store = mock(TaskStore.class);
        long exp = Instant.now().getEpochSecond() + 900;
        TaskSpec spec = TaskFixtures.spec(TaskMode.WRITE, false,
                List.of(new TaskTarget("TSLA", 0, 4, TaskTarget.Provenance.LITERAL)), new TaskSlot("BUY", 0, 1),
                quantity == null ? null : new TaskSlot(quantity, 0, 1), sendAsked,
                sendAsked ? new TaskSlot("me", 0, 1) : null,
                new CaptureInfo(CaptureMethod.MODEL, null, "m", "h", "p", "v"));
        TaskEnvelope env = new TaskEnvelope(1, taskId.toString(), TENANT,
                new TaskEnvelope.Owner(SUB, IDP, "agent-console", "person@example.com"), "turn-1", "w", spec,
                exp - 900, exp);
        when(store.check(eq(taskId), any(), any(), any(), any(), any(), org.mockito.ArgumentMatchers.anyBoolean()))
                .thenReturn(new TaskCheck(TaskCheck.Result.VALID, new StoredTask(taskId, env, "ACTIVE", "trace")));
        registry.register(taskId, Instant.ofEpochSecond(exp));
        IntentFactsService real = new IntentFactsService(props, store, registry, labels);
        real.setKinds(TestKinds.financeEverywhere());
        orchestrator.setIntentFactsService(real);
        return real;
    }

    @Test
    @DisplayName("M1: a card for an unreviewed tool made before M1, in a request that asked no send, no longer runs: "
            + "the tool now counts as a send nobody asked for")
    void preM1UnreviewedToolCardRefused() {
        realFacts(false, mock(ToolLabelCatalog.class));
        ApprovedRun r = orchestrator.runApproved(call(List.of(IntentRules.UNLABELLED)), hop(), claim(true));
        assertThat(r.outcome()).isEqualTo(ApprovedRun.Outcome.NOT_RUN);
        assertThat(r.code()).isEqualTo("FACT_SEND_NOT_ASKED");
        assertThat(r.reason()).isEqualTo("This action no longer fits your request, so it won't run.");
        assertThat(claims.get()).isZero();
        nothingSent();
    }

    @Test
    @DisplayName("M1: in a request that asked for a send, a tool whose review no longer matches it runs through its "
            + "card, marks the request as having read outside content (its stale review said it reads none), and a "
            + "later order card asks the person to type the quantity, which their request doesn't say (build order "
            + "step 115)")
    void brokenLabelCardRunMarksOutsideContent() {
        // The stale review names an input the tool no longer has (it now takes none) and says it reads nothing
        // from outside.
        ToolLabelCatalog labels = TestLabels.fake()
                .put(SERVER, ORIGINAL, new ToolLabel(CapabilityType.TOOL, TOOL,
                        ToolEffect.READ, "symbol", false, null, null, null, false, "n"))
                .put(new ToolLabel(CapabilityType.TOOL,
                        ORDER, ToolEffect.WRITE, "symbol", false, "side", "quantity", null, false, "n"))
                .catalog();
        IntentFactsService real = realFacts(true, null, labels);

        ApprovedRun run = orchestrator.runApproved(call(List.of(IntentRules.UNLABELLED, IntentRules.CHANGE_NOT_CONFIRMED,
                IntentRules.ANY_SEND)), hop(), claim(true));
        assertThat(run.outcome()).isEqualTo(ApprovedRun.Outcome.DONE);
        TaskState after = registry.find(taskId).orElseThrow();
        assertThat(after.outsideContentRead()).isTrue();
        assertThat(after.outsideContentSource()).contains(TOOL);

        IntentProperties props = new IntentProperties();
        FakeHoldStore holdStore = new FakeHoldStore(props);
        HoldService realHolds = new HoldService(props, holdStore,
                TestHoldKeys.of(TestCrypto.crypto(), TENANT), registry, labels, auditService);
        realHolds.setKinds(TestKinds.financeEverywhere());
        Hop order = new Hop(CapabilityType.TOOL, ORDER, Map.of("symbol", "TSLA", "side", "BUY", "quantity", 10), null,
                RequestContext.empty());
        order.setTaskRef(new TaskRef(taskId, com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson.s256("t")));
        order.setWordsOutcome(WordsOutcome.of(WordsOutcome.Outcome.NONE, null));
        order.setSealOutcome(new SealOutcome(SealOutcome.Outcome.CARRIED, null, taskId));
        ActChain chain = new ActChain(List.of(Principal.human(SUB, "person", IDP, true),
                Principal.agent("id-advisor", "advisor", "KEYCLOAK", true)));
        PolicyEvaluationRequest pdp = PolicyEvaluationRequest.builder().agentName("advisor").action("toolCall")
                .resourceName(ORDER).build();
        real.apply(order, chain, TENANT, pdp, ORDER_SCHEMA);
        assertThat(pdp.getCustomAttributes()).containsEntry(IntentFacts.OUTSIDE_CONTENT_READ, true);
        HoldOutcome held = realHolds.hold(new HoldRequest(order, chain, TENANT, "MCP", AGENT_ID, "session-1", "corr-2",
                "advisor", pdp, PolicyEvaluationResult.requireApproval(Set.of(IntentRules.CHANGE_NOT_CONFIRMED), 1L), 3,
                false, ORDER_SCHEMA));
        assertThat(held.waiting()).as(held.result() + " " + held.detail()).isTrue();
        NewHold card = holdStore.created.get(0);
        assertThat(card.flags().outsideContent()).isTrue();
        assertThat(card.retypeArg()).isEqualTo("quantity");
    }

    @Test
    @DisplayName("build order step 96: an approved tool's answer that doesn't match the shape it declares is withheld: "
            + "the run ran and ends failed, saying so, and nothing of the answer is kept, handed back or classified")
    void approvedAnswerNotMatching_withheld() {
        when(registryService.lookupByPublicName(TOOL)).thenReturn(Optional.of(CapabilityDescriptor.builder()
                .publicName(TOOL).originalName(ORIGINAL).serverConfigName(SERVER).inputSchema("{\"properties\":{}}")
                .outputSchema("{\"type\":\"object\",\"properties\":{\"price\":{\"type\":\"number\"}},"
                        + "\"required\":[\"price\"]}")
                .type(CapabilityDescriptor.CapabilityType.TOOL).build()));
        when(mcpClientService.callToolResult(any(), eq(SERVER), eq(ORIGINAL), any(), any(), any())).thenReturn(
                new McpSchema.CallToolResult(List.of(new McpSchema.TextContent("{\"price\":\"high\"}")), false,
                        Map.of("price", "high")));
        orchestrator.setAnswerShapes(new com.ws.wsAgenticSecurityGateway.intent.setup.ResultConformanceChecker(
                mock(com.ws.wsAgenticSecurityGateway.intent.setup.SetupGate.class), Runnable::run,
                mock(com.ws.wsAgenticSecurityGateway.intent.setup.IntentCapabilityResultCheckRepository.class),
                mock(org.springframework.transaction.PlatformTransactionManager.class)));

        ApprovedRun r = run();

        assertThat(r.outcome()).isEqualTo(ApprovedRun.Outcome.FAILED);
        assertThat(r.code()).isEqualTo("ANSWER_WITHHELD");
        assertThat(r.reason()).isEqualTo(HopOrchestrator.RUN_ANSWER_WITHHELD);
        assertThat(r.result()).as("nothing of the answer is kept or handed back").isNull();
        verify(mcpClientService).callToolResult(anyString(), eq(SERVER), eq(ORIGINAL), any(), any(), any());
        verify(auditService).auditOrchestrationError(any(), any(), eq(SERVER), eq(TOOL),
                eq(com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode.ANSWER_WITHHELD),
                eq(HopOrchestrator.ANSWER_NOT_MATCHING), any(), any(), any(), any());
        verify(egress, never()).classifyAsync(any(), any());
    }
}
