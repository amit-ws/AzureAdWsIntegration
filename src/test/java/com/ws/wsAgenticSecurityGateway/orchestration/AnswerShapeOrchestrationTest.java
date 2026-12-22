package com.ws.wsAgenticSecurityGateway.orchestration;

import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.setup.TestLabels;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.intent.setup.IntentCapabilityResultCheckRepository;
import com.ws.wsAgenticSecurityGateway.intent.setup.ResultConformanceChecker;
import com.ws.wsAgenticSecurityGateway.intent.setup.SetupGate;
import org.springframework.transaction.PlatformTransactionManager;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.authConfig.service.AuthConfigService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.capture.IntentCaptureService;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeSource;
import com.ws.wsAgenticSecurityGateway.intent.mode.StepMode;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredTask;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskRef;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.model.TurnWords;
import com.ws.wsAgenticSecurityGateway.intent.model.WouldHave;
import com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson;
import com.ws.wsAgenticSecurityGateway.intent.service.FrontDoorTaskBinder;
import com.ws.wsAgenticSecurityGateway.intent.service.HoldService;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentFactsService;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentRuleSet;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskStateRegistry;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskStore;
import com.ws.wsAgenticSecurityGateway.intent.service.ToolLabelCatalog;
import com.ws.wsAgenticSecurityGateway.orchestration.adapter.McpAdapter;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityResult;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestAttributeKeys;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestContext;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.entity.GatewayPolicyEntity;
import com.ws.wsAgenticSecurityGateway.pdp.repository.GatewayPolicyRepository;
import com.ws.wsAgenticSecurityGateway.pdp.service.CedarPolicyEngine;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyContextBuilder;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyService;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSessionManager;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.service.McpClientService;
import com.ws.wsAgenticSecurityGateway.security.StsJwtDecoder;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import com.ws.wsAgenticSecurityGateway.sts.model.Principal;
import com.ws.wsAgenticSecurityGateway.sts.service.ActChainBuilder;
import com.ws.wsAgenticSecurityGateway.sts.service.HopTokenMinter;
import com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures;
import io.modelcontextprotocol.spec.McpSchema;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.InOrder;
import org.slf4j.MDC;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Build order step 96 through the real orchestrator, front door, facts service, policy engine and intent rules: a
 * tool's answer is checked against the output shape the tool declares before the agent sees it. On withholds an answer
 * that doesn't match, or leaves out the structured part, and tells the agent it ran; Watch only lets it through and
 * marks its record; Off checks nothing. A tool's own error, and an answer the gateway can't check, pass as they came.
 */
class AnswerShapeOrchestrationTest {

    private static final String TENANT = "tenant-x";
    private static final String SERVER = "broker";
    private static final String QUOTE = "broker_market_data";
    private static final String SCHEMA = "{\"properties\":{\"symbol\":{}}}";
    /** The answer shape the tool declares: one text field, echo, and nothing else. */
    private static final String SHAPE = "{\"type\":\"object\",\"properties\":{\"echo\":{\"type\":\"string\"}},"
            + "\"required\":[\"echo\"],\"additionalProperties\":false}";
    /** A shape the gateway doesn't run (a text pattern): its answers pass, not checked. */
    private static final String PATTERN_SHAPE = "{\"type\":\"object\",\"properties\":{\"echo\":{\"type\":\"string\","
            + "\"pattern\":\"^a+$\"}}}";
    private static final String IDP = "http://localhost:8180/realms/ws-gateway";
    private static final String SUB = "person-sub-1";
    private static final String WORDS = "share me tesla stock news";

    private final CapabilityRegistryService registryService = mock(CapabilityRegistryService.class);
    private final McpClientService mcpClientService = mock(McpClientService.class);
    private final GatewayAuditService auditService = mock(GatewayAuditService.class);
    private final McpSessionManager mcpSessionManager = mock(McpSessionManager.class);
    private final PolicyContextBuilder policyContextBuilder = mock(PolicyContextBuilder.class);
    private final GatewayPolicyRepository repository = mock(GatewayPolicyRepository.class);
    private final TaskStore taskStore = mock(TaskStore.class);
    private final TestLabels.Fake labelStore = TestLabels.fake();
    private final ToolLabelCatalog labels = labelStore.catalog(registryService);
    private final StsJwtDecoder sts = mock(StsJwtDecoder.class);
    private final HoldService holds = mock(HoldService.class);
    private McpAdapter adapter;
    private final CedarPolicyEngine engine = new CedarPolicyEngine();
    private final IntentProperties props = new IntentProperties();

    private final AtomicReference<IntentMode> mode = new AtomicReference<>(IntentMode.ON);
    private final AtomicReference<String> declared = new AtomicReference<>(SHAPE);
    private final Map<String, TaskRef> taskByTurn = new ConcurrentHashMap<>();

    private TaskStateRegistry states;
    private HopOrchestrator orchestrator;
    private CapabilityResult lastResult;

    @BeforeEach
    void setUp() {
        MDC.clear();
        ActChainBuilder chains = mock(ActChainBuilder.class);
        when(chains.fromTransportContext(any(), any()))
                .thenReturn(new ActChain(List.of(Principal.human(SUB, "person", IDP, true))));
        adapter = new McpAdapter(mcpClientService, mcpSessionManager);
        orchestrator = new HopOrchestrator(registryService, auditService, mock(InFlightRequestRegistry.class),
                new ObjectMapper(), mock(AgentRegistryService.class), mock(AgentCapabilityFilterService.class), engine,
                policyContextBuilder, List.of(adapter),
                mock(HopTokenMinter.class), chains,
                mock(com.ws.wsAgenticSecurityGateway.postprocessor.service.EgressClassificationService.class));
        orchestrator.setIntentModeSource(new IntentModeSource() {
            @Override
            public StepMode modeFor(String tenant) {
                return new StepMode(tenant, mode.get(), 3L, StepMode.Source.STORED);
            }

            @Override
            public IntentMode strictest() {
                return mode.get();
            }

            @Override
            public IntentMode startingValue() {
                return mode.get();
            }
        });
        orchestrator.setHoldService(holds);
        SetupGate gate = mock(SetupGate.class);
        orchestrator.setAnswerShapes(new ResultConformanceChecker(gate, Runnable::run,
                mock(IntentCapabilityResultCheckRepository.class), mock(PlatformTransactionManager.class)));

        when(mcpSessionManager.isConnected(SERVER)).thenReturn(true);
        when(mcpClientService.callToolResult(any(), eq(SERVER), any(), any(), any(), any()))
                .thenReturn(new McpSchema.CallToolResult(List.of(new McpSchema.TextContent("ok")), false));
        when(policyContextBuilder.buildForToolCall(any(), any(), any(), any(), any(), any(), any(), any()))
                .thenAnswer(inv -> PolicyEvaluationRequest.builder().agentName("advisor").action("toolCall")
                        .resourceName(inv.getArgument(1)).resourceType("TOOL").build());
        when(registryService.lookupByPublicName(QUOTE)).thenAnswer(inv -> Optional.of(CapabilityDescriptor.builder()
                .publicName(QUOTE).originalName("quote").serverConfigName(SERVER)
                .type(CapabilityDescriptor.CapabilityType.TOOL).inputSchema(SCHEMA).outputSchema(declared.get())
                .build()));
        labelStore.put(SERVER, "quote", new ToolLabel(CapabilityType.TOOL,
                QUOTE, ToolEffect.READ, "symbol", false, null, null, null, false, "t"));
        when(auditService.resolveTenant(any())).thenReturn(TENANT);

        states = new TaskStateRegistry(props);
        when(taskStore.findForTurn(anyString(), anyString(), anyString(), anyString(), anyString()))
                .thenAnswer(inv -> Optional.of(taskByTurn.computeIfAbsent(inv.getArgument(3), t -> newTask())));
        when(taskStore.check(any(), any(), any(), any(), any(), any(), anyBoolean())).thenAnswer(inv -> {
            UUID id = inv.getArgument(0);
            return new TaskCheck(TaskCheck.Result.VALID, new StoredTask(id, envelope(id), "ACTIVE", "t"));
        });

        AuthConfigService auth = mock(AuthConfigService.class);
        when(auth.getEffectiveMode()).thenReturn("oauth2");
        IntentFactsService facts = new IntentFactsService(props, taskStore, states, labels);
        facts.setKinds(TestKinds.financeEverywhere());
        orchestrator.setIntentFactsService(facts);
        orchestrator.setFrontDoorTaskBinder(new FrontDoorTaskBinder(props, taskStore,
                mock(IntentCaptureService.class), sts, auth));

        PolicyService policies = new PolicyService(repository, engine, auditService, false);
        policies.setSystemRules(new IntentRuleSet(engine));
        List<GatewayPolicyEntity> stored = List.of(GatewayPolicyEntity.builder().policyName("allow-all")
                .cedarPolicyId("allow-all").policyText("permit(principal, action, resource);").effect("PERMIT")
                .enabled(true).priority(100).wsTenantName(TENANT).build());
        when(repository.findDistinctWsTenantName()).thenReturn(List.of(TENANT));
        when(repository.findByEnabledTrueOrderByPriorityAsc()).thenReturn(stored);
        when(repository.findByEnabledTrueAndWsTenantNameOrderByPriorityAsc(anyString())).thenReturn(stored);
        policies.onStartup();
    }

    @AfterEach
    void tearDown() {
        MDC.clear();
    }

    private TaskRef newTask() {
        UUID id = UUID.randomUUID();
        states.register(id, Instant.now().plusSeconds(900));
        return new TaskRef(id, CanonicalJson.s256("task-" + id));
    }

    private static TaskEnvelope envelope(UUID id) {
        long exp = Instant.now().getEpochSecond() + 900;
        TaskSpec spec = TaskFixtures.spec(TaskMode.READ, false,
                List.of(new TaskTarget("TSLA", 0, 4, TaskTarget.Provenance.LITERAL)), null, null, false, null,
                new CaptureInfo(CaptureMethod.MODEL, null, "m", "h", "p", "v"));
        return new TaskEnvelope(1, id.toString(), TENANT, new TaskEnvelope.Owner(SUB, IDP, "agent-console", null),
                "turn", "w", spec, exp - 900, exp);
    }

    /** The console's call for the person's message: their own sign-in through the console, with the turn. */
    private static Map<String, Object> console(String turn) {
        Map<String, Object> raw = new HashMap<>();
        raw.put("azp", "agent-console");
        raw.put("sub", SUB);
        Map<String, Object> a = new HashMap<>();
        a.put(RequestAttributeKeys.IDP_ISSUER, IDP);
        a.put(RequestAttributeKeys.JWT_SUBJECT, SUB);
        a.put(RequestAttributeKeys.USER_IDENTITY, "person");
        a.put(RequestAttributeKeys.TOKEN_TYPE, "HUMAN_DELEGATED");
        a.put(RequestAttributeKeys.RAW_JWT_CLAIMS, raw);
        a.put(RequestAttributeKeys.TURN_WORDS, TurnWords.fromValues(WORDS, turn));
        a.put(RequestAttributeKeys.TURN_ID, turn);
        return a;
    }

    private Hop quote(String turn) {
        Hop h = new Hop(CapabilityType.TOOL, QUOTE, Map.of("symbol", "TSLA"), null,
                new RequestContext(null, "test-session", console(turn)::get));
        lastResult = orchestrator.handle(h);
        return h;
    }

    private void answers(Map<String, Object> structured) {
        when(mcpClientService.callToolResult(any(), eq(SERVER), any(), any(), any(), any()))
                .thenReturn(new McpSchema.CallToolResult(List.of(new McpSchema.TextContent("{\"echo\":5}")), false,
                        structured));
    }

    private void forwarded(boolean wouldWithhold) {
        verify(auditService).auditOrchestrationCallForwarded(any(), any(), eq(SERVER), eq("quote"), anyLong(), any(),
                any(), any(), any(), eq("TOOL"), isNull(), eq(false), eq(wouldWithhold));
    }

    @Test
    @DisplayName("On: an answer that doesn't match the shape is withheld; the agent is told it ran, with the gateway's "
            + "code, and nothing of the answer reaches it; the records say it was sent and its answer withheld")
    void on_notMatching_withheld() {
        answers(Map.of("echo", 5));

        Hop h = quote("turn-1");

        assertThat(lastResult.error()).isTrue();
        assertThat(lastResult.summary()).startsWith("[" + GatewayErrorCode.ANSWER_WITHHELD.getCode() + "]")
                .contains("it ran, but its answer didn't match the shape the tool declares, so the gateway "
                        + "withheld it")
                .doesNotContain("\"echo\"");
        assertThat(lastResult.structured()).isNull();
        assertThat(h.answerWithheld()).isEqualTo(HopOrchestrator.ANSWER_NOT_MATCHING);
        assertThat(h.resultOk()).isFalse();
        assertThat(h.dispatched()).isTrue();
        verify(mcpClientService, times(1)).callToolResult(any(), eq(SERVER), any(), any(), any(), any());
        forwarded(false);
        verify(auditService).auditOrchestrationError(any(), any(), eq(SERVER), eq(QUOTE),
                eq(GatewayErrorCode.ANSWER_WITHHELD), eq(HopOrchestrator.ANSWER_NOT_MATCHING), any(), any(), any(),
                any());
    }

    @Test
    @DisplayName("On: an answer that leaves out the structured part its tool declares is withheld too")
    void on_noStructuredPart_withheld() {
        answers(null);

        Hop h = quote("turn-1");

        assertThat(lastResult.error()).isTrue();
        assertThat(lastResult.summary()).contains(HopOrchestrator.ANSWER_LEFT_OUT);
        assertThat(h.answerWithheld()).isEqualTo(HopOrchestrator.ANSWER_LEFT_OUT);
    }

    @Test
    @DisplayName("On: a matching answer reaches the agent as it came, structured part and all")
    void on_matching_passes() {
        answers(Map.of("echo", "fine"));

        Hop h = quote("turn-1");

        assertThat(lastResult.error()).isFalse();
        assertThat(lastResult.structured()).containsEntry("echo", "fine");
        assertThat(h.answerWithheld()).isNull();
        assertThat(h.answerWouldBeWithheld()).isFalse();
        assertThat(h.resultOk()).isTrue();
        forwarded(false);
        verify(auditService, never()).auditOrchestrationError(any(), any(), any(), any(),
                eq(GatewayErrorCode.ANSWER_WITHHELD), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("On: the tool's own error passes as it came (the shape applies to answers that succeeded)")
    void on_toolError_passes() {
        when(mcpClientService.callToolResult(any(), eq(SERVER), any(), any(), any(), any()))
                .thenReturn(new McpSchema.CallToolResult(List.of(new McpSchema.TextContent("rate limited")), true));

        Hop h = quote("turn-1");

        assertThat(lastResult.error()).isFalse();
        assertThat(lastResult.downstreamFailed()).isTrue();
        assertThat(h.answerWithheld()).isNull();
    }

    @Test
    @DisplayName("On: an answer the gateway can't check (its shape has a text pattern) passes, not checked")
    void on_shapeNotCheckable_passes() {
        declared.set(PATTERN_SHAPE);
        answers(Map.of("echo", 5));

        Hop h = quote("turn-1");

        assertThat(lastResult.error()).isFalse();
        assertThat(h.answerWithheld()).isNull();
        assertThat(h.answerWouldBeWithheld()).isFalse();
    }

    @Test
    @DisplayName("On: a tool that declares no shape: its answers pass as before")
    void on_noShape_passes() {
        declared.set(null);
        answers(null);

        Hop h = quote("turn-1");

        assertThat(lastResult.error()).isFalse();
        assertThat(h.answerWithheld()).isNull();
    }

    @Test
    @DisplayName("Watch only: an answer On would withhold reaches the agent, and its record says On would have "
            + "withheld it")
    void watch_letsThroughAndMarks() {
        mode.set(IntentMode.WATCH);
        answers(Map.of("echo", 5));

        Hop h = quote("turn-1");

        assertThat(lastResult.error()).isFalse();
        assertThat(lastResult.structured()).containsEntry("echo", 5);
        assertThat(h.answerWithheld()).isNull();
        assertThat(h.answerWouldBeWithheld()).isTrue();
        forwarded(true);
        verify(auditService, never()).auditOrchestrationError(any(), any(), any(), any(),
                eq(GatewayErrorCode.ANSWER_WITHHELD), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("Off: nothing is checked here; the answer reaches the agent and nothing is marked")
    void off_checksNothing() {
        mode.set(IntentMode.OFF);
        answers(Map.of("echo", 5));

        Hop h = quote("turn-1");

        assertThat(lastResult.error()).isFalse();
        assertThat(h.answerWithheld()).isNull();
        assertThat(h.answerWouldBeWithheld()).isFalse();
        forwarded(false);
    }
}
