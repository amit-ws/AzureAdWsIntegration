package com.ws.wsAgenticSecurityGateway.orchestration;

import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.setup.TestLabels;
import com.fasterxml.jackson.databind.ObjectMapper;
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
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Watch only through the real orchestrator, front door, facts service, policy engine and intent rules (M0b step 7).
 * Off's answer is the one that counts, and On's is recorded beside it. Working out On's answer can fail without
 * touching Off's: the step goes ahead as in Off and the record says the check failed. A tool call is noted on its task
 * right before it goes out, only in Watch only, so a card can't run it a second time later; the first Watch step of a
 * request withdraws its waiting cards.
 */
class WatchOnlyOrchestrationTest {

    private static final String TENANT = "tenant-x";
    private static final String SERVER = "broker";
    private static final String QUOTE = "broker_market_data";
    private static final String SCHEMA = "{\"properties\":{\"symbol\":{}}}";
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

    private final AtomicReference<IntentMode> mode = new AtomicReference<>(IntentMode.WATCH);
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

        when(mcpSessionManager.isConnected(SERVER)).thenReturn(true);
        when(mcpClientService.callToolResult(any(), eq(SERVER), any(), any(), any(), any()))
                .thenReturn(new McpSchema.CallToolResult(List.of(new McpSchema.TextContent("ok")), false));
        when(policyContextBuilder.buildForToolCall(any(), any(), any(), any(), any(), any(), any(), any()))
                .thenAnswer(inv -> PolicyEvaluationRequest.builder().agentName("advisor").action("toolCall")
                        .resourceName(inv.getArgument(1)).resourceType("TOOL").build());
        when(registryService.lookupByPublicName(QUOTE)).thenReturn(Optional.of(CapabilityDescriptor.builder()
                .publicName(QUOTE).originalName("quote").serverConfigName(SERVER)
                .type(CapabilityDescriptor.CapabilityType.TOOL).inputSchema(SCHEMA).build()));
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

    /** The would-have each Watch only decision row was written with, in order. */
    private List<WouldHave> watchedRows() {
        ArgumentCaptor<WouldHave> would = ArgumentCaptor.forClass(WouldHave.class);
        verify(auditService, org.mockito.Mockito.atLeast(0)).auditPdpDecisionWatched(any(), any(), any(), any(),
                any(), any(), any(), any(), any(), any(), anyLong(), any(), any(), any(), any(), would.capture());
        return would.getAllValues();
    }

    @Test
    @DisplayName("a step On would also allow: it goes ahead, its row says ALLOW for both, with the time Watch added")
    void bothAllow() {
        Hop h = quote("turn-1");

        assertThat(lastResult.error()).isFalse();
        assertThat(watchedRows()).singleElement().satisfies(w -> {
            assertThat(w.decision()).isEqualTo("ALLOW");
            assertThat(w.durationMicros()).isNotNull().isNotNegative();
        });
        assertThat(h.wouldHave()).isNotNull();
        verify(auditService, never()).auditPdpDecisionRendered(any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), anyLong(), any(), any(), any(), any());
        // Build order step 56: Watch only acts as before, so its record stays in the background.
        verify(auditService, never()).recordPdpDecisionNow(any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), any(), anyLong(), any(), any(), any(), any(), any());
    }

    /** The policy request each evaluation-requested row was written with, in order. */
    private List<PolicyEvaluationRequest> requestedRows() {
        ArgumentCaptor<Object> context = ArgumentCaptor.forClass(Object.class);
        verify(auditService, org.mockito.Mockito.atLeast(0)).auditPdpEvaluationRequested(any(), any(), any(), any(),
                any(), any(), context.capture(), any(), any(), any(), any());
        return context.getAllValues().stream().map(PolicyEvaluationRequest.class::cast).toList();
    }

    private static boolean hasIntentFacts(PolicyEvaluationRequest r) {
        return r.getCustomAttributes() != null && r.getCustomAttributes().keySet().stream()
                .anyMatch(IntentFacts::isReserved);
    }

    @Test
    @DisplayName("Off's rules decide on the request as built, and that is the one recorded: in Watch only the request's "
            + "facts reach only On's answer, never the record or the decision that counts; On records them")
    void watchRecordsTheRequestAsBuilt() {
        Hop watched = quote("turn-1");
        mode.set(IntentMode.ON);
        quote("turn-2");

        List<PolicyEvaluationRequest> recorded = requestedRows();
        assertThat(recorded).hasSize(2);
        assertThat(hasIntentFacts(recorded.get(0))).as("Watch only: no intent facts recorded").isFalse();
        assertThat(watched.intentFacts()).as("worked out all the same, for On's answer")
                .containsEntry(IntentFacts.ON, true);
        assertThat(recorded.get(1).getCustomAttributes()).as("On: the facts it decided on")
                .containsEntry(IntentFacts.ON, true);
    }

    @Test
    @DisplayName("build order step 91: On's answer is worked out knowing whether the step goes with the agent's own "
            + "sign-in to the service, as On's hold would; one the gateway can't tell about counts as the agent's own")
    void onsAnswerKnowsTheAgentsOwnSignIn() {
        quote("turn-1");
        ArgumentCaptor<com.ws.wsAgenticSecurityGateway.intent.model.HoldRequest> asked =
                ArgumentCaptor.forClass(com.ws.wsAgenticSecurityGateway.intent.model.HoldRequest.class);
        verify(holds).projectPrior(asked.capture());
        assertThat(asked.getValue().ownCredentials()).isFalse();

        com.ws.wsAgenticSecurityGateway.protocol.mcp.session.SessionManager sessions =
                mock(com.ws.wsAgenticSecurityGateway.protocol.mcp.session.SessionManager.class);
        when(sessions.getCurrentSession()).thenThrow(new IllegalStateException("can't tell"));
        adapter.setSessionManager(sessions);
        quote("turn-2");
        verify(holds, times(2)).projectPrior(asked.capture());
        assertThat(asked.getValue().ownCredentials()).isTrue();
    }

    @Test
    @DisplayName("working out On's answer fails: the step still goes ahead as Off decided, and the record says the "
            + "check failed, never a decision")
    void wouldHaveCheckFails_offStands() {
        when(holds.projectPrior(any())).thenThrow(new IllegalStateException("store down"));

        Hop h = quote("turn-1");

        assertThat(lastResult.error()).as("Off's answer counts").isFalse();
        verify(mcpClientService, times(1)).callToolResult(any(), eq(SERVER), any(), any(), any(), any());
        assertThat(watchedRows()).singleElement().satisfies(w -> {
            assertThat(w.decision()).isEqualTo(WouldHave.ERROR);
            assertThat(w.reason()).isEqualTo(WouldHave.CHECK_FAILED);
        });
        assertThat(h.wouldHave().decision()).isEqualTo(WouldHave.ERROR);
    }

    @Test
    @DisplayName("the request's first Watch step withdraws its cards, then the call is noted on its task right before it "
            + "goes out; Off and On never note a call")
    void notedRightBeforeTheCall_onlyInWatch() {
        Hop watched = quote("turn-1");
        InOrder order = inOrder(holds, mcpClientService);
        order.verify(holds).firstWatchStep(eq(watched), any());
        order.verify(holds).noteWatchSent(watched, SCHEMA);
        order.verify(mcpClientService).callToolResult(any(), eq(SERVER), any(), any(), any(), any());

        mode.set(IntentMode.ON);
        quote("turn-2");
        mode.set(IntentMode.OFF);
        quote("turn-3");

        verify(holds, times(1)).noteWatchSent(any(), any());
        verify(holds, times(1)).firstWatchStep(any(), any());
        verify(mcpClientService, times(3)).callToolResult(any(), eq(SERVER), any(), any(), any(), any());
    }
}
