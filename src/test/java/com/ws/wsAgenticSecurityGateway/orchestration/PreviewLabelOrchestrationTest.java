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
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRiskTier;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelPreviews;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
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
 * A label tried in preview through the real orchestrator, front door, facts service, policy engine and intent rules
 * (build order step 42). The tool has no label, so in On its steps are blocked or asked about; the label in preview
 * would let them through. It decides nothing: the step goes as it would without it, and what the preview would have
 * done is only recorded, beside the decision that counted (On) or the one On would have made (Watch only). In Off
 * nothing is worked out for it.
 */
class PreviewLabelOrchestrationTest {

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
    private final CedarPolicyEngine engine = new CedarPolicyEngine();
    private final IntentProperties props = new IntentProperties();
    private final LabelPreviews previews = mock(LabelPreviews.class);
    private static final UUID PREVIEW = UUID.randomUUID();

    private final AtomicReference<IntentMode> mode = new AtomicReference<>(IntentMode.ON);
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
        orchestrator = new HopOrchestrator(registryService, auditService, mock(InFlightRequestRegistry.class),
                new ObjectMapper(), mock(AgentRegistryService.class), mock(AgentCapabilityFilterService.class), engine,
                policyContextBuilder, List.of(new McpAdapter(mcpClientService, mcpSessionManager)),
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
        facts.setLabelPreviews(previews);
        orchestrator.setIntentFactsService(facts);
        orchestrator.setLabelPreviews(previews);
        when(previews.forHop(any(), eq(TENANT))).thenReturn(Optional.of(new LabelPreviews.Applied(PREVIEW,
                new ToolLabel(CapabilityType.TOOL, QUOTE, ToolEffect.READ, "symbol", false, null, null, null, false,
                        null), LabelRiskTier.NONE, "MCP", SERVER, "quote")));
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

    private record Recorded(IntentMode mode, String decided, PolicyEvaluationResult would, boolean failed) {
    }

    private List<Recorded> recorded() {
        ArgumentCaptor<IntentMode> modes = ArgumentCaptor.forClass(IntentMode.class);
        ArgumentCaptor<String> decided = ArgumentCaptor.forClass(String.class);
        ArgumentCaptor<PolicyEvaluationResult> would = ArgumentCaptor.forClass(PolicyEvaluationResult.class);
        ArgumentCaptor<Boolean> failed = ArgumentCaptor.forClass(Boolean.class);
        verify(previews, org.mockito.Mockito.atLeast(0)).record(eq(TENANT), eq(PREVIEW), any(), modes.capture(), any(),
                decided.capture(), any(), would.capture(), failed.capture(), anyLong());
        List<Recorded> out = new java.util.ArrayList<>();
        for (int i = 0; i < modes.getAllValues().size(); i++) {
            out.add(new Recorded(modes.getAllValues().get(i), decided.getAllValues().get(i),
                    would.getAllValues().get(i), failed.getAllValues().get(i)));
        }
        return out;
    }

    @Test
    @DisplayName("On: the step is decided as without the preview (blocked or asked, never run), and the preview's "
            + "'would allow' is only recorded beside that decision")
    void on_previewDecidesNothing_onlyRecorded() {
        quote("turn-1");

        assertThat(lastResult.error()).as("no label decides: the step doesn't go ahead").isTrue();
        verify(mcpClientService, never()).callToolResult(any(), any(), any(), any(), any(), any());
        assertThat(recorded()).singleElement().satisfies(r -> {
            assertThat(r.mode()).isEqualTo(IntentMode.ON);
            assertThat(r.decided()).isNotEqualTo("ALLOW");
            assertThat(r.failed()).isFalse();
            assertThat(r.would().isAllowed()).as("the label in preview would let it through").isTrue();
        });
    }

    @Test
    @DisplayName("Watch only: Off's answer counts and the step runs; the preview is compared with what On would have "
            + "done, not with Off")
    void watch_comparedWithWhatOnWouldHaveDone() {
        mode.set(IntentMode.WATCH);
        Hop h = quote("turn-1");

        assertThat(lastResult.error()).isFalse();
        verify(mcpClientService, times(1)).callToolResult(any(), eq(SERVER), any(), any(), any(), any());
        assertThat(h.wouldHave()).isNotNull();
        assertThat(recorded()).singleElement().satisfies(r -> {
            assertThat(r.mode()).isEqualTo(IntentMode.WATCH);
            assertThat(r.decided()).isEqualTo(h.wouldHave().decision()).isNotEqualTo("ALLOW");
            assertThat(r.would().isAllowed()).isTrue();
        });
    }

    @Test
    @DisplayName("Off: nothing is worked out for the label in preview, and nothing is recorded")
    void off_nothingRecorded() {
        mode.set(IntentMode.OFF);
        quote("turn-1");

        assertThat(lastResult.error()).isFalse();
        verify(previews, never()).record(any(), any(), any(), any(), any(), any(), any(), any(), anyBoolean(),
                anyLong());
    }

    @Test
    @DisplayName("Off: a step that somehow carried a preview still records nothing (a second guard behind the facts)")
    void off_nothingRecordedEvenIfTheStepCarriesAPreview() {
        mode.set(IntentMode.OFF);
        IntentFactsService carrying = org.mockito.Mockito.mock(IntentFactsService.class);
        org.mockito.Mockito.doAnswer(inv -> {
            com.ws.wsAgenticSecurityGateway.orchestration.model.Hop h = inv.getArgument(0);
            h.setPreviewFacts(com.ws.wsAgenticSecurityGateway.intent.model.PreviewFacts.of(PREVIEW, Map.of()));
            return null;
        }).when(carrying).apply(any(), any(), any(), any(), any());
        orchestrator.setIntentFactsService(carrying);
        quote("turn-1");

        assertThat(lastResult.error()).isFalse();
        verify(previews, never()).record(any(), any(), any(), any(), any(), any(), any(), any(), anyBoolean(),
                anyLong());
    }

    @Test
    @DisplayName("the label in preview being the one in force changes nothing either: both allow, recorded the same")
    void sameAsInForce_recordedTheSame() {
        labelStore.put(SERVER, "quote", new ToolLabel(CapabilityType.TOOL,
                QUOTE, ToolEffect.READ, "symbol", false, null, null, null, false, "t"));
        quote("turn-1");

        assertThat(lastResult.error()).isFalse();
        assertThat(recorded()).singleElement().satisfies(r -> {
            assertThat(r.decided()).isEqualTo("ALLOW");
            assertThat(r.would().isAllowed()).isTrue();
        });
    }

    @Test
    @DisplayName("Watch only: both sides are plain rule answers, so the person's earlier answer, which On's hold would "
            + "apply, doesn't make the preview look different")
    void watch_comparesPlainRuleAnswers() {
        labelStore.put(SERVER, "quote", new ToolLabel(CapabilityType.TOOL,
                QUOTE, ToolEffect.READ, "symbol", false, null, null, null, false, "t"));
        when(holds.projectPrior(any())).thenReturn(Optional.of(new WouldHave.Projection(
                com.ws.wsAgenticSecurityGateway.intent.model.HoldOutcome.Result.ALREADY_HANDLED, null)));
        mode.set(IntentMode.WATCH);
        Hop h = quote("turn-1");

        assertThat(h.wouldHave().decision()).as("On's hold would have refused a second run").isEqualTo("DENY");
        assertThat(recorded()).singleElement().satisfies(r -> {
            assertThat(r.decided()).as("the rules' own answer").isEqualTo("ALLOW");
            assertThat(r.would().isAllowed()).isTrue();
        });
    }
}

