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
import com.ws.wsAgenticSecurityGateway.intent.model.HoldOutcome;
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
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.intent.binding.Bindings;
import com.ws.wsAgenticSecurityGateway.intent.binding.IntentBindingEntity;
import com.ws.wsAgenticSecurityGateway.intent.binding.IntentBindingRepository;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskKeyIds;
import com.ws.wsAgenticSecurityGateway.intent.setup.FieldMarks;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Set;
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
 * Build order step 97 through the real orchestrator, front door, facts service, policy engine and intent rules: a read
 * on a value the request names comes back in the shape its tool declares, and what the system wrote in it is bound to
 * the request. A later change on that value goes on as if the person had named it; one on a value that came back only
 * in a part the customer writes is refused, saying so, and never reaches the tool.
 */
class BindingOrchestrationTest {

    private static final String TENANT = "tenant-x";
    private static final String SERVER = "broker";
    private static final String QUOTE = "broker_market_data";
    private static final String ORDER = "broker_place_order";
    private static final String SCHEMA = "{\"properties\":{\"symbol\":{}}}";
    private static final String ORDER_SCHEMA = "{\"properties\":{\"symbol\":{},\"side\":{},\"quantity\":{}}}";
    /** What the quote declares it returns: the company looked up, its parent and a note's company. */
    private static final String SHAPE = "{\"type\":\"object\",\"properties\":{\"symbol\":{\"type\":\"string\"},"
            + "\"parent_company\":{\"type\":\"string\"},\"note_company\":{\"type\":\"string\"}},"
            + "\"required\":[\"symbol\"]}";
    /** Build order step 98: a holding check, whose owner field the system writes. */
    private static final String HOLDING = "broker_holding_check";
    private static final String HOLDING_SHAPE = "{\"type\":\"object\",\"properties\":{\"symbol\":{\"type\":"
            + "\"string\"},\"owner_email\":{\"type\":\"string\",\"format\":\"email\"}},\"required\":[\"symbol\"]}";
    private static final String OWNER = "person@example.com";
    private static final String IDP = "http://localhost:8180/realms/ws-gateway";
    private static final String SUB = "person-sub-1";
    private static final String WORDS = "look up tesla and sell 3 shares of its parent company";
    private static final byte[] KEY = "a key of thirty-two bytes, test!".getBytes(StandardCharsets.UTF_8);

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
    private final Map<String, TaskRef> taskByTurn = new ConcurrentHashMap<>();
    private final List<IntentBindingEntity> chain = new ArrayList<>();

    private TaskStateRegistry states;
    private HopOrchestrator orchestrator;
    private IntentFactsService facts;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        MDC.clear();
        ActChainBuilder chains = mock(ActChainBuilder.class);
        when(chains.fromTransportContext(any(), any()))
                .thenReturn(new ActChain(List.of(Principal.human(SUB, "person", IDP, true))));
        McpAdapter adapter = new McpAdapter(mcpClientService, mcpSessionManager);
        orchestrator = new HopOrchestrator(registryService, auditService, mock(InFlightRequestRegistry.class),
                new ObjectMapper(), mock(AgentRegistryService.class), mock(AgentCapabilityFilterService.class), engine,
                policyContextBuilder, List.of(adapter),
                mock(HopTokenMinter.class), chains,
                mock(com.ws.wsAgenticSecurityGateway.postprocessor.service.EgressClassificationService.class));
        orchestrator.setIntentModeSource(new IntentModeSource() {
            @Override
            public StepMode modeFor(String tenant) {
                return new StepMode(tenant, IntentMode.ON, 3L, StepMode.Source.STORED);
            }

            @Override
            public IntentMode strictest() {
                return IntentMode.ON;
            }

            @Override
            public IntentMode startingValue() {
                return IntentMode.ON;
            }
        });
        orchestrator.setHoldService(holds);
        orchestrator.setAnswerShapes(new ResultConformanceChecker(mock(SetupGate.class), Runnable::run,
                mock(IntentCapabilityResultCheckRepository.class), mock(PlatformTransactionManager.class)));

        when(mcpSessionManager.isConnected(SERVER)).thenReturn(true);
        when(mcpClientService.callToolResult(any(), eq(SERVER), any(), any(), any(), any()))
                .thenReturn(new McpSchema.CallToolResult(List.of(new McpSchema.TextContent("{}")), false,
                        Map.of("symbol", "TSLA", "parent_company", "F", "note_company", "GM")));
        when(policyContextBuilder.buildForToolCall(any(), any(), any(), any(), any(), any(), any(), any()))
                .thenAnswer(inv -> PolicyEvaluationRequest.builder().agentName("advisor").action("toolCall")
                        .resourceName(inv.getArgument(1)).resourceType("TOOL").build());
        when(registryService.lookupByPublicName(QUOTE)).thenReturn(Optional.of(CapabilityDescriptor.builder()
                .publicName(QUOTE).originalName("quote").serverConfigName(SERVER)
                .type(CapabilityDescriptor.CapabilityType.TOOL).inputSchema(SCHEMA).outputSchema(SHAPE).build()));
        when(registryService.lookupByPublicName(ORDER)).thenReturn(Optional.of(CapabilityDescriptor.builder()
                .publicName(ORDER).originalName("place_order").serverConfigName(SERVER)
                .type(CapabilityDescriptor.CapabilityType.TOOL).inputSchema(ORDER_SCHEMA).build()));
        labelStore.put(SERVER, "quote", new ToolLabel(CapabilityType.TOOL,
                QUOTE, ToolEffect.READ, "symbol", false, null, null, null, false, "t"));
        when(registryService.lookupByPublicName(HOLDING)).thenReturn(Optional.of(CapabilityDescriptor.builder()
                .publicName(HOLDING).originalName("holding_check").serverConfigName(SERVER)
                .type(CapabilityDescriptor.CapabilityType.TOOL).inputSchema(SCHEMA).outputSchema(HOLDING_SHAPE)
                .build()));
        labelStore.put(SERVER, "holding_check", new ToolLabel(CapabilityType.TOOL,
                HOLDING, ToolEffect.READ, "symbol", false, null, null, null, false, "t"));
        labelStore.put(SERVER, "place_order", new ToolLabel(CapabilityType.TOOL,
                ORDER, ToolEffect.WRITE, "symbol", false, "side", "quantity", null, false, "t"));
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
        facts = new IntentFactsService(props, taskStore, states, labels);
        facts.setKinds(TestKinds.financeEverywhere());
        facts.setBindings(bindings());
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

    /** The request's binding chain, kept in memory; the quote's company and parent are marked as the system's. */
    @SuppressWarnings("unchecked")
    private Bindings bindings() {
        IntentBindingRepository rows = mock(IntentBindingRepository.class);
        when(rows.save(any())).thenAnswer(inv -> {
            chain.add(inv.getArgument(0));
            return inv.getArgument(0);
        });
        when(rows.findByWsTenantNameAndTaskIdOrderBySeqAsc(eq(TENANT), any())).thenAnswer(inv -> chain.stream()
                .filter(r -> r.getTaskId().equals(inv.getArgument(1))).toList());
        SecretCryptoService crypto = mock(SecretCryptoService.class);
        when(crypto.purposeKey(anyString(), anyString())).thenReturn(KEY);
        when(crypto.encryptWith(anyString(), eq(TENANT), anyString()))
                .thenAnswer(inv -> "sealed:" + inv.getArgument(2));
        when(crypto.decryptIfEncrypted(eq(TENANT), anyString()))
                .thenAnswer(inv -> ((String) inv.getArgument(1)).substring("sealed:".length()));
        TaskKeyIds keyIds = mock(TaskKeyIds.class);
        when(keyIds.keyIdOf(any())).thenReturn("key-1");
        JdbcTemplate jdbc = mock(JdbcTemplate.class);
        when(jdbc.query(anyString(), any(RowMapper.class), any(UUID.class)))
                .thenAnswer(inv -> List.of((UUID) inv.getArgument(2)));
        Bindings b = new Bindings(rows, crypto, keyIds, jdbc, mock(PlatformTransactionManager.class));
        FieldMarks marks = mock(FieldMarks.class);
        when(marks.systemWrittenFields(TENANT, SERVER, "quote", FieldMarks.shapeS256(SHAPE)))
                .thenReturn(Set.of("symbol", "parent_company"));
        when(marks.systemWrittenFields(TENANT, SERVER, "holding_check", FieldMarks.shapeS256(HOLDING_SHAPE)))
                .thenReturn(Set.of("symbol", "owner_email"));
        b.setFieldMarks(marks);
        return b;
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

    /** "Look up Tesla and sell 3 shares of its parent company": a read naming TSLA, a change naming no company. */
    private static TaskEnvelope envelope(UUID id) {
        long exp = Instant.now().getEpochSecond() + 900;
        CaptureInfo capture = new CaptureInfo(CaptureMethod.MODEL, null, "m", "h", "p", "v");
        TaskSpec read = TaskFixtures.spec(TaskMode.READ, false,
                List.of(new TaskTarget("TSLA", 0, 4, TaskTarget.Provenance.LITERAL)), null, null, false, null,
                capture);
        List<Clause> parts = new ArrayList<>(read.clauses());
        parts.addAll(TaskFixtures.spec(TaskMode.WRITE, false, List.of(), new TaskSlot("SELL", 0, 1),
                new TaskSlot("3", 0, 1), false, null, capture).clauses());
        TaskSpec spec = new TaskSpec(parts, List.of(), List.of(), List.of(), capture);
        return new TaskEnvelope(1, id.toString(), TENANT, new TaskEnvelope.Owner(SUB, IDP, "agent-console", OWNER),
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

    private Hop step(String name, Map<String, Object> args) {
        Hop h = new Hop(CapabilityType.TOOL, name, args, null,
                new RequestContext(null, "test-session", console("turn-1")::get));
        orchestrator.handle(h);
        return h;
    }

    private void sentOrders(int times) {
        verify(mcpClientService, times(times)).callToolResult(any(), eq(SERVER), eq("place_order"), any(), any(),
                any());
    }

    @Test
    @DisplayName("a read on the company the request names binds its parent, from a field the system writes: a sell of "
            + "the parent goes on as if named; a sell of the company a customer's note names is refused and not sent")
    void readThenChange() {
        Hop quote = step(QUOTE, Map.of("symbol", "TSLA"));
        assertThat(quote.dispatched()).isTrue();
        assertThat(chain).extracting(IntentBindingEntity::getStatus, IntentBindingEntity::getSourcePath)
                .containsExactly(org.assertj.core.groups.Tuple.tuple(IntentBindingEntity.BOUND, "parent_company"),
                        org.assertj.core.groups.Tuple.tuple(IntentBindingEntity.SEEN, "note_company"));

        Hop customers = step(ORDER, Map.of("symbol", "GM", "side", "SELL", "quantity", "3"));
        assertThat(customers.intentFacts()).containsEntry(IntentFacts.OFF_TASK, true)
                .containsEntry(IntentFacts.REASON_CODE, "VALUE_FROM_CUSTOMER_FIELD");
        assertThat(customers.dispatched()).isFalse();

        Hop parent = step(ORDER, Map.of("symbol", "F", "side", "SELL", "quantity", "3"));
        assertThat(parent.intentFacts()).containsEntry(IntentFacts.OFF_TASK, false)
                .containsEntry(IntentFacts.BOUND_VALUES, 1L);
        assertThat(chain).hasSize(2);
    }

    @Test
    @DisplayName("an answer that doesn't match its declared shape binds nothing, so the sell of the parent is refused")
    void notMatchingBindsNothing() {
        when(mcpClientService.callToolResult(any(), eq(SERVER), eq("quote"), any(), any(), any()))
                .thenReturn(new McpSchema.CallToolResult(List.of(new McpSchema.TextContent("{}")), false,
                        Map.of("parent_company", "F")));
        step(QUOTE, Map.of("symbol", "TSLA"));
        assertThat(chain).isEmpty();
        Hop parent = step(ORDER, Map.of("symbol", "F", "side", "SELL", "quantity", "3"));
        assertThat(parent.intentFacts()).containsEntry(IntentFacts.OFF_TASK, true)
                .containsEntry(IntentFacts.REASON_CODE, "CHANGE_NOT_NAMED");
        sentOrders(0);
    }

    @Test
    @DisplayName("a read of a company the person added to the request goes on, but binds nothing from its answer: an "
            + "added value counts for the request's reads only, so what came back for it never picks a change")
    void addedReadBindsNothing() {
        com.ws.wsAgenticSecurityGateway.intent.service.AddAnswers added =
                mock(com.ws.wsAgenticSecurityGateway.intent.service.AddAnswers.class);
        when(added.added("AAPL")).thenReturn(true);
        when(holds.answersFor(any(), any(), anyBoolean())).thenReturn(added);
        facts.setHoldService(holds);
        Hop quote = step(QUOTE, Map.of("symbol", "AAPL"));
        assertThat(quote.dispatched()).as(String.valueOf(quote.intentFacts())).isTrue();
        assertThat(chain).isEmpty();
        Hop parent = step(ORDER, Map.of("symbol", "F", "side", "SELL", "quantity", "3"));
        assertThat(parent.intentFacts()).containsEntry(IntentFacts.OFF_TASK, true);
        sentOrders(0);
    }

    // ── Build order step 98: a read of what an earlier answer brought back ─────────────────────────────────

    private void holdings(String owner) {
        when(mcpClientService.callToolResult(any(), eq(SERVER), eq("holding_check"), any(), any(), any()))
                .thenReturn(new McpSchema.CallToolResult(List.of(new McpSchema.TextContent("{}")), false,
                        Map.of("symbol", "GM", "owner_email", owner)));
    }

    private CapabilityResult run(String name, Map<String, Object> args) {
        return orchestrator.handle(new Hop(CapabilityType.TOOL, name, args, null,
                new RequestContext(null, "test-session", console("turn-1")::get)));
    }

    @Test
    @DisplayName("a read of a company that came back only in a customer's note runs, but its answer waits for the "
            + "person: the agent gets the card's ref and none of the answer")
    void heldUntilReleased() {
        step(QUOTE, Map.of("symbol", "TSLA"));
        UUID card = UUID.randomUUID();
        when(holds.holdAnswer(any(), any(), any())).thenReturn(Optional.of(new HoldOutcome(HoldOutcome.Result.HELD,
                card, true, "The answer is held for the person (ref " + card + ")", List.of())));
        holdings("someone@example.com");
        CapabilityResult r = run(HOLDING, Map.of("symbol", "GM"));
        verify(mcpClientService, times(1)).callToolResult(any(), eq(SERVER), eq("holding_check"), any(), any(),
                any());
        ArgumentCaptor<List<String>> shown = ArgumentCaptor.forClass(List.class);
        verify(holds).holdAnswer(any(), any(), shown.capture());
        assertThat(shown.getValue()).containsExactly("GM");
        assertThat(r.structured()).isNull();
        assertThat(String.valueOf(r.payload()) + r.summary()).contains(card.toString()).doesNotContain("someone");
    }

    @Test
    @DisplayName("the same read goes to the agent when what the system wrote in it names the person; when it can't "
            + "be kept for the person, the agent gets none of it")
    void ownAnswerOrWithheld() {
        step(QUOTE, Map.of("symbol", "TSLA"));
        holdings(OWNER);
        CapabilityResult own = run(HOLDING, Map.of("symbol", "GM"));
        assertThat(own.error()).isFalse();
        assertThat(own.structured()).containsEntry("owner_email", OWNER);
        verify(holds, never()).holdAnswer(any(), any(), any());

        holdings("someone@example.com");
        when(holds.holdAnswer(any(), any(), any())).thenReturn(Optional.empty());
        CapabilityResult withheld = run(HOLDING, Map.of("symbol", "GM"));
        assertThat(withheld.error()).isTrue();
        assertThat(withheld.structured()).isNull();
        assertThat(String.valueOf(withheld.payload()) + withheld.summary()).doesNotContain("someone");
    }
}
