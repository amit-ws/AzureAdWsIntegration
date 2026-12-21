package com.ws.wsAgenticSecurityGateway.orchestration;

import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.setup.TestLabels;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.audit.service.RunStamp;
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
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;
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
import com.ws.wsAgenticSecurityGateway.intent.model.WordsOutcome;
import com.ws.wsAgenticSecurityGateway.intent.run.IntentRunEntity;
import com.ws.wsAgenticSecurityGateway.intent.run.RunKey;
import com.ws.wsAgenticSecurityGateway.intent.run.RunOrigin;
import com.ws.wsAgenticSecurityGateway.intent.run.RunService;
import com.ws.wsAgenticSecurityGateway.intent.run.RunStore;
import com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson;
import com.ws.wsAgenticSecurityGateway.intent.service.FrontDoorTaskBinder;
import com.ws.wsAgenticSecurityGateway.intent.service.HoldService;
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
import com.ws.wsAgenticSecurityGateway.sts.model.TaskRefClaim;
import com.ws.wsAgenticSecurityGateway.sts.service.ActChainBuilder;
import com.ws.wsAgenticSecurityGateway.sts.service.HopTokenMinter;
import com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures;
import io.modelcontextprotocol.spec.McpSchema;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;

import java.time.Instant;
import java.util.ArrayList;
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
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Off, then On (M0b step 6), end to end through the real orchestrator, front door, facts service, policy engine and
 * intent rules, with the run store in memory and the state switched between steps. A request that took a step while
 * task checks were off can't go on once they are on: its later steps, its agents' steps and its task are refused with
 * the "send again" text, and a new message is a new request. When the run store can't be read, On refuses the step
 * with the fail-closed text and Off carries on; an Off mark the store couldn't take still holds from memory and is
 * written once the store is back.
 */
class OffToOnFailClosedTest {

    private static final String TENANT = "tenant-x";
    private static final String SERVER = "broker";
    private static final String QUOTE = "broker_market_data";
    private static final String IDP = "http://localhost:8180/realms/ws-gateway";
    private static final String STS = "https://gateway.local/sts/tenant-x";
    private static final String SUB = "person-sub-1";
    private static final String WORDS = "share me tesla stock news";
    private static final String OFF_TEXT = HopOrchestrator.OFF_STEP_TEXT;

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

    private final AtomicReference<IntentMode> mode = new AtomicReference<>(IntentMode.ON);
    /** Tasks stopped in the store, by id, with their stop code. */
    private final Map<UUID, String> stopped = new ConcurrentHashMap<>();
    /** The turn's task, as the front door finds it. */
    private final Map<String, TaskRef> taskByTurn = new ConcurrentHashMap<>();
    /** The run in the log context while the tool ran, per call. */
    private final List<String> runInLogContext = new ArrayList<>();

    private TaskStateRegistry states;
    private MemoryRunStore store;
    private RunService runs;
    private HopOrchestrator orchestrator;
    private InFlightRequestRegistry inFlight;

    @BeforeEach
    void setUp() {
        MDC.clear();
        ActChainBuilder chains = mock(ActChainBuilder.class);
        when(chains.fromTransportContext(any(), any()))
                .thenReturn(new ActChain(List.of(Principal.human(SUB, "person", IDP, true))));
        inFlight = mock(InFlightRequestRegistry.class);
        orchestrator = new HopOrchestrator(registryService, auditService, inFlight,
                new ObjectMapper(), mock(AgentRegistryService.class), mock(AgentCapabilityFilterService.class), engine,
                policyContextBuilder, List.of(new McpAdapter(mcpClientService, mcpSessionManager)),
                mock(HopTokenMinter.class), chains,
                mock(com.ws.wsAgenticSecurityGateway.postprocessor.service.EgressClassificationService.class));
        orchestrator.setIntentModeSource(new IntentModeSource() {
            @Override
            public StepMode modeFor(String tenant) {
                return new StepMode(tenant, mode.get(), 7L, StepMode.Source.STORED);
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

        when(mcpSessionManager.isConnected(SERVER)).thenReturn(true);
        doAnswer(inv -> {
            runInLogContext.add(MDC.get("wsRunId"));
            return new McpSchema.CallToolResult(List.of(new McpSchema.TextContent("ok")), false);
        }).when(mcpClientService).callToolResult(any(), eq(SERVER), any(), any(), any(), any());
        when(policyContextBuilder.buildForToolCall(any(), any(), any(), any(), any(), any(), any(), any()))
                .thenAnswer(inv -> PolicyEvaluationRequest.builder().agentName("advisor").action("toolCall")
                        .resourceName(inv.getArgument(1)).resourceType("TOOL").build());
        when(registryService.lookupByPublicName(QUOTE)).thenReturn(Optional.of(CapabilityDescriptor.builder()
                .publicName(QUOTE).originalName("quote").serverConfigName(SERVER)
                .type(CapabilityDescriptor.CapabilityType.TOOL).inputSchema("{\"properties\":{\"symbol\":{}}}")
                .build()));
        labelStore.put(SERVER, "quote", new ToolLabel(CapabilityType.TOOL,
                QUOTE, ToolEffect.READ, "symbol", false, null, null, null, false, "t"));
        when(auditService.resolveTenant(any())).thenReturn(TENANT);

        // The tasks: one per turn, valid until the store stops it.
        states = new TaskStateRegistry(props);
        when(taskStore.findForTurn(anyString(), anyString(), anyString(), anyString(), anyString()))
                .thenAnswer(inv -> Optional.of(taskByTurn.computeIfAbsent(inv.getArgument(3), t -> newTask())));
        when(taskStore.check(any(), any(), any(), any(), any(), any(), anyBoolean())).thenAnswer(inv -> {
            UUID id = inv.getArgument(0);
            String code = stopped.get(id);
            return code != null
                    ? new TaskCheck(TaskCheck.Result.STOPPED, new StoredTask(id, envelope(id), "STOPPED", "t", code))
                    : new TaskCheck(TaskCheck.Result.VALID, new StoredTask(id, envelope(id), "ACTIVE", "t"));
        });

        // The front door, the facts and the runs, as the gateway wires them.
        when(sts.handles(anyString())).thenAnswer(inv -> String.valueOf((Object) inv.getArgument(0))
                .startsWith("https://gateway.local/sts/"));
        AuthConfigService auth = mock(AuthConfigService.class);
        when(auth.getEffectiveMode()).thenReturn("oauth2");
        store = new MemoryRunStore(stopped);
        runs = new RunService(store, props, sts, states);
        runs.setHoldService(holds);
        runs.setAuditService(auditService);
        IntentFactsService facts = new IntentFactsService(props, taskStore, states, labels);
        facts.setKinds(TestKinds.financeEverywhere());
        FrontDoorTaskBinder binder = new FrontDoorTaskBinder(props, taskStore, mock(IntentCaptureService.class), sts,
                auth);
        binder.setRunService(runs);
        orchestrator.setIntentFactsService(facts);
        orchestrator.setFrontDoorTaskBinder(binder);
        orchestrator.setRunService(runs);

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

    // ── The edges ────────────────────────────────────────────────────────────────────────────────────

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

    /** An agent's call on the token the gateway issued for its hop, carrying the run and the task. */
    private static Map<String, Object> agent(UUID runId, TaskRef task) {
        Map<String, Object> raw = new HashMap<>();
        raw.put("sub", SUB);
        raw.put("ws_tenant", TENANT);
        if (runId != null) {
            raw.put("run_id", runId.toString());
        }
        raw.put(TaskRefClaim.NAME, TaskRefClaim.toClaim(task.id(), task.s256()));
        Map<String, Object> a = new HashMap<>();
        a.put(RequestAttributeKeys.IDP_ISSUER, STS);
        a.put(RequestAttributeKeys.JWT_SUBJECT, SUB);
        a.put(RequestAttributeKeys.RAW_JWT_CLAIMS, raw);
        return a;
    }

    private Hop quote(Map<String, Object> attrs) {
        Hop h = new Hop(CapabilityType.TOOL, QUOTE, Map.of("symbol", "TSLA"), null,
                new RequestContext(null, "test-session", attrs::get));
        lastResult = orchestrator.handle(h);
        return h;
    }

    private CapabilityResult lastResult;

    private void ran(int times) {
        verify(mcpClientService, times(times)).callToolResult(any(), eq(SERVER), any(), any(), any(), any());
    }

    private UUID runOf(String turn) {
        return store.keys.get(new RunKey(TENANT, SUB, "agent-console", turn));
    }

    // ── Off, then On ─────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("a message that took a step with checks off can't go on under On; a new message can")
    void offThenOn() {
        mode.set(IntentMode.OFF);
        Hop off = quote(console("turn-1"));
        assertThat(lastResult.error()).as("an Off step is never refused").isFalse();
        UUID run = runOf("turn-1");
        assertThat(off.runId()).isEqualTo(run);
        assertThat(store.row(run).offSeen).isTrue();

        mode.set(IntentMode.ON);
        Hop on = quote(console("turn-1"));
        assertThat(lastResult.error()).isTrue();
        assertThat(lastResult.summary()).contains(OFF_TEXT).doesNotContain("intent-");
        assertThat(on.runId()).as("the same message, the same run").isEqualTo(run);
        assertThat(on.wordsOutcome().outcome()).isEqualTo(WordsOutcome.Outcome.STARTED_OFF);
        assertThat(on.taskRef()).as("no task is used for it").isNull();

        Hop again = quote(console("turn-2"));
        assertThat(lastResult.error()).as("a new message is a new request").isFalse();
        assertThat(again.runId()).isNotEqualTo(run);
        ran(2);
        // step 13: each running call names its run on In-Flight, so an admin can end that request from there
        org.mockito.Mockito.verify(inFlight).updateRun(org.mockito.ArgumentMatchers.anyString(),
                org.mockito.ArgumentMatchers.eq(run.toString()));
        org.mockito.Mockito.verify(inFlight).updateRun(org.mockito.ArgumentMatchers.anyString(),
                org.mockito.ArgumentMatchers.eq(again.runId().toString()));
        assertThat(runInLogContext).containsExactly(run.toString(), again.runId().toString());
        assertThat(MDC.get("wsRunId")).as("nothing left on the thread").isNull();
    }

    @Test
    @DisplayName("an Off step stops the message's task and withdraws its cards; its agents' later steps are refused, "
            + "also on a token carrying only the stopped task")
    void taskStoppedAndAgentsRefused() {
        Hop first = quote(console("turn-1"));
        assertThat(lastResult.error()).isFalse();
        UUID run = first.runId();
        TaskRef task = first.taskRef();
        assertThat(task).isNotNull();
        // step 73: a running call names its request too, so a door taking one request at a time can tell it's under way
        org.mockito.Mockito.verify(inFlight).updateTask(org.mockito.ArgumentMatchers.anyString(),
                org.mockito.ArgumentMatchers.eq(task.id()));

        mode.set(IntentMode.OFF);
        quote(console("turn-1"));
        assertThat(lastResult.error()).isFalse();
        assertThat(stopped).containsEntry(task.id(), TaskStore.STOP_INTENT_OFF);
        assertThat(states.find(task.id()).orElseThrow().isStopped()).as("in memory too").isTrue();
        verify(holds).withdrawForRun(eq(task.id()), eq(run), eq(TENANT), eq(StoredHold.WITHDRAWN_INTENT_OFF), any(),
                eq("OFF"));
        verify(auditService).auditIntentTaskStopped(eq(TENANT), eq(task.id()), eq(TaskStore.STOP_INTENT_OFF), org.mockito.ArgumentMatchers.isNull(),
                eq(new RunStamp(run, "OFF")), any());

        mode.set(IntentMode.ON);
        Hop carried = quote(agent(run, task));
        assertThat(carried.runOrigin()).isEqualTo(RunOrigin.CARRIED);
        assertThat(lastResult.error()).isTrue();
        assertThat(lastResult.summary()).contains(OFF_TEXT);

        RunService fresh = new RunService(store, props, sts, new TaskStateRegistry(props));
        orchestrator.setRunService(fresh); // another gateway: nothing in memory, the token names no run
        quote(agent(null, task));
        assertThat(lastResult.error()).isTrue();
        assertThat(lastResult.summary()).contains(OFF_TEXT);
        ran(2);
    }

    // ── The run store failing ────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("the run store down: On refuses the step with the fail-closed text and records it; Off carries on")
    void storeDown() {
        store.failing = true;

        Hop on = quote(console("turn-1"));
        assertThat(lastResult.error()).isTrue();
        assertThat(lastResult.summary()).contains(HopOrchestrator.FAIL_CLOSED_REASON).doesNotContain("database");
        assertThat(on.runFailed()).isTrue();
        assertThat(on.decidedBy()).isEqualTo("EVAL_ERROR");
        verify(auditService, times(1)).auditPdpDecisionRendered(any(), any(), any(), eq(QUOTE), eq("toolCall"),
                eq("DENY"), eq("EVAL_ERROR"), eq(HopOrchestrator.FAIL_CLOSED_REASON), any(), any(), anyLong(), any(),
                any(), any(), any());
        ran(0);

        mode.set(IntentMode.OFF);
        Hop off = quote(console("turn-1"));
        assertThat(lastResult.error()).isFalse();
        assertThat(off.runId()).isNull();
        ran(1);
    }

    @Test
    @DisplayName("an Off mark the store can't take holds from memory, and is written once the store is back")
    void offMarkFromMemory() {
        Hop first = quote(console("turn-1"));
        UUID run = first.runId();
        TaskRef task = first.taskRef();

        store.failing = true;
        mode.set(IntentMode.OFF);
        quote(console("turn-1"));
        assertThat(lastResult.error()).isFalse();
        assertThat(states.find(task.id()).orElseThrow().isStopped()).isTrue();

        mode.set(IntentMode.ON);
        Hop on = quote(console("turn-1"));
        assertThat(lastResult.error()).isTrue();
        assertThat(lastResult.summary()).contains(OFF_TEXT);
        assertThat(on.runId()).isEqualTo(run);

        store.failing = false;
        runs.retryPending();
        assertThat(store.row(run).offSeen).isTrue();
        assertThat(stopped).containsEntry(task.id(), TaskStore.STOP_INTENT_OFF);
        verify(holds).withdrawForRun(eq(task.id()), eq(run), eq(TENANT), eq(StoredHold.WITHDRAWN_INTENT_OFF), any(),
                eq("OFF"));
        ran(2);
    }

    // ── The run store, in memory ─────────────────────────────────────────────────────────────────────

    /** The run store's behaviour without a database; it can be switched to failing. */
    static final class MemoryRunStore extends RunStore {

        static final class Row {
            final String tenant;
            boolean offSeen;
            UUID taskId;

            Row(String tenant) {
                this.tenant = tenant;
            }
        }

        final Map<RunKey, UUID> keys = new HashMap<>();
        final Map<UUID, Row> rows = new HashMap<>();
        private final Map<UUID, String> stopped;
        volatile boolean failing;

        MemoryRunStore(Map<UUID, String> stopped) {
            super(null, null);
            this.stopped = stopped;
        }

        synchronized Row row(UUID id) {
            return rows.get(id);
        }

        private void up() {
            if (failing) {
                throw new IllegalStateException("the database is down");
            }
        }

        private boolean stop(UUID taskId) {
            return stopped.putIfAbsent(taskId, TaskStore.STOP_INTENT_OFF) == null;
        }

        // The form every run is made with since build order step 72 (the shorter form calls it).
        @Override
        public synchronized RunRow findOrCreate(RunKey key, RunOrigin origin, String username, String mode,
                                                String conversation, Instant now) {
            up();
            UUID id = keys.computeIfAbsent(key, k -> {
                UUID made = UUID.randomUUID();
                rows.put(made, new Row(k.tenant()));
                return made;
            });
            Row r = rows.get(id);
            return new RunRow(id, r.offSeen, r.taskId);
        }

        @Override
        public synchronized Optional<RunRow> touch(UUID runId, String tenant, Instant now) {
            up();
            Row r = rows.get(runId);
            return r == null || !r.tenant.equals(tenant) ? Optional.empty()
                    : Optional.of(new RunRow(runId, r.offSeen, r.taskId));
        }

        @Override
        public synchronized OffMark markOffStep(UUID runId, String tenant, Instant now) {
            up();
            Row r = rows.get(runId);
            if (r == null || !r.tenant.equals(tenant)) {
                return new OffMark(false, false, null, false);
            }
            boolean first = !r.offSeen;
            r.offSeen = true;
            return new OffMark(true, first, r.taskId, r.taskId != null && stop(r.taskId));
        }

        @Override
        public synchronized LinkResult linkTask(UUID runId, String tenant, UUID taskId, Instant now) {
            up();
            Row r = rows.get(runId);
            if (r == null || !r.tenant.equals(tenant)) {
                return new LinkResult(Link.NO_RUN, false);
            }
            if (r.taskId != null && !r.taskId.equals(taskId)) {
                return new LinkResult(Link.CONFLICT, false);
            }
            r.taskId = taskId;
            return r.offSeen ? new LinkResult(Link.OFF_SEEN, stop(taskId)) : new LinkResult(Link.LINKED, false);
        }

        @Override
        public synchronized boolean stopTaskForOff(UUID taskId, Instant now) {
            up();
            return stop(taskId);
        }

        @Override
        public synchronized Optional<UUID> runIdForTask(String tenant, UUID taskId) {
            up();
            return rows.entrySet().stream().filter(e -> e.getValue().tenant.equals(tenant)
                    && taskId.equals(e.getValue().taskId)).map(Map.Entry::getKey).findFirst();
        }

        @Override
        public synchronized Optional<IntentRunEntity> find(UUID runId, String tenant) {
            up();
            Row r = rows.get(runId);
            if (r == null || !r.tenant.equals(tenant)) {
                return Optional.empty();
            }
            IntentRunEntity e = new IntentRunEntity();
            e.setId(runId);
            e.setWsTenantName(tenant);
            e.setTaskId(r.taskId);
            e.setOffSeenAt(r.offSeen ? java.time.LocalDateTime.now() : null);
            return Optional.of(e);
        }
    }
}
