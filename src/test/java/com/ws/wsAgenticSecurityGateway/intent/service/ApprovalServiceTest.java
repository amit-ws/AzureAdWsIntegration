package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.audit.service.RecordNotSavedException;
import com.ws.wsAgenticSecurityGateway.audit.service.AuditGapTracker;
import com.ws.wsAgenticSecurityGateway.common.crypto.TestCrypto;
import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueKinds;
import com.ws.wsAgenticSecurityGateway.intent.wording.ReasonCode;
import com.ws.wsAgenticSecurityGateway.intent.wording.Wording;
import com.ws.wsAgenticSecurityGateway.intent.wording.WordingRenderer;
import com.ws.wsAgenticSecurityGateway.intent.wording.FinanceWording;
import com.ws.wsAgenticSecurityGateway.intent.setup.TestLabels;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelStore;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;
import org.springframework.transaction.support.SimpleTransactionStatus;
import org.springframework.transaction.support.TransactionCallback;
import org.springframework.transaction.support.TransactionOperations;
import java.nio.charset.StandardCharsets;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.wsAgenticSecurityGateway.audit.service.RunStamp;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayAgentRepository;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.door.DoorRegistry;
import com.ws.wsAgenticSecurityGateway.intent.door.DoorSetting;
import com.ws.wsAgenticSecurityGateway.intent.entity.IntentHoldEntity;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldRequest;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentReservation;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredTask;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.EarlierUse;
import com.ws.wsAgenticSecurityGateway.intent.model.EarlierValue;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskRef;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.run.RunStore;
import com.ws.wsAgenticSecurityGateway.orchestration.HopOrchestrator;
import com.ws.wsAgenticSecurityGateway.orchestration.model.ApprovedCall;
import com.ws.wsAgenticSecurityGateway.orchestration.model.ApprovedRun;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityResult;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestContext;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import com.ws.wsAgenticSecurityGateway.sts.model.Principal;
import com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.slf4j.LoggerFactory;

import java.time.Instant;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.times;

/**
 * The person's answers (intent-authZ MVP, piece 9), against the real hold store and hold service over the hold table
 * in memory. Holds are made the way the gateway makes them (sealed, the call encrypted); the run itself is the
 * orchestrator's, mocked here. A refused answer changes nothing; an approved call is claimed once and always finished;
 * values, what the person typed and results never reach a log or a record.
 */
class ApprovalServiceTest {

    private static final String TENANT = "amitdev.local";
    private static final String SUB = "person-sub";
    private static final String IDP = "http://localhost:8180/realms/ws-gateway";
    private static final String EMAIL = "person@example.com";
    private static final String S256 = CanonicalJson.s256("the task's canonical bytes");
    private static final String QUOTE = "alphavantage_GLOBAL_QUOTE";
    private static final String ORDER = "broker_place_order";
    private static final String QUOTE_SCHEMA = "{\"properties\":{\"symbol\":{}}}";
    private static final String ORDER_SCHEMA = "{\"properties\":{\"symbol\":{},\"side\":{},\"quantity\":{}}}";
    private static final String SEND_TOOL = "broker_send_report";
    private static final String SEND_SCHEMA = "{\"properties\":{\"to\":{},\"body\":{}}}";
    private static final String BATCH = "alphavantage_BATCH_QUOTES";
    private static final String BATCH_SCHEMA = "{\"properties\":{\"symbols\":{}}}";
    private static final String SECRET_VALUE = "TSLA-value-that-must-not-leak";
    private static final String RESULT_TEXT = "Global Quote result text that must not leak";
    private static final UUID AGENT_ID = UUID.randomUUID();

    private final Map<UUID, IntentHoldEntity> rows = new LinkedHashMap<>();
    private IntentProperties props;
    private TestLabels.Fake fake;
    private SecretCryptoService crypto;
    private HoldKeys keys;
    private ToolLabelCatalog labels;
    private GatewayAgentRepository agentRepo;
    private HoldStore store;
    private HoldService holds;
    private TaskStore tasks;
    private TaskStateRegistry registry;
    private HopOrchestrator orchestrator;
    private GatewayAuditService audit;
    private ApprovalService service;
    private UUID taskId;
    private TaskState state;
    private TaskEnvelope envelope;
    private ApprovalGuard.Person person;
    private ListAppender<ILoggingEvent> logs;

    @BeforeEach
    void setUp() {
        props = new IntentProperties();
        props.setMaxPendingHoldsPerTask(10);
        crypto = TestCrypto.crypto();
        keys = TestHoldKeys.of(crypto, TENANT);
        store = new HoldStore(InMemoryHoldRepository.over(rows), crypto, keys, props,
                TestHoldKeys.chains(rows, crypto, keys));
        registry = new TaskStateRegistry(props);
        fake = TestLabels.fake()
                .put("alphavantage", QUOTE, new ToolLabel(CapabilityType.TOOL, QUOTE,
                        ToolEffect.READ, "symbol", false, null, null, null, false, "n"))
                .put("alphavantage", ORDER, new ToolLabel(CapabilityType.TOOL, ORDER,
                        ToolEffect.WRITE, "symbol", false, "side", "quantity", null, false, "n"))
                .put("alphavantage", SEND_TOOL, new ToolLabel(CapabilityType.TOOL, SEND_TOOL,
                        ToolEffect.SEND, null, false, null, null, "to", false, "n"))
                .put("alphavantage", BATCH, new ToolLabel(CapabilityType.TOOL, BATCH,
                        ToolEffect.READ, "symbols", true, null, null, null, false, "n"));
        labels = fake.catalog();
        holds = new HoldService(props, store, keys, registry, labels, mock(GatewayAuditService.class));
        holds.setKinds(TestKinds.financeEverywhere());
        tasks = mock(TaskStore.class);
        orchestrator = mock(HopOrchestrator.class);
        audit = mock(GatewayAuditService.class);
        service = new ApprovalService(store, holds, tasks, registry, orchestrator, audit, props, labels);
        service.setKinds(TestKinds.financeEverywhere());
        service.setWording(FinanceWording.renderer()); // the finance demo's words (build order step 52)

        taskId = UUID.randomUUID();
        long exp = Instant.now().getEpochSecond() + 900;
        state = registry.register(taskId, Instant.ofEpochSecond(exp));
        envelope = new TaskEnvelope(1, taskId.toString(), TENANT, new TaskEnvelope.Owner(SUB, IDP, "agent-console",
                EMAIL), "turn", "w", TaskFixtures.spec(TaskMode.WRITE, false, List.of(), null, null, false, null,
                new CaptureInfo(CaptureMethod.MODEL, null, "m", "h", "p", "v")), exp - 900, exp);
        taskIs(TaskCheck.Result.VALID);
        person = new ApprovalGuard.Person(SUB, IDP, TENANT, "amit", Instant.now().minusSeconds(30));

        logs = new ListAppender<>();
        logs.start();
        ((Logger) LoggerFactory.getLogger(ApprovalService.class)).addAppender(logs);
    }

    @AfterEach
    void tearDown() {
        ((Logger) LoggerFactory.getLogger(ApprovalService.class)).detachAppender(logs);
    }

    // ── The label a hold was checked with (build order step 35) ───────────────────────────────────────────

    private StoredLabel quoteLabel() {
        return fake.store().deciding(TENANT).byKey(CapabilityType.TOOL, "alphavantage", QUOTE).get(0);
    }

    private UUID quoteHold(String symbol) {
        return hold(QUOTE, new HashMap<>(Map.of("symbol", symbol)), QUOTE_SCHEMA, facts("READ"),
                chain("advisor", true), false, AGENT_ID, "admin-quotes");
    }

    private void refusedAsChanged(UUID id, String why) {
        ApprovalService.Reply r = approve(id);
        assertThat(r.status()).as(why).isEqualTo(409);
        assertThat((String) r.body().get("error")).as(why).startsWith(ApprovalService.REVIEW_CHANGED)
                .endsWith("You can decline it.");
        assertThat(r.body()).as(why).containsEntry("stillWaiting", true);
        assertThat(status(id)).as(why).isEqualTo(HoldStatus.PENDING);
    }

    /** The same envelope with these of its parts in place of its own. */
    private static HoldEnvelope withParts(HoldEnvelope e, Map<String, Object> parts) throws Exception {
        java.lang.reflect.RecordComponent[] all = HoldEnvelope.class.getRecordComponents();
        Object[] values = new Object[all.length];
        Class<?>[] types = new Class<?>[all.length];
        for (int i = 0; i < all.length; i++) {
            types[i] = all[i].getType();
            values[i] = parts.containsKey(all[i].getName()) ? parts.get(all[i].getName())
                    : all[i].getAccessor().invoke(e);
        }
        return HoldEnvelope.class.getDeclaredConstructor(types).newInstance(values);
    }

    /** The same envelope at another format version, sealing another label (or none). */
    private static HoldEnvelope with(HoldEnvelope e, int v, HoldEnvelope.Label label) throws Exception {
        java.lang.reflect.RecordComponent[] parts = HoldEnvelope.class.getRecordComponents();
        Object[] values = new Object[parts.length];
        Class<?>[] types = new Class<?>[parts.length];
        for (int i = 0; i < parts.length; i++) {
            types[i] = parts[i].getType();
            values[i] = switch (parts[i].getName()) {
                case "v" -> v;
                case "label" -> label;
                default -> parts[i].getAccessor().invoke(e);
            };
        }
        return HoldEnvelope.class.getDeclaredConstructor(types).newInstance(values);
    }

    @Test
    @DisplayName("Build order step 35: a hold records the label its step was checked with (id and version), and the "
            + "approved run is checked with that same label, not a fresh read")
    void heldWithItsLabel() {
        StoredLabel label = quoteLabel();
        UUID id = quoteHold();
        HoldEnvelope env = store.verify(id).hold().envelope();
        assertThat(env.v()).isEqualTo(HoldStore.FORMAT_VERSION);
        assertThat(env.label()).isEqualTo(new HoldEnvelope.Label(label.id().toString(), label.version()));
        runs(ApprovedRun.Outcome.DONE, ok());
        assertThat(approve(id).status()).isEqualTo(200);
        ArgumentCaptor<Hop> hop = ArgumentCaptor.forClass(Hop.class);
        verify(orchestrator).runApproved(any(), hop.capture(), any());
        assertThat(hop.getValue().labelRead()).isNotNull();
        assertThat(hop.getValue().labelRead().label().id()).isEqualTo(label.id());
        assertThat(hop.getValue().labelRead().label().version()).isEqualTo(label.version());
    }

    @Test
    @DisplayName("Build order step 35: a held action whose tool's review changed since (a newer version, another label, "
            + "none, or its server at another address) can't be run from here and stays waiting; a Stale flag alone "
            + "doesn't stop it")
    void reviewChangedSinceHeld() {
        StoredLabel label = quoteLabel();
        StoredLabel raw = fake.raw(label.id());

        UUID newer = quoteHold("A");
        fake.set(label.id(), 2, LabelStatus.APPROVED);
        refusedAsChanged(newer, "a newer version of the same label");
        fake.restore(raw);

        UUID another = quoteHold("B");
        fake.put("alphavantage", QUOTE, raw.label());
        refusedAsChanged(another, "another label for the same tool");
        StoredLabel replaced = quoteLabel();
        fake.remove(replaced.id()).restore(raw);

        UUID none = quoteHold("C");
        fake.remove(label.id());
        refusedAsChanged(none, "no label any more");
        fake.restore(raw);

        UUID moved = quoteHold("D");
        fake.moveTo("MCP", "alphavantage", TestLabels.address("somewhere-else"));
        refusedAsChanged(moved, "its server at another address");
        fake.moveTo("MCP", "alphavantage", TestLabels.address("alphavantage"));

        verify(orchestrator, never()).runApproved(any(), any(), any());
        for (UUID id : List.of(newer, another, none, moved)) {
            assertThat(service.decline(person, id.toString(), Instant.now()).status()).isEqualTo(200);
        }

        UUID stale = quoteHold("E");
        fake.set(label.id(), label.version(), LabelStatus.STALE);
        runs(ApprovedRun.Outcome.DONE, ok());
        assertThat(approve(stale).status()).as("flagged only: the same review still decides").isEqualTo(200);
        verify(orchestrator).runApproved(any(), any(), any());
    }

    @Test
    @DisplayName("Build order step 35: a hold made before labels were recorded can't be run from here, and can still be "
            + "declined; when labels can't be read, nothing runs")
    void heldBeforeVersionsOrUnreadable() throws Exception {
        UUID old = quoteHold("F");
        ObjectNode tree = (ObjectNode) new ObjectMapper().readTree(rows.get(old).getHoldJson());
        tree.remove("label");
        tree.remove("add"); // a hold made before build order step 69 has no value-to-add field
        ((ObjectNode) tree.get("flags")).remove("pastedValue"); // nor, before build order step 74, a pasted-value flag
        tree.remove("retypes"); // nor, before build order step 87, values to type again
        ((ObjectNode) tree.get("actor")).remove("workload"); // or the asking agent's own identity
        tree.remove("earlier"); // nor, before build order step 113, values from earlier messages
        tree.put("v", 1);
        String json = new String(CanonicalJson.bytes(tree), StandardCharsets.UTF_8);
        rows.get(old).setHoldJson(json);
        rows.get(old).setHoldMac(keys.seal(rows.get(old).getKeyId(), json));
        assertThat(store.verify(old).result()).isEqualTo(HoldCheck.Result.VALID);
        ApprovalService.Reply r = approve(old);
        assertThat(r.status()).isEqualTo(409);
        assertThat((String) r.body().get("error")).startsWith(ApprovalService.HELD_BEFORE_VERSIONS);
        assertThat(service.decline(person, old.toString(), Instant.now()).status()).isEqualTo(200);

        UUID held = quoteHold("G");
        LabelStore down = new LabelStore(null, null, null, null, null) {
            @Override
            public TenantLabels deciding(String tenant) {
                throw new IllegalStateException("connection refused");
            }
        };
        ApprovalService unreadable = new ApprovalService(store, holds, tasks, registry, orchestrator, audit, props,
                new ToolLabelCatalog(down, null));
        unreadable.setKinds(TestKinds.financeEverywhere());
        ApprovalService.Reply u = unreadable.approve(person, held.toString(), null, Instant.now());
        assertThat(u.status()).isEqualTo(409);
        assertThat((String) u.body().get("error")).startsWith(ApprovalService.REVIEW_UNREADABLE);
        assertThat(status(held)).isEqualTo(HoldStatus.PENDING);
        HoldEnvelope env = store.verify(held).hold().envelope();
        assertThat(ApprovalService.labelNow(null, env).cannot()).isEqualTo(ApprovalService.REVIEW_UNREADABLE);
        verify(orchestrator, never()).runApproved(any(), any(), any());
    }

    @Test
    @DisplayName("Build order step 35: a hold that sealed no label runs only while none applies; one sealed with a label "
            + "runs only with that exact label")
    void sealedLabelMatrix() throws Exception {
        StoredLabel label = quoteLabel();
        HoldEnvelope env = store.verify(quoteHold("H")).hold().envelope();
        assertThat(ApprovalService.labelNow(labels, env).cannot()).isNull();
        assertThat(ApprovalService.labelNow(labels, env).label().id()).isEqualTo(label.id());
        assertThat(ApprovalService.labelNow(labels, with(env, 2, null)).cannot())
                .as("sealed none, one applies now").isEqualTo(ApprovalService.REVIEW_CHANGED);
        assertThat(ApprovalService.labelNow(labels, with(env, 2, new HoldEnvelope.Label(label.id().toString(), 2)))
                .cannot()).isEqualTo(ApprovalService.REVIEW_CHANGED);
        assertThat(ApprovalService.labelNow(labels, with(env, 2, new HoldEnvelope.Label(UUID.randomUUID().toString(),
                1))).cannot()).isEqualTo(ApprovalService.REVIEW_CHANGED);
        assertThat(ApprovalService.labelNow(labels, with(env, 1, null)).cannot())
                .isEqualTo(ApprovalService.HELD_BEFORE_VERSIONS);
        StoredLabel raw = fake.raw(label.id());
        fake.remove(label.id());
        ApprovalService.LabelNow noneNow = ApprovalService.labelNow(labels, with(env, 2, null));
        assertThat(noneNow.cannot()).as("sealed none, none applies now").isNull();
        assertThat(noneNow.label()).isNull();
        fake.restore(raw);
    }

    @Test
    @DisplayName("Build order step 88: a read held through an address template is checked at approval with the "
            + "template's own label, as it was when held")
    void templateReadCheckedWithItsTemplateLabel() throws Exception {
        String template = "flights://{flight_number}/status";
        fake.put("ops", template, new ToolLabel(CapabilityType.RESOURCE_TEMPLATE, template, ToolEffect.READ, null,
                false, null, null, null, false, "n"));
        StoredLabel label = fake.store().deciding(TENANT).byKey(CapabilityType.RESOURCE_TEMPLATE, "ops", template)
                .get(0);
        HoldEnvelope read = withParts(store.verify(quoteHold("T")).hold().envelope(), Map.of(
                "capability", new HoldEnvelope.Capability("RESOURCE", "ops_flight_status", "ops", template, "MCP"),
                "label", new HoldEnvelope.Label(label.id().toString(), label.version())));
        ApprovalService.LabelNow now = ApprovalService.labelNow(labels, read);
        assertThat(now.cannot()).as("the template's label still applies").isNull();
        assertThat(now.label().id()).isEqualTo(label.id());

        fake.set(label.id(), label.version() + 1, LabelStatus.APPROVED);
        assertThat(ApprovalService.labelNow(labels, read).cannot()).as("its label was reviewed again since")
                .isEqualTo(ApprovalService.REVIEW_CHANGED);
    }

    @Test
    @DisplayName("Build order step 88: the approved run of a step held because what it uses changed since its review "
            + "still says so, as the person's card did")
    void approvedRunOfAChangedToolSaysItChanged() {
        StoredLabel label = quoteLabel();
        StoredLabel raw = fake.raw(label.id());
        fake.changed(label.id(), "CHANGED", "inputs");
        UUID id = quoteHold("K");
        assertThat(store.verify(id).hold().envelope().label()).as("no label decided it").isNull();
        runs(ApprovedRun.Outcome.DONE, ok());
        assertThat(approve(id).status()).isEqualTo(200);
        ArgumentCaptor<Hop> hop = ArgumentCaptor.forClass(Hop.class);
        verify(orchestrator).runApproved(any(), hop.capture(), any());
        assertThat(hop.getValue().labelRead().label()).isNull();
        assertThat(hop.getValue().labelRead().toolChanged()).isTrue();
        assertThat(hop.getValue().labelRead().changed().id()).isEqualTo(label.id());
        fake.restore(raw);
    }

    // ── Builders ───────────────────────────────────────────────────────────────────────────────────────────

    private void taskIs(TaskCheck.Result result) {
        StoredTask task = new StoredTask(taskId, envelope, result == TaskCheck.Result.STOPPED ? "STOPPED" : "ACTIVE",
                "trace");
        when(tasks.check(eq(taskId), eq(S256), eq(SUB), eq(IDP), eq(TENANT), any(), anyBoolean()))
                .thenReturn(new TaskCheck(result, result == TaskCheck.Result.EDITED ? null : task));
        when(tasks.check(eq(taskId), eq(S256), eq(SUB), eq(IDP), eq(TENANT), any(), any(TaskStore.Use.class), any()))
                .thenReturn(new TaskCheck(result, result == TaskCheck.Result.EDITED ? null : task));
    }

    private static ActChain chain(String actor, boolean rootVerified) {
        return new ActChain(List.of(Principal.human(SUB, "person", IDP, rootVerified),
                Principal.agent("id-" + actor, actor, "KEYCLOAK", true)));
    }

    private Hop hop(CapabilityType type, String name, Map<String, Object> args) {
        Hop h = new Hop(type, name, args, null, RequestContext.empty());
        h.resolve(type == CapabilityType.TOOL ? "alphavantage" : "news", name);
        h.setTraceId("trace-held");
        h.setTaskRef(new TaskRef(taskId, S256));
        h.setIntentReservation(new IntentReservation(taskId, state, "loop-key", true, Map.of(), false, false, name,
                envelope));
        return h;
    }

    private Map<String, Object> facts(String effect, String... trueFacts) {
        Map<String, Object> f = new HashMap<>();
        f.put(IntentFacts.ON, true);
        f.put(IntentFacts.TASK_VALID, true);
        f.put(IntentFacts.TASK_ID, taskId.toString());
        f.put(IntentFacts.EFFECT, effect);
        f.put(IntentFacts.REASON, "on task");
        for (String name : List.of(IntentFacts.WORDS_WRONG_PLACE, IntentFacts.SEND_NOT_ASKED, IntentFacts.OFF_TASK,
                IntentFacts.LOOP, IntentFacts.UNLABELLED, IntentFacts.CHANGE_IN_READ_ONLY,
                IntentFacts.CHANGE_NOT_CONFIRMED, IntentFacts.ANY_SEND, IntentFacts.BUDGET_REACHED,
                IntentFacts.OUTSIDE_CONTENT_READ, IntentFacts.FALLBACK)) {
            f.put(name, false);
        }
        for (String t : trueFacts) {
            f.put(t, true);
        }
        return f;
    }

    /** A held tool call, made the way the gateway makes it. */
    private UUID hold(String tool, Map<String, Object> args, String schema, Map<String, Object> facts,
                      ActChain recorded, boolean ownCredentials, UUID agentId, String... askedBy) {
        HoldOutcome o = holds.hold(holdRequest(tool, args, schema, facts, recorded, ownCredentials, agentId, askedBy));
        assertThat(o.holdId()).as(o.result().name()).isNotNull();
        return o.holdId();
    }

    private HoldRequest holdRequest(String tool, Map<String, Object> args, String schema, Map<String, Object> facts,
                                    ActChain recorded, boolean ownCredentials, UUID agentId, String... askedBy) {
        Hop h = hop(CapabilityType.TOOL, tool, args);
        PolicyEvaluationRequest pdp = PolicyEvaluationRequest.builder().agentName("advisor").action("toolCall")
                .resourceType("Tool").resourceName(tool).serverName("alphavantage").arguments(args)
                .actChain(recorded.toClaim()).customAttributes(facts).build();
        return new HoldRequest(h, chain("advisor", true), TENANT, "MCP", agentId, "session-1",
                "corr-held", "advisor", pdp, PolicyEvaluationResult.requireApproval(Set.of(askedBy), 1L), 3,
                ownCredentials, schema);
    }

    private UUID quoteHold() {
        return hold(QUOTE, new HashMap<>(Map.of("symbol", SECRET_VALUE)), QUOTE_SCHEMA, facts("READ"),
                chain("advisor", true), false, AGENT_ID, "admin-quotes");
    }

    /** A "continue?" question with no call (an agent-to-agent step went over the allowance). */
    private UUID question() {
        Hop skill = hop(CapabilityType.SKILL, "news.sentiment", Map.of("input", "x"));
        PolicyEvaluationRequest pdp = PolicyEvaluationRequest.builder()
                .customAttributes(facts("READ", IntentFacts.BUDGET_REACHED)).build();
        HoldOutcome o = holds.hold(new HoldRequest(skill, chain("advisor", true), TENANT, "A2A", AGENT_ID,
                "session-1", "corr-held", "advisor", pdp, PolicyEvaluationResult.requireApproval(
                Set.of(IntentRules.CALL_BUDGET), 1L), 3, false, null));
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.BUDGET_ASKED);
        return o.holdId();
    }

    /** A "continue?" question carrying the tool call that went over. */
    private UUID questionWithCall(boolean ownCredentials) {
        return hold(QUOTE, new HashMap<>(Map.of("symbol", SECRET_VALUE)), QUOTE_SCHEMA,
                facts("READ", IntentFacts.BUDGET_REACHED), chain("advisor", true), ownCredentials, AGENT_ID,
                IntentRules.CALL_BUDGET);
    }

    private HoldStatus status(UUID id) {
        return HoldStatus.valueOf(rows.get(id).getStatus());
    }

    // ── Finishing the answer (build order step 71) ─────────────────────────────────────────────────────────

    /** The orchestrator runs: claims, then sends, with this run code. */
    private void runsWithCode(ApprovedRun.Outcome outcome, String code, CapabilityResult result) {
        doAnswer(inv -> {
            BooleanSupplier claim = inv.getArgument(2);
            Hop hop = inv.getArgument(1);
            if (!claim.getAsBoolean()) {
                return ApprovedRun.notClaimed("corr-run", "trace-held");
            }
            hop.markDispatched();
            return new ApprovedRun(outcome, code, "what happened", false, result, "corr-run", "trace-held");
        }).when(orchestrator).runApproved(any(), any(), any());
    }

    private static CapabilityResult toolAnswer(String text) {
        return CapabilityResult.ok(List.of(new io.modelcontextprotocol.spec.McpSchema.TextContent(text)), "summary",
                text, 1, "TEXT").withStructured(Map.of("price", 250));
    }

    @Test
    @DisplayName("step 71: an approved call that ran keeps the tool's whole answer for finishing the answer, until "
            + "the card's own end plus the extra time; the tool's own failure is kept as one")
    void approvedAnswerKept() {
        com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore results =
                mock(com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore.class);
        service.setResultStore(results);
        UUID ran = quoteHold("K1");
        HoldEnvelope env = store.verify(ran).hold().envelope();
        UUID task = store.verify(ran).hold().taskId();
        CapabilityResult answer = toolAnswer("Quote: 250");
        runsWithCode(ApprovedRun.Outcome.DONE, "DONE", answer);
        assertThat(approve(ran).status()).isEqualTo(200);
        verify(results).keep(eq(ran), eq(task), eq(TENANT),
                eq(com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore.DONE),
                eq(Instant.ofEpochSecond(env.exp())), eq("TOOL"), eq(answer.payload()), eq(false),
                eq(Map.of("price", 250)), any());

        UUID failed = quoteHold("K2");
        CapabilityResult toolSaidNo = toolAnswer("Market closed").withDownstreamFailed(true);
        runsWithCode(ApprovedRun.Outcome.FAILED, "TOOL_ERROR", toolSaidNo);
        assertThat(approve(failed).status()).isEqualTo(200);
        verify(results).keep(eq(failed), any(), eq(TENANT),
                eq(com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore.FAILED), any(), eq("TOOL"),
                eq(toolSaidNo.payload()), eq(true), any(), any());
    }

    @Test
    @DisplayName("step 71: nothing is kept for a call that wasn't sent, may or may not have run, or failed at the "
            + "gateway, nor for a \"continue?\" question; a store that fails doesn't change the person's answer")
    void nothingKeptOtherwise() {
        com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore results =
                mock(com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore.class);
        service.setResultStore(results);
        UUID notSent = quoteHold("N1");
        runsWithCode(ApprovedRun.Outcome.FAILED, "NOT_SENT", toolAnswer("not connected"));
        assertThat(approve(notSent).status()).isEqualTo(200);
        UUID unknown = quoteHold("N2");
        runsWithCode(ApprovedRun.Outcome.OUTCOME_UNKNOWN, "UNKNOWN", toolAnswer("?"));
        assertThat(approve(unknown).status()).isEqualTo(200);
        UUID gatewayError = quoteHold("N3");
        runsWithCode(ApprovedRun.Outcome.FAILED, "TOOL_ERROR", CapabilityResult.error("the tool said no"));
        assertThat(approve(gatewayError).status()).isEqualTo(200);
        verify(results, never()).keep(any(), any(), any(), any(), any(), any(), any(), anyBoolean(), any(), any());

        UUID ok = quoteHold("N4");
        when(results.keep(any(), any(), any(), any(), any(), any(), any(), anyBoolean(), any(), any()))
                .thenThrow(new IllegalStateException("db down"));
        runsWithCode(ApprovedRun.Outcome.DONE, "DONE", toolAnswer("Quote: 250"));
        assertThat(approve(ok).status()).isEqualTo(200);
        assertThat(status(ok)).isEqualTo(HoldStatus.DONE);
    }

    @Test
    @DisplayName("build order step 96: an approved call whose answer the gateway withheld ran, so it ends failed, "
            + "saying it ran and why; nothing of the answer is kept to finish the request with")
    void answerWithheld_failedAndNotKept() {
        com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore results =
                mock(com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore.class);
        service.setResultStore(results);
        UUID id = quoteHold("W1");
        runsWithCode(ApprovedRun.Outcome.FAILED, "ANSWER_WITHHELD", null);

        assertThat(approve(id).status()).isEqualTo(200);

        assertThat(status(id)).isEqualTo(HoldStatus.FAILED);
        assertThat(rows.get(id).getStatusReason())
                .isEqualTo("ran, but its answer didn't match the shape the tool declares, so it was withheld");
        verify(results, never()).keep(any(), any(), any(), any(), any(), any(), any(), anyBoolean(), any(), any());
    }

    /** The orchestrator runs: claims, then sends (DONE with the result text). */
    private void runs(ApprovedRun.Outcome outcome, CapabilityResult result) {
        doAnswer(inv -> {
            BooleanSupplier claim = inv.getArgument(2);
            Hop hop = inv.getArgument(1);
            if (!claim.getAsBoolean()) {
                return ApprovedRun.notClaimed("corr-run", "trace-held");
            }
            hop.markDispatched();
            String code = outcome == ApprovedRun.Outcome.DONE ? "DONE" : outcome == ApprovedRun.Outcome.FAILED
                    ? "TOOL_ERROR" : "UNKNOWN";
            return new ApprovedRun(outcome, code, "what happened", false, result, "corr-run", "trace-held");
        }).when(orchestrator).runApproved(any(), any(), any());
    }

    private static CapabilityResult ok() {
        return CapabilityResult.ok(null, "summary", RESULT_TEXT, 1, "TEXT");
    }

    private ApprovalService.Reply approve(UUID id) {
        return service.approve(person, id.toString(), null, Instant.now());
    }

    // ── Approve ────────────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("approve: the exact held call runs once from the verified hold, and the result goes to the person")
    void approveRunsOnce() {
        UUID id = quoteHold();
        runs(ApprovedRun.Outcome.DONE, ok());

        ApprovalService.Reply r = approve(id);
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body()).containsEntry("outcome", "done").containsEntry("ref", id.toString().substring(0, 8));
        assertThat(r.body().get("result")).isEqualTo(Map.of("text", RESULT_TEXT, "truncated", false));
        assertThat(status(id)).isEqualTo(HoldStatus.DONE);
        assertThat(rows.get(id).getStatusReason()).isEqualTo("ran once");

        ArgumentCaptor<ApprovedCall> call = ArgumentCaptor.forClass(ApprovedCall.class);
        ArgumentCaptor<Hop> hop = ArgumentCaptor.forClass(Hop.class);
        verify(orchestrator).runApproved(call.capture(), hop.capture(), any());
        assertThat(hop.getValue().arguments()).isEqualTo(Map.of("symbol", SECRET_VALUE));
        assertThat(hop.getValue().capabilityType()).isEqualTo(CapabilityType.TOOL);
        ApprovedCall c = call.getValue();
        assertThat(c.holdId()).isEqualTo(id);
        assertThat(c.tenant()).isEqualTo(TENANT);
        assertThat(c.taskRef()).isEqualTo(new TaskRef(taskId, S256));
        assertThat(c.publicName()).isEqualTo(QUOTE);
        assertThat(c.server()).isEqualTo("alphavantage");
        assertThat(c.protocol()).isEqualTo("MCP");
        assertThat(c.agentId()).isEqualTo(AGENT_ID);
        assertThat(c.agentSessionId()).isEqualTo("session-1");
        assertThat(c.askedBy()).containsExactly("admin-quotes");
        assertThat(c.traceId()).isEqualTo("trace-held");
        assertThat(c.heldCorrelationId()).isEqualTo("corr-held");
        assertThat(c.request().getAgentName()).isEqualTo("advisor");
        assertThat(c.chain().root().id()).isEqualTo(SUB);
        assertThat(c.chain().root().verified()).isTrue();

        ApprovalService.Reply again = approve(id);
        assertThat(again.status()).isEqualTo(409);
        assertThat(again.body()).containsEntry("error", "This was already answered and handled.");
        verify(orchestrator).runApproved(any(), any(), any()); // still once
    }

    @Test
    @DisplayName("a key rotation between the hold and the approval: the older hold still verifies and runs its exact "
            + "call; a newer hold uses the new key (step 55)")
    void approveAfterRotation() {
        UUID before = quoteHold();
        String oldKey = rows.get(before).getKeyId();
        com.ws.wsAgenticSecurityGateway.common.crypto.KeyRing.Rotation r =
                crypto.keys().rotate(TENANT, "admin", "a rotation while a card waits");
        assertThat(r.retiredKeyId()).isEqualTo(oldKey);
        runs(ApprovedRun.Outcome.DONE, ok());

        ApprovalService.Reply reply = approve(before);
        assertThat(reply.status()).isEqualTo(200);
        assertThat(status(before)).isEqualTo(HoldStatus.DONE);
        ArgumentCaptor<Hop> hop = ArgumentCaptor.forClass(Hop.class);
        verify(orchestrator).runApproved(any(), hop.capture(), any());
        assertThat(hop.getValue().arguments()).isEqualTo(Map.of("symbol", SECRET_VALUE));

        UUID after = quoteHold("MSFT");
        assertThat(rows.get(after).getKeyId()).isEqualTo(r.newKeyId());
        assertThat(rows.get(after).getArgsEnc()).startsWith("ENCv2:" + r.newKeyId() + ":");
        assertThat(store.verify(after).result()).isEqualTo(HoldCheck.Result.VALID);
    }

    @Test
    @DisplayName("not found, malformed, someone else's, another sign-in provider or tenant, or an edited hold: one 404, "
            + "and the hold is untouched")
    void notFound() {
        UUID id = quoteHold();
        List<ApprovalGuard.Person> others = List.of(
                new ApprovalGuard.Person("someone-else", IDP, TENANT, "x", Instant.now()),
                new ApprovalGuard.Person(SUB, "https://other-idp/realms/x", TENANT, "x", Instant.now()),
                new ApprovalGuard.Person(SUB, IDP, "other-tenant", "x", Instant.now()));
        for (ApprovalGuard.Person p : others) {
            assertThat(service.approve(p, id.toString(), null, Instant.now()).status()).isEqualTo(404);
            assertThat(service.decline(p, id.toString(), Instant.now()).status()).isEqualTo(404);
            assertThat(service.status(p, id.toString(), Instant.now()).status()).isEqualTo(404);
        }
        for (String bad : new String[]{null, "", "nope", id.toString().toUpperCase() + "x", UUID.randomUUID().toString()}) {
            assertThat(service.approve(person, bad, null, Instant.now()).body()).containsEntry("error",
                    ApprovalService.NOT_FOUND);
        }
        rows.get(id).setHoldJson(rows.get(id).getHoldJson().replace("admin-quotes", "admin-quotez"));
        assertThat(approve(id).status()).isEqualTo(404);
        assertThat(rows.get(id).getStatus()).isEqualTo("PENDING");
        verify(orchestrator, never()).runApproved(any(), any(), any());
    }

    @Test
    @DisplayName("the wrong answer for the card, or a hold that no longer waits, is refused and nothing changes")
    void wrongAnswerAndNotWaiting() {
        UUID call = quoteHold();
        UUID q = question();
        assertThat(service.approve(person, q.toString(), null, Instant.now()).body())
                .containsEntry("error", ApprovalService.USE_CONTINUE).containsEntry("stillWaiting", true);
        assertThat(service.decline(person, q.toString(), Instant.now()).body())
                .containsEntry("error", ApprovalService.USE_CONTINUE);
        assertThat(service.continueRequest(person, call.toString(), null, Instant.now()).body())
                .containsEntry("error", ApprovalService.USE_APPROVE);
        assertThat(service.stop(person, call.toString(), Instant.now()).body())
                .containsEntry("error", ApprovalService.USE_DECLINE).containsEntry("stillWaiting", true);
        assertThat(status(call)).isEqualTo(HoldStatus.PENDING);
        assertThat(status(q)).isEqualTo(HoldStatus.PENDING);

        Instant later = Instant.ofEpochSecond(rows.get(call).getExpiresAt().toEpochSecond(java.time.ZoneOffset.UTC));
        assertThat(service.approve(person, call.toString(), null, later).status()).isEqualTo(410);
        for (HoldStatus s : List.of(HoldStatus.EXECUTING, HoldStatus.DONE, HoldStatus.REJECTED, HoldStatus.CANCELLED,
                HoldStatus.EXPIRED)) {
            rows.get(call).setStatus(s.name());
            assertThat(approve(call).status()).as(s.name()).isEqualTo(s == HoldStatus.EXPIRED ? 410 : 409);
        }
        verify(orchestrator, never()).runApproved(any(), any(), any());
    }

    @Test
    @DisplayName("a call that can't run from here (no recorded agent, a record that doesn't match who asked) is refused "
            + "and stays waiting, so the person can decline it; one on the agent's own sign-in is never held "
            + "(build order step 91)")
    void cannotRunFromHere() {
        assertThat(holds.hold(holdRequest(QUOTE, Map.of("symbol", "A"), QUOTE_SCHEMA, facts("READ"),
                chain("advisor", true), true, AGENT_ID, "admin-quotes")).result())
                .isEqualTo(HoldOutcome.Result.OWN_CREDENTIALS);
        UUID noAgent = hold(QUOTE, Map.of("symbol", "B"), QUOTE_SCHEMA, facts("READ"), chain("advisor", true), false,
                null, "admin-quotes");
        UUID otherActor = hold(QUOTE, Map.of("symbol", "C"), QUOTE_SCHEMA, facts("READ"), chain("market-data", true),
                false, AGENT_ID, "admin-quotes");
        UUID unverifiedRoot = hold(QUOTE, Map.of("symbol", "D"), QUOTE_SCHEMA, facts("READ"), chain("advisor", false),
                false, AGENT_ID, "admin-quotes");
        for (UUID id : List.of(noAgent, otherActor, unverifiedRoot)) {
            ApprovalService.Reply r = approve(id);
            assertThat(r.status()).isEqualTo(409);
            assertThat((String) r.body().get("error")).contains("can't be run from here").endsWith("You can decline it.");
            assertThat(r.body()).containsEntry("stillWaiting", true);
            assertThat(status(id)).isEqualTo(HoldStatus.PENDING);
            assertThat(service.decline(person, id.toString(), Instant.now()).status()).isEqualTo(200);
        }
        verify(orchestrator, never()).runApproved(any(), any(), any());
    }

    @Test
    @DisplayName("a stopped request withdraws the action (CANCELLED); a request that can't be checked changes nothing")
    void requestEnded() {
        UUID id = quoteHold();
        taskIs(TaskCheck.Result.EDITED);
        assertThat(approve(id).body()).containsEntry("stillWaiting", true);
        assertThat(status(id)).isEqualTo(HoldStatus.PENDING);
        taskIs(TaskCheck.Result.STOPPED);
        assertThat(approve(id).body()).containsEntry("error", ApprovalService.STOPPED).doesNotContainKey("stillWaiting");
        assertThat(status(id)).isEqualTo(HoldStatus.CANCELLED);
        verify(orchestrator, never()).runApproved(any(), any(), any());
    }

    @Test
    @DisplayName("a flagged order needs its amount re-typed: missing or different is refused (nothing runs), the same "
            + "amount in another plain form runs; an unflagged one ignores what was typed")
    void retype() {
        state.markOutsideContentRead("alphavantage_NEWS_SENTIMENT");
        UUID id = hold(ORDER, new HashMap<>(Map.of("symbol", "TSLA", "side", "BUY", "quantity", 10)), ORDER_SCHEMA,
                facts("WRITE", IntentFacts.CHANGE_NOT_CONFIRMED), chain("advisor", true), false, AGENT_ID,
                "intent-confirm-order");
        runs(ApprovedRun.Outcome.DONE, ok());

        ApprovalService.Reply missing = service.approve(person, id.toString(), null, Instant.now());
        assertThat(missing.status()).isEqualTo(422);
        assertThat(missing.body()).containsEntry("error", "Type the quantity to confirm this action.")
                .containsEntry("stillWaiting", true);
        ApprovalService.Reply wrong = service.approve(person, id.toString(), "11", Instant.now());
        assertThat(wrong.status()).isEqualTo(422);
        assertThat(service.approve(person, id.toString(), "1e1", Instant.now()).status()).isEqualTo(422);
        assertThat(service.approve(person, id.toString(), "1".repeat(321), Instant.now()).status()).isEqualTo(422);
        assertThat(status(id)).isEqualTo(HoldStatus.PENDING);
        verify(orchestrator, never()).runApproved(any(), any(), any());

        assertThat(service.approve(person, id.toString(), " 10.0 ", Instant.now()).status()).isEqualTo(200);
        assertThat(status(id)).isEqualTo(HoldStatus.DONE);

        UUID plain = quoteHold();
        assertThat(service.approve(person, plain.toString(), "anything", Instant.now()).status()).isEqualTo(200);
        assertThat(logs.list).noneMatch(e -> e.getFormattedMessage().contains("10.0")
                || e.getFormattedMessage().contains("anything"));
    }

    /** A refund held after the assistant read a ticket, on the support pack's kinds: money, and no plain numbers. */
    private UUID refundHold(Object amount, String currency) {
        holds.setKinds(com.ws.wsAgenticSecurityGateway.intent.kind.ValueKinds.always(TestKinds.support()));
        service.setKinds(com.ws.wsAgenticSecurityGateway.intent.kind.ValueKinds.always(TestKinds.support()));
        fake.put("alphavantage", "billing_create_refund", new ToolLabel(CapabilityType.TOOL, "billing_create_refund",
                ToolEffect.WRITE, "payment_id", false, "reason", "amount", null, false, "n"));
        state.markOutsideContentRead("helpdesk_get_ticket");
        Map<String, Object> args = new HashMap<>(Map.of("payment_id", "PAY-90314", "reason", "requested_by_customer",
                "amount", amount));
        if (currency != null) {
            args.put("currency", currency);
        }
        return hold("billing_create_refund", args, "{\"properties\":{\"payment_id\":{},\"reason\":{},"
                        + "\"amount\":{},\"currency\":{}}}", facts("WRITE", IntentFacts.CHANGE_NOT_CONFIRMED),
                chain("advisor", true), false, AGENT_ID, "intent-confirm-order");
    }

    @Test
    @DisplayName("Build order step 114: a flagged refund asks for its amount, by that word, and takes it the way people "
            + "write money, in the refund's own currency; another amount, another currency or two amounts run nothing")
    void retypedMoney() {
        for (String right : List.of("42.50", "42.5", " $42.50 ", "USD 42.50", "42.50 USD")) {
            rows.clear();
            UUID id = refundHold(42.5, "USD");
            assertThat(onlyCard()).containsEntry("retype", Map.of("field", "amount", "what", "amount", "because",
                    "outside"));
            org.mockito.Mockito.clearInvocations(orchestrator);
            refusedAndWaiting(service.approve(person, id.toString(), null, Instant.now()), 422,
                    "Type the amount to confirm this action.", id);
            for (String wrong : List.of("42.51", "4250", "42", "EUR 42.50", "42.50 EUR", "42.50 or 50", "-42.50",
                    "42.5e0", "in full")) {
                refusedAndWaiting(service.approve(person, id.toString(), wrong, Instant.now()), 422,
                        "That doesn't match this action's amount. Nothing was run.", id);
            }
            runs(ApprovedRun.Outcome.DONE, ok());
            assertThat(service.approve(person, id.toString(), right, Instant.now()).status()).as(right).isEqualTo(200);
            assertThat(status(id)).isEqualTo(HoldStatus.DONE);
            verify(orchestrator, times(1)).runApproved(any(), any(), any());
        }
        assertThat(logs.list).noneMatch(e -> e.getFormattedMessage().contains("42.5"));
    }

    @Test
    @DisplayName("Build order step 114: a refund in another currency, and one whose amount is sent as text, are typed "
            + "again in that currency; an amount whose currency can't be read is typed exactly as it is shown")
    void retypedMoneyInItsOwnCurrency() {
        UUID euro = refundHold("120.00", "EUR");
        refusedAndWaiting(service.approve(person, euro.toString(), "USD 120", Instant.now()), 422,
                "That doesn't match this action's amount. Nothing was run.", euro);
        runs(ApprovedRun.Outcome.DONE, ok());
        assertThat(service.approve(person, euro.toString(), "120", Instant.now()).status()).isEqualTo(200);

        rows.clear();
        org.mockito.Mockito.reset(orchestrator);
        UUID unclear = refundHold(42.5, "the usual");
        refusedAndWaiting(service.approve(person, unclear.toString(), "USD 42.50", Instant.now()), 422,
                "That doesn't match this action's amount. Nothing was run.", unclear);
        runs(ApprovedRun.Outcome.DONE, ok());
        assertThat(service.approve(person, unclear.toString(), "42.5", Instant.now()).status()).isEqualTo(200);
    }

    @Test
    @DisplayName("Build order step 114: an amount with anything beside it is typed exactly as it is shown, never as "
            + "the one amount in it")
    void retypedMoneyWithMoreBesideIt() {
        for (String shown : List.of("9000 (was USD 84)", "USD 84 and the rest")) {
            rows.clear();
            org.mockito.Mockito.reset(orchestrator);
            UUID id = refundHold(shown, "USD");
            for (String part : List.of("84", "USD 84", "$84.00", "9000")) {
                refusedAndWaiting(service.approve(person, id.toString(), part, Instant.now()), 422,
                        "That doesn't match this action's amount. Nothing was run.", id);
            }
            runs(ApprovedRun.Outcome.DONE, ok());
            assertThat(service.approve(person, id.toString(), shown, Instant.now()).status()).as(shown).isEqualTo(200);
        }
    }

    // ── Build order step 87: work handed to another agent ──────────────────────────────────────────────────

    private static final String REFUND_MESSAGE = "Refund EUR 1,500.00 to account GB82 WEST 1234 5698 7654 32 for "
            + "order 1042";

    /** Work handed to another agent, held with each value its message carries for the person to type again. */
    private UUID handoverHold(Map<String, Object> args) {
        Hop h = hop(CapabilityType.SKILL, "refunds.refund", args);
        com.ws.wsAgenticSecurityGateway.intent.kind.MessageScanner.Retypes r =
                new com.ws.wsAgenticSecurityGateway.intent.kind.MessageScanner(65_536, null).retypes(args,
                        TestKinds.finance(),
                        com.ws.wsAgenticSecurityGateway.intent.kind.MessageScanner.RequestValues.NONE);
        assertThat(r.typable()).isTrue();
        h.noteRetypes(r.values());
        PolicyEvaluationRequest pdp = PolicyEvaluationRequest.builder().agentName("billing")
                .action("skillInvocation").resourceType("Skill").resourceName("refunds.refund").serverName("news")
                .arguments(args).actChain(chain("billing", true).toClaim())
                .customAttributes(facts("HANDOVER", IntentFacts.HANDOVER_ASK)).build();
        HoldOutcome o = holds.hold(new HoldRequest(h, chain("billing", true), TENANT, "A2A", AGENT_ID, "session-1",
                "corr-held", "billing", pdp, PolicyEvaluationResult.requireApproval(Set.of(IntentRules.HANDOVER_ASK),
                1L), 3, false, null));
        assertThat(o.holdId()).as(o.result().name()).isNotNull();
        return o.holdId();
    }

    @Test
    @DisplayName("Build order step 87: a held handover's card shows the exact message and a box for each value in it "
            + "to type again; a tool's card shows neither")
    void handoverCard() {
        UUID id = handoverHold(new HashMap<>(Map.of("input", REFUND_MESSAGE)));
        Map<String, Object> card = onlyCard();
        assertThat(card).containsEntry("id", id.toString()).containsEntry("message", REFUND_MESSAGE)
                .containsEntry("title", "This hands your request to another assistant");
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> boxes = (List<Map<String, Object>>) card.get("retypeValues");
        assertThat(boxes).extracting(b -> b.get("what")).containsExactlyInAnyOrder("an amount of money",
                "an account number");
        assertThat(boxes).allSatisfy(b -> assertThat(b).containsOnlyKeys("what"));
        assertThat(boxes.toString()).as("a box never shows its value").doesNotContainIgnoringCase("gb82")
                .doesNotContain("1,500").doesNotContain("150000");

        rows.clear();
        quoteHold();
        assertThat(onlyCard()).containsEntry("message", null).containsEntry("retypeValues", null)
                .containsEntry("answerHeld", null);
    }

    @Test
    @DisplayName("Build order step 87: a held handover runs only once each value is typed again, in its box: missing, "
            + "blank, too few or different is refused and nothing runs; the run hands the same message to the same "
            + "agent's skill")
    void handoverRetypes() {
        UUID id = handoverHold(new HashMap<>(Map.of("input", REFUND_MESSAGE)));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> boxes = (List<Map<String, Object>>) onlyCard().get("retypeValues");
        List<String> right = boxes.stream().map(b -> "an amount of money".equals(b.get("what")) ? "EUR 1500"
                : "gb82west12345698765432").toList();
        List<String> wrongAccount = boxes.stream().map(b -> "an amount of money".equals(b.get("what")) ? "1,500.00"
                : "GB82 WEST 1234 5698 7654 33").toList();
        List<Hop> ran = new ArrayList<>();
        doAnswer(inv -> {
            BooleanSupplier claim = inv.getArgument(2);
            Hop hop = inv.getArgument(1);
            if (!claim.getAsBoolean()) {
                return ApprovedRun.notClaimed("corr-run", "trace-held");
            }
            ran.add(hop);
            hop.markDispatched();
            return new ApprovedRun(ApprovedRun.Outcome.DONE, "DONE", "what happened", false, ok(), "corr-run",
                    "trace-held");
        }).when(orchestrator).runApproved(any(), any(), any());

        ApprovalService.Reply missing = approve(id);
        assertThat(missing.status()).isEqualTo(422);
        assertThat(missing.body()).containsEntry("error", ApprovalService.RETYPE_EACH).containsEntry("stillWaiting",
                true);
        assertThat(service.approve(person, id.toString(), null, List.of(right.get(0)), Instant.now()).status())
                .as("too few").isEqualTo(422);
        assertThat(service.approve(person, id.toString(), null, List.of(right.get(0), " "), Instant.now()).status())
                .as("a blank box").isEqualTo(422);
        ApprovalService.Reply wrong = service.approve(person, id.toString(), null, wrongAccount, Instant.now());
        assertThat(wrong.status()).isEqualTo(422);
        assertThat(wrong.body()).containsEntry("error", "That doesn't match the account number in this step. Nothing "
                + "was run.").containsEntry("stillWaiting", true);
        assertThat(service.approve(person, id.toString(), null, List.of(right.get(1), right.get(0)), Instant.now())
                .status()).as("the right values in the wrong boxes").isEqualTo(422);
        assertThat(status(id)).isEqualTo(HoldStatus.PENDING);
        assertThat(ran).isEmpty();
        assertThat(logs.list).noneMatch(e -> e.getFormattedMessage().contains("7654"));

        ApprovalService.Reply done = service.approve(person, id.toString(), null, right, Instant.now());
        assertThat(done.status()).isEqualTo(200);
        assertThat(status(id)).isEqualTo(HoldStatus.DONE);
        assertThat(ran).singleElement().satisfies(h -> {
            assertThat(h.capabilityType()).isEqualTo(CapabilityType.SKILL);
            assertThat(h.publicName()).isEqualTo("refunds.refund");
            assertThat(h.arguments()).isEqualTo(Map.of("input", REFUND_MESSAGE));
        });
    }

    /** The values a held handover's card asks for, typed again right, in its boxes' order. */
    @SuppressWarnings("unchecked")
    private List<String> retypedRight() {
        List<Map<String, Object>> boxes = (List<Map<String, Object>>) onlyCard().get("retypeValues");
        return boxes.stream().map(b -> "an amount of money".equals(b.get("what")) ? "EUR 1500"
                : "gb82west12345698765432").toList();
    }

    @Test
    @DisplayName("Build order step 89: an approved handover that ran keeps the other agent's reply for the agent that "
            + "handed it over, until the card's own end plus the extra time; a reply that stopped partway to ask the "
            + "person something isn't kept")
    void handoverReplyKept() {
        com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore results =
                mock(com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore.class);
        service.setResultStore(results);
        UUID id = handoverHold(new HashMap<>(Map.of("input", REFUND_MESSAGE)));
        HoldEnvelope env = store.verify(id).hold().envelope();
        UUID task = store.verify(id).hold().taskId();
        com.fasterxml.jackson.databind.node.ObjectNode message = new com.fasterxml.jackson.databind.ObjectMapper()
                .createObjectNode().put("kind", "message").put("messageId", "m-1");
        message.putArray("parts").addObject().put("kind", "text").put("text", "Refund RF-1 accepted");
        CapabilityResult reply = com.ws.wsAgenticSecurityGateway.orchestration.adapter.A2aAdapter.answerOf(message);
        runsWithCode(ApprovedRun.Outcome.DONE, "DONE", reply);
        assertThat(service.approve(person, id.toString(), null, retypedRight(), Instant.now()).status())
                .isEqualTo(200);
        verify(results).keep(eq(id), eq(task), eq(TENANT),
                eq(com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore.DONE),
                eq(Instant.ofEpochSecond(env.exp())), eq("SKILL"), eq(reply.payload()), anyBoolean(), any(), any());

        rows.clear();
        UUID partway = handoverHold(new HashMap<>(Map.of("input", REFUND_MESSAGE.replace("1042", "1043"))));
        runsWithCode(ApprovedRun.Outcome.FAILED, "TOOL_ERROR", reply.withDownstreamFailed(true).withInterruption(
                new CapabilityResult.Interruption("t-2", null, "Which order did you mean?", false)));
        assertThat(service.approve(person, partway.toString(), null, retypedRight(), Instant.now()).status())
                .isEqualTo(200);
        verify(results, times(1)).keep(any(), any(), any(), any(), any(), any(), any(), anyBoolean(), any(), any());
    }

    // ── Build order step 98: a read's answer that waits for the person ────────────────────────────────────

    /** A read of a value from an earlier answer that ran, its answer held for the person. */
    private UUID heldAnswer(com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore results) {
        return heldAnswer(results, false);
    }

    private UUID heldAnswer(com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore results,
                            boolean ownCredentials) {
        holds.setResultStore(results);
        Map<String, Object> args = new HashMap<>(Map.of("symbol", "GM"));
        Hop h = hop(CapabilityType.TOOL, QUOTE, args);
        PolicyEvaluationRequest pdp = PolicyEvaluationRequest.builder().agentName("advisor").action("toolCall")
                .resourceType("Tool").resourceName(QUOTE).serverName("alphavantage").arguments(args)
                .actChain(chain("advisor", true).toClaim()).customAttributes(facts("READ")).build();
        HoldOutcome o = holds.holdAnswer(new HoldRequest(h, chain("advisor", true), TENANT, "MCP", AGENT_ID,
                "session-1", "corr-held", "advisor", pdp, PolicyEvaluationResult.allow(Set.of("permit"), 1L), 3,
                ownCredentials, QUOTE_SCHEMA), new CapabilityResult(false, "GM: 40 shares", 1, "text", List.of(),
                "GM: 40 shares", false, Map.of("symbol", "GM")), List.of("GM")).orElseThrow();
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.HELD);
        return o.holdId();
    }

    private com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore keptHeld(boolean releases) {
        com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore results =
                mock(com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore.class);
        when(results.keep(any(), any(), any(), any(), any(), any(), any(), anyBoolean(), any(), any()))
                .thenReturn(true);
        when(results.release(any(), any(), any(), any())).thenReturn(releases);
        service.setResultStore(results);
        return results;
    }

    @Test
    @DisplayName("Build order step 98: a held answer waits on its own card; approving it runs nothing and releases "
            + "the kept answer to finish the request with, once; a second answer finds the card done")
    void answerReleased() {
        com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore results = keptHeld(true);
        UUID id = heldAnswer(results);
        assertThat(onlyCard()).containsEntry("id", id.toString())
                .containsEntry("title", "This answer waits for you: what it read came from an earlier answer, not "
                        + "your words")
                .containsEntry("retypeValues", null).containsEntry("answerHeld", true).containsEntry("canRun", true)
                .containsEntry("note", null).containsEntry("label", "Waiting for you");
        ApprovalService.Reply r = service.approve(person, id.toString(), null, List.of(), Instant.now());
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body()).containsEntry("outcome", "done").containsEntry("message", ApprovalService.RELEASED)
                .containsEntry("result", null);
        verify(orchestrator, never()).runApproved(any(), any(), any());
        verify(results, times(1)).release(eq(id), any(), eq(TENANT), any());
        assertThat(store.verify(id).hold().status()).isEqualTo(HoldStatus.DONE);
        assertThat(service.approve(person, id.toString(), null, List.of(), Instant.now()).status())
                .isNotEqualTo(200);
        verify(results, times(1)).release(any(), any(), any(), any());
        assertThat(recentOf(id)).containsEntry("label", "Released").containsEntry("message",
                "You released it. The assistant gets it once, when it finishes your request.");
    }

    @Test
    @DisplayName("Build order step 98: a held answer can be released even when its read couldn't run again from here "
            + "(it used the assistant's own sign-in): releasing runs nothing")
    void answerReleasedOwnSignIn() {
        com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore results = keptHeld(true);
        UUID id = heldAnswer(results, true);
        assertThat(onlyCard()).containsEntry("canRun", true).containsEntry("note", null);
        assertThat(service.approve(person, id.toString(), null, List.of(), Instant.now()).body())
                .containsEntry("outcome", "done").containsEntry("message", ApprovalService.RELEASED);
        verify(orchestrator, never()).runApproved(any(), any(), any());
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> recentOf(UUID id) {
        return ((List<Map<String, Object>>) service.list(person, Instant.now()).body().get("recent")).stream()
                .filter(m -> id.toString().equals(m.get("id"))).findFirst().orElseThrow();
    }

    @Test
    @DisplayName("Build order step 101: a declined card, and an approved one whose call wasn't sent, give back the "
            + "money their step kept counted; one whose call was sent leaves it spent")
    void cardMoney() {
        com.ws.wsAgenticSecurityGateway.intent.money.MoneyTotals money =
                mock(com.ws.wsAgenticSecurityGateway.intent.money.MoneyTotals.class);
        service.setMoneyTotals(money);
        UUID declined = quoteHold("A");
        assertThat(service.decline(person, declined.toString(), Instant.now()).status()).isEqualTo(200);
        verify(money).releaseHold(eq(declined), any());

        UUID notSent = quoteHold("B");
        doAnswer(inv -> {
            BooleanSupplier claim = inv.getArgument(2);
            if (!claim.getAsBoolean()) {
                return ApprovedRun.notClaimed("corr-run", "trace-held");
            }
            return new ApprovedRun(ApprovedRun.Outcome.FAILED, "NOT_SENT", "not sent", false, null, "corr-run",
                    "trace-held");
        }).when(orchestrator).runApproved(any(), any(), any());
        assertThat(approve(notSent).status()).isEqualTo(200);
        verify(money).releaseHold(eq(notSent), any());

        UUID ran = quoteHold("C");
        runsWithCode(ApprovedRun.Outcome.DONE, "DONE", ok());
        assertThat(approve(ran).status()).isEqualTo(200);
        verify(money, never()).releaseHold(eq(ran), any());

        doThrow(new IllegalStateException("database down")).when(money).releaseHold(any(), any());
        UUID down = quoteHold("D");
        assertThat(service.decline(person, down.toString(), Instant.now()).status())
                .as("the money not given back doesn't fail the answer").isEqualTo(200);
    }

    @Test
    @DisplayName("Build order step 98: declining a held answer says the assistant won't get it (the read already ran), "
            + "and the card reads as not released; nothing is released")
    void answerDeclined() {
        com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore results = keptHeld(true);
        UUID id = heldAnswer(results);
        ApprovalService.Reply r = service.decline(person, id.toString(), Instant.now());
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body()).containsEntry("outcome", "declined").containsEntry("message", ApprovalService.NOT_GIVEN);
        verify(results, never()).release(any(), any(), any(), any());
        assertThat(recentOf(id)).containsEntry("label", "Not released").containsEntry("message",
                "You declined it. The assistant won't get this answer.");
    }

    @Test
    @DisplayName("Build order step 98: a held answer that can't be released any more is said so, and the card ends "
            + "as not done; nothing runs")
    void answerNotReleased() {
        UUID id = heldAnswer(keptHeld(false));
        ApprovalService.Reply r = service.approve(person, id.toString(), null, List.of(), Instant.now());
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body()).containsEntry("outcome", "failed").containsEntry("message",
                ApprovalService.NOT_RELEASED);
        verify(orchestrator, never()).runApproved(any(), any(), any());
        assertThat(store.verify(id).hold().status()).isEqualTo(HoldStatus.FAILED);
        assertThat(recentOf(id)).containsEntry("label", "Couldn't be released");
    }

    // ── Build order step 88: work another agent stopped partway ────────────────────────────────────────────

    /** Work handed to another agent that stopped partway and needs more from the person. */
    private UUID stoppedPartway(String said, boolean signIn) {
        Map<String, Object> args = new HashMap<>(Map.of("input", "Annual report for AAPL"));
        Hop h = hop(CapabilityType.SKILL, "fundamentals.report", args);
        PolicyEvaluationRequest pdp = PolicyEvaluationRequest.builder().agentName("advisor")
                .action("skillInvocation").resourceType("Skill").resourceName("fundamentals.report").serverName("news")
                .arguments(args).actChain(chain("advisor", true).toClaim()).customAttributes(facts("READ")).build();
        HoldOutcome o = holds.holdInterrupted(new HoldRequest(h, chain("advisor", true), TENANT, "A2A", AGENT_ID,
                "session-1", "corr-held", "advisor", pdp, PolicyEvaluationResult.allow(Set.of("permit"), 1L), 3,
                false, null), new CapabilityResult.Interruption("task-7", "ctx-3", said, signIn)).orElseThrow();
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.HELD);
        return o.holdId();
    }

    @Test
    @DisplayName("Build order step 88: a handover the other agent stopped partway waits on its own card, with what the "
            + "other agent said and a box for the person's reply; nothing to type again")
    void stoppedPartwayCard() {
        UUID id = stoppedPartway("Which fiscal year do you mean?", false);
        Map<String, Object> card = onlyCard();
        assertThat(card).containsEntry("id", id.toString())
                .containsEntry("title", "The other assistant stopped partway and needs more from you")
                .containsEntry("step", "handover")
                .containsEntry("partway", Map.of("said", "Which fiscal year do you mean?", "signIn", false))
                .containsEntry("reply", Map.of("max", 2000))
                .containsEntry("retypeValues", null);
        rows.clear();
        quoteHold();
        assertThat(onlyCard()).containsEntry("partway", null).containsEntry("reply", null).containsEntry("step", "tool");
    }

    @Test
    @DisplayName("Build order step 88: the person's reply is sent once as the next message on the other agent's same "
            + "task, and the rules check it as that message; no reply, a blank one, one too long or with control "
            + "characters is refused and nothing is sent")
    void stoppedPartwayReply() {
        UUID id = stoppedPartway("Sign in to the billing portal first", true);
        assertThat(onlyCard()).containsEntry("partway", Map.of("said", "Sign in to the billing portal first",
                "signIn", true));
        List<Hop> ran = new ArrayList<>();
        List<Map<String, Object>> checked = new ArrayList<>();
        doAnswer(inv -> {
            BooleanSupplier claim = inv.getArgument(2);
            if (!claim.getAsBoolean()) {
                return ApprovedRun.notClaimed("corr-run", "trace-held");
            }
            Hop hop = inv.getArgument(1);
            ApprovedCall call = inv.getArgument(0);
            ran.add(hop);
            checked.add(call.request().getArguments());
            hop.markDispatched();
            return new ApprovedRun(ApprovedRun.Outcome.DONE, "DONE", "what happened", false, ok(), "corr-run",
                    "trace-held");
        }).when(orchestrator).runApproved(any(), any(), any());

        for (String none : new String[]{null, "", "   "}) {
            ApprovalService.Reply r = service.approve(person, id.toString(), null, List.of(), none, Instant.now());
            assertThat(r.status()).as(String.valueOf(none)).isEqualTo(422);
            assertThat(r.body()).containsEntry("error", ApprovalService.REPLY_NEEDED)
                    .containsEntry("stillWaiting", true);
        }
        for (String bad : new String[]{"x".repeat(2001), "signed\u0007in", "line\rbreak"}) {
            ApprovalService.Reply r = service.approve(person, id.toString(), null, List.of(), bad, Instant.now());
            assertThat(r.status()).isEqualTo(422);
            assertThat(r.body()).containsEntry("error", ApprovalService.REPLY_TOO_LONG)
                    .containsEntry("stillWaiting", true);
        }
        assertThat(ran).isEmpty();
        assertThat(status(id)).isEqualTo(HoldStatus.PENDING);

        String sent = "I've signed in.\nGo ahead\t(FY2025)";
        ApprovalService.Reply done = service.approve(person, id.toString(), null, List.of(),
                "  I've signed in.\r\nGo ahead\t(FY2025)  ", Instant.now());
        assertThat(done.status()).isEqualTo(200);
        assertThat(status(id)).isEqualTo(HoldStatus.DONE);
        assertThat(ran).singleElement().satisfies(h -> {
            assertThat(h.capabilityType()).isEqualTo(CapabilityType.SKILL);
            assertThat(h.publicName()).isEqualTo("fundamentals.report");
            assertThat(h.arguments()).isEqualTo(Map.of("input", sent));
            assertThat(h.continues()).isEqualTo(new Hop.Continuation("task-7", "ctx-3"));
        });
        assertThat(checked).singleElement().as("the rules check the reply as the message sent")
                .isEqualTo(Map.of("input", sent));
        assertThat(service.approve(person, id.toString(), null, List.of(), "again", Instant.now()).status())
                .as("once").isNotEqualTo(200);
        assertThat(ran).hasSize(1);
    }

    @Test
    @DisplayName("Build order step 91: a send to someone the request didn't name opens its own card and asks for the "
            + "recipient typed again, saying why; nothing is sent until it is, and then only to that recipient")
    void newRecipientRetype() {
        UUID id = hold(SEND_TOOL, new HashMap<>(Map.of("to", "kim@other.example", "body", "x")), SEND_SCHEMA,
                facts("SEND", IntentFacts.ANY_SEND, IntentFacts.NEW_RECIPIENT), chain("advisor", true), false,
                AGENT_ID, IntentRules.ANY_SEND);
        assertThat(store.verify(id).hold().card())
                .isEqualTo(com.ws.wsAgenticSecurityGateway.intent.model.HoldCard.NEW_RECIPIENT);
        assertThat(store.verify(id).hold().envelope().flags().fallback()).isFalse();
        @SuppressWarnings("unchecked")
        Map<String, Object> card = ((List<Map<String, Object>>) service.list(person, Instant.now()).body()
                .get("approvals")).get(0);
        assertThat(card).containsEntry("title", "This sends to someone your request didn't name")
                .containsEntry("retype", Map.of("field", "to", "what", "recipient", "because", "unnamed"))
                .containsEntry("outside", null);
        runs(ApprovedRun.Outcome.DONE, ok());

        ApprovalService.Reply missing = service.approve(person, id.toString(), null, Instant.now());
        assertThat(missing.status()).isEqualTo(422);
        assertThat(missing.body()).containsEntry("error", "Type the recipient to confirm this action.");
        assertThat(service.approve(person, id.toString(), "kim@other.exampl", Instant.now()).status()).isEqualTo(422);
        verify(orchestrator, never()).runApproved(any(), any(), any());
        assertThat(service.approve(person, id.toString(), "kim@other.example", Instant.now()).status()).isEqualTo(200);
        assertThat(status(id)).isEqualTo(HoldStatus.DONE);
    }

    @Test
    @DisplayName("Build order step 74: an order whose quantity the person didn't type, in a message with pasted text, "
            + "asks for it typed on its card and says why; nothing runs until it is, and then only that quantity")
    void pastedValueRetype() {
        UUID id = hold(ORDER, new HashMap<>(Map.of("symbol", "TSLA", "side", "BUY", "quantity", 500)), ORDER_SCHEMA,
                facts("WRITE", IntentFacts.CHANGE_NOT_CONFIRMED, IntentFacts.PASTED_VALUE), chain("advisor", true),
                false, AGENT_ID, "intent-confirm-order");
        assertThat(store.verify(id).hold().envelope().flags().pastedValue()).isTrue();
        assertThat(store.verify(id).hold().envelope().flags().outsideContent()).isFalse();
        @SuppressWarnings("unchecked")
        Map<String, Object> card = ((List<Map<String, Object>>) service.list(person, Instant.now()).body()
                .get("approvals")).get(0);
        assertThat(card).containsEntry("retype", Map.of("field", "quantity", "what", "quantity", "because", "pasted"));
        // The finance config pack words it (build order step 74), with an example of what gets pasted.
        assertThat((List<?>) card.get("warnings")).anySatisfy(w -> assertThat(w).isEqualTo("You didn't type this "
                + "value, and your message had pasted text in it, such as a copied email or research note. Pasted text "
                + "can carry instructions that aren't yours."));
        assertThat((List<?>) card.get("warnings")).noneSatisfy(w -> assertThat((String) w).contains("outside content"));
        runs(ApprovedRun.Outcome.DONE, ok());

        ApprovalService.Reply missing = service.approve(person, id.toString(), null, Instant.now());
        assertThat(missing.status()).isEqualTo(422);
        assertThat(missing.body()).containsEntry("error", "Type the quantity to confirm this action.");
        assertThat(service.approve(person, id.toString(), "50", Instant.now()).status()).isEqualTo(422);
        verify(orchestrator, never()).runApproved(any(), any(), any());
        assertThat(service.approve(person, id.toString(), "500", Instant.now()).status()).isEqualTo(200);
        assertThat(status(id)).isEqualTo(HoldStatus.DONE);
    }

    // ── Earlier messages (build order step 75) ─────────────────────────────────────────────────────────────

    /** A change request that names no company, with ones the person named in earlier messages of the chat. */
    private void orderRequestWithEarlier(String... earlier) {
        List<EarlierValue> e = new ArrayList<>();
        for (String v : earlier) {
            e.add(new EarlierValue(v, UUID.randomUUID().toString(), 1_766_300_000L));
        }
        envelope = new TaskEnvelope(1, taskId.toString(), TENANT, new TaskEnvelope.Owner(SUB, IDP, "agent-console",
                EMAIL), "turn-1", "w", TaskFixtures.spec(TaskMode.WRITE, false, List.of(),
                new TaskSlot("BUY", 0, 3), new TaskSlot("10", 4, 6), false, null,
                new CaptureInfo(CaptureMethod.MODEL, null, "m", "h", "p", "v")).withEarlier(e), envelope.iat(),
                envelope.exp());
        taskIs(TaskCheck.Result.VALID);
    }

    @Test
    @DisplayName("Build order step 75: an order for a company the person named only in an earlier message restates it, "
            + "first on its card, in the door's words; since build order step 90 the outside-content note is the "
            + "card's banner, not a warning")
    void earlierValueOnTheCard() {
        cardWords("advisor", TENANT);
        orderRequestWithEarlier("TSLA");
        state.markOutsideContentRead("alphavantage_NEWS_SENTIMENT");
        hold(ORDER, new HashMap<>(Map.of("symbol", "TSLA", "side", "BUY", "quantity", 10)), ORDER_SCHEMA,
                facts("WRITE", IntentFacts.CHANGE_NOT_CONFIRMED, IntentFacts.EARLIER_VALUE,
                        IntentFacts.OUTSIDE_CONTENT_READ), chain("advisor", true), false, AGENT_ID,
                "intent-confirm-order");
        Map<String, Object> card = onlyCard();
        assertThat((List<?>) card.get("warnings")).singleElement().isEqualTo("You named TSLA in an earlier message, "
                + "not in this one. Check this is the company you mean.");
        assertThat((String) card.get("outside")).contains("outside content").doesNotContain("earlier message");
    }

    @Test
    @DisplayName("Build order step 75: a card with no earlier values to restate has no such warning")
    void noEarlierValueOnTheCard() {
        cardWords("advisor", TENANT);
        orderRequest();
        hold(ORDER, new HashMap<>(Map.of("symbol", "MSFT", "side", "BUY", "quantity", 10)), ORDER_SCHEMA,
                facts("WRITE", IntentFacts.CHANGE_NOT_CONFIRMED), chain("advisor", true), false, AGENT_ID,
                "intent-confirm-order");
        assertThat((List<?>) onlyCard().get("warnings")).noneSatisfy(w -> assertThat((String) w)
                .contains("earlier message"));
    }

    @Test
    @DisplayName("Build order step 75: the Add card restates a value the person named only in an earlier message")
    void earlierValueOnTheAddCard() {
        cardWords("advisor", TENANT);
        orderRequestWithEarlier("NVDA");
        addHold(BATCH, new HashMap<>(Map.of("symbols", "NVDA,AMD")), BATCH_SCHEMA, "NVDA", "AMD");
        Map<String, Object> card = listed().stream().filter(c -> "add".equals(c.get("kind"))).findFirst()
                .orElseThrow();
        assertThat((List<?>) card.get("warnings")).first().isEqualTo("You named NVDA in an earlier message, not in "
                + "this one. Check this is the company you mean.");
    }

    // ── Which one the person means (build order step 113) ─────────────────────────────────────────────────

    /** The step uses the earlier value at this place, and the person's words could mean each of these. */
    private static EarlierUse asks(int held, Integer... options) {
        return new EarlierUse(List.of(new EarlierUse.Used(held, null)), new EarlierUse.Pick(null, "company", held,
                List.of(options)));
    }

    /** An order for 10 of a company, held with what its checks found about earlier messages. */
    private UUID earlierHold(String symbol, EarlierUse use, String... trueFacts) {
        HoldRequest q = holdRequest(ORDER, new HashMap<>(Map.of("symbol", symbol, "side", "BUY", "quantity", 10)),
                ORDER_SCHEMA, facts("WRITE", trueFacts), chain("advisor", true), false, AGENT_ID,
                "intent-confirm-order");
        q.hop().noteEarlierUse(use);
        HoldOutcome o = holds.hold(q);
        assertThat(o.holdId()).as(o.result().name()).isNotNull();
        assertThat(store.verify(o.holdId()).hold().envelope().earlier()).isEqualTo(use);
        return o.holdId();
    }

    private UUID earlierHold(String symbol, EarlierUse use) {
        return earlierHold(symbol, use, IntentFacts.CHANGE_NOT_CONFIRMED, IntentFacts.EARLIER_VALUE);
    }

    private ApprovalService.Reply pick(UUID id, String picked) {
        return service.approve(person, id.toString(), null, List.of(), null, picked, Instant.now());
    }

    private void refusedAndWaiting(ApprovalService.Reply r, int status, String error, UUID id) {
        assertThat(r.status()).as(error).isEqualTo(status);
        assertThat(r.body()).containsEntry("error", error).containsEntry("stillWaiting", true);
        assertThat(status(id)).as(error).isEqualTo(HoldStatus.PENDING);
        verify(orchestrator, never()).runApproved(any(), any(), any());
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> part(Map<String, Object> m, String key) {
        return (Map<String, Object>) m.get(key);
    }

    @Test
    @DisplayName("Build order step 113: a card with one thing the person could mean restates it and asks nothing: it "
            + "runs on Approve, and a stray pick changes nothing")
    void earlierOnlyRestated() {
        cardWords("advisor", TENANT);
        orderRequestWithEarlier("TSLA");
        UUID id = earlierHold("TSLA", new EarlierUse(List.of(new EarlierUse.Used(0, null)), null));
        Map<String, Object> card = onlyCard();
        assertThat(card).doesNotContainKey("pick").containsEntry("canRun", true)
                .containsEntry("values", Map.of("symbol", "TSLA", "side", "BUY", "quantity", 10));
        assertThat((List<?>) card.get("warnings")).singleElement().isEqualTo("You named TSLA in an earlier message, "
                + "not in this one. Check this is the company you mean.");
        runs(ApprovedRun.Outcome.DONE, ok());
        assertThat(pick(id, "AAPL").status()).isEqualTo(200);
        assertThat(status(id)).isEqualTo(HoldStatus.DONE);
        assertThat(answerRecords()).singleElement().satisfies(m -> assertThat(m).doesNotContainKey("pick"));
    }

    /** The payloads of the answers recorded in line. */
    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> answerRecords() {
        ArgumentCaptor<Map<String, Object>> payload = ArgumentCaptor.forClass(Map.class);
        verify(audit, atLeastOnce()).recordIntentApprovalNow(any(), eq(AuditEventType.INTENT_HOLD_ANSWERED), any(),
                any(), any(), any(), any(), any(), any(), any(), payload.capture(), any(), any(), any());
        return payload.getAllValues();
    }

    @Test
    @DisplayName("Build order step 113: a card that asks which one is meant is blind: whichever the step uses, it reads "
            + "the same, apart from the part the page shows after the pick")
    void pickIsBlind() throws Exception {
        cardWords("advisor", TENANT);
        orderRequestWithEarlier("TSLA", "AAPL", "MSFT");
        List<String> blind = new ArrayList<>();
        for (int held : new int[]{0, 1, 2}) {
            rows.clear();
            String symbol = List.of("TSLA", "AAPL", "MSFT").get(held);
            earlierHold(symbol, asks(held, 0, 1, 2));
            Map<String, Object> card = new LinkedHashMap<>(onlyCard());
            Map<String, Object> pick = new LinkedHashMap<>(part(card, "pick"));
            assertThat(card).containsEntry("values", null).containsEntry("roles", null).containsEntry("canRun", true)
                    .containsEntry("note", null).containsEntry("answers", List.of("approve", "reject"));
            assertThat((List<?>) card.get("warnings")).isEmpty();
            assertThat(pick).containsEntry("question", "Which company do you mean?").containsEntry("held", symbol);
            Map<String, Object> then = part(pick, "then");
            assertThat(then).containsEntry("values", Map.of("symbol", symbol, "side", "BUY", "quantity", 10))
                    .containsEntry("warnings", List.of("You named " + symbol + " in an earlier message, not in this "
                            + "one. Check this is the company you mean."));
            assertThat(part(then, "roles")).containsEntry("targets", List.of(symbol)).containsEntry("quantity", "10");
            pick.remove("held");
            pick.remove("then");
            card.put("pick", pick);
            for (String own : List.of("id", "ref", "heldAt", "expiresAt")) {
                card.remove(own);
            }
            blind.add(new ObjectMapper().writeValueAsString(card));
        }
        assertThat(blind).hasSize(3).containsOnly(blind.get(0));
        assertThat(blind.get(0)).contains("TSLA").contains("AAPL").contains("MSFT");
    }

    @Test
    @DisplayName("Build order step 113: nothing runs until the person picks one the card lists; with the one the step "
            + "uses it runs once, and the record says so without the value")
    void pickTheHeldOne() {
        orderRequestWithEarlier("TSLA", "AAPL", "MSFT");
        UUID id = earlierHold("AAPL", asks(1, 0, 1));
        runs(ApprovedRun.Outcome.DONE, ok());
        refusedAndWaiting(approve(id), 422, "Pick which company you mean first. Nothing was run.", id);
        refusedAndWaiting(pick(id, "  "), 422, "Pick which company you mean first. Nothing was run.", id);
        for (String notListed : List.of("MSFT", "NVDA", "the second one")) {
            refusedAndWaiting(pick(id, notListed), 422, "That isn't one of the choices on this card. Nothing was run.",
                    id);
        }
        ApprovalService.Reply r = pick(id, "aapl");
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body()).containsEntry("outcome", "done").doesNotContainKey("askAgain");
        assertThat(status(id)).isEqualTo(HoldStatus.DONE);
        verify(orchestrator, times(1)).runApproved(any(), any(), any());
        assertThat(answerRecords()).singleElement().satisfies(m -> {
            assertThat(m).containsEntry("answer", "APPROVE").containsEntry("pick", "HELD");
            assertThat(m.toString()).doesNotContain("AAPL").doesNotContain("TSLA");
        });
    }

    @Test
    @DisplayName("Build order step 113: picking another one closes the card and runs nothing, as saying no does, from "
            + "Approve or Decline; the person is told how to go on, and no record or log carries a value")
    @SuppressWarnings("unchecked")
    void pickAnother() throws Exception {
        orderRequestWithEarlier("TSLA", "AAPL");
        for (boolean byDecline : new boolean[]{false, true}) {
            rows.clear();
            org.mockito.Mockito.clearInvocations(audit);
            UUID id = earlierHold("TSLA", asks(0, 0, 1));
            ApprovalService.Reply r = byDecline ? service.decline(person, id.toString(), "AAPL", Instant.now())
                    : pick(id, "AAPL");
            assertThat(r.status()).isEqualTo(200);
            assertThat(r.body()).containsEntry("outcome", "picked_other").containsEntry("askAgain", "AAPL")
                    .containsEntry("message", "This was for TSLA, so it won't run. Send your request again and name "
                            + "AAPL.").containsEntry("ref", ApprovalService.ref(id));
            assertThat(status(id)).isEqualTo(HoldStatus.REJECTED);
            assertThat(rows.get(id).getStatusReason()).doesNotContain("AAPL").doesNotContain("TSLA");
            verify(orchestrator, never()).runApproved(any(), any(), any());
            assertThat(answerRecords()).singleElement().satisfies(m -> {
                assertThat(m).containsEntry("answer", "REJECT").containsEntry("pick", "OTHER");
                assertThat(m.toString()).doesNotContain("AAPL").doesNotContain("TSLA");
            });
            assertThat(service.status(person, id.toString(), Instant.now()).body()).containsEntry("status", "declined")
                    .containsEntry("askAgain", "AAPL")
                    .containsEntry("message", "You meant a different one, so it didn't run.");
            List<Map<String, Object>> recent = (List<Map<String, Object>>) service.list(person, Instant.now()).body()
                    .get("recent");
            assertThat(recent).singleElement().satisfies(m -> {
                assertThat(m).containsEntry("label", "Not the one you meant").containsEntry("status", "declined");
                assertThat(new ObjectMapper().writeValueAsString(m)).doesNotContain("AAPL").doesNotContain("TSLA");
            });
            ApprovalService.Reply late = pick(id, "TSLA");
            assertThat(late.status()).isEqualTo(409);
            assertThat(late.body()).containsEntry("error", "This was already declined.");
        }
        assertThat(logs.list).noneMatch(e -> e.getFormattedMessage().contains("AAPL")
                || e.getFormattedMessage().contains("TSLA"));
    }

    @Test
    @DisplayName("Build order step 113: Decline always works: with the step's own value, one the card doesn't list or "
            + "none, it is a plain no")
    void declineWithAnyPick() {
        orderRequestWithEarlier("TSLA", "AAPL", "MSFT");
        for (String picked : new String[]{null, "", "TSLA", "MSFT", "something else"}) {
            rows.clear();
            UUID id = earlierHold("TSLA", asks(0, 0, 1));
            ApprovalService.Reply r = service.decline(person, id.toString(), picked, Instant.now());
            assertThat(r.body()).as(String.valueOf(picked)).containsEntry("outcome", "declined")
                    .containsEntry("message", "Declined. It won't run.").doesNotContainKey("askAgain");
            assertThat(status(id)).isEqualTo(HoldStatus.REJECTED);
            assertThat(service.status(person, id.toString(), Instant.now()).body())
                    .containsEntry("message", "You declined it. It won't run.").doesNotContainKey("askAgain");
        }
        UUID plain = quoteHold();
        assertThat(service.decline(person, plain.toString(), "TSLA", Instant.now()).body())
                .as("a card that asks nothing").containsEntry("outcome", "declined");
    }

    @Test
    @DisplayName("Build order step 113: the pick comes before anything typed again: another one closes the card without "
            + "it, the step's own still has to be typed")
    void pickThenTypeAgain() {
        cardWords("advisor", TENANT);
        orderRequestWithEarlier("TSLA", "AAPL");
        state.markOutsideContentRead("alphavantage_NEWS_SENTIMENT");
        UUID id = earlierHold("TSLA", asks(0, 0, 1));
        Map<String, Object> card = onlyCard();
        assertThat(card).containsEntry("retype", Map.of("field", "quantity", "what", "quantity", "because", "outside"));
        assertThat((String) card.get("outside")).contains("outside content");
        runs(ApprovedRun.Outcome.DONE, ok());
        refusedAndWaiting(service.approve(person, id.toString(), "10", Instant.now()), 422,
                "Pick which company you mean first. Nothing was run.", id);
        refusedAndWaiting(pick(id, "TSLA"), 422, "Type the quantity to confirm this action.", id);
        assertThat(service.approve(person, id.toString(), "10", List.of(), null, "TSLA", Instant.now()).status())
                .isEqualTo(200);
        UUID second = earlierHold("AAPL", asks(1, 0, 1));
        assertThat(pick(second, "TSLA").body()).containsEntry("outcome", "picked_other");
    }

    @Test
    @DisplayName("Build order step 113: a step whose earlier values can't be read (the request was changed, or its list is "
            + "shorter than the hold says) can't be approved from its card, which says why; it can be declined")
    void earlierUnreadable() {
        cardWords("advisor", TENANT);
        String why = "What this action uses from your earlier messages can't be read right now, so it can't be run from "
                + "here. You can decline it.";
        orderRequestWithEarlier("TSLA");
        UUID asked = earlierHold("TSLA", asks(0, 0, 1));
        Map<String, Object> card = onlyCard();
        assertThat(card).containsEntry("canRun", false).containsEntry("note", why).containsEntry("pick", null)
                .containsEntry("values", null).containsEntry("roles", null);
        refusedAndWaiting(pick(asked, "TSLA"), 409, why, asked);
        assertThat(service.decline(person, asked.toString(), "AAPL", Instant.now()).body())
                .containsEntry("outcome", "declined");

        rows.clear();
        UUID said = earlierHold("TSLA", new EarlierUse(List.of(new EarlierUse.Used(4, null)), null));
        assertThat(onlyCard()).containsEntry("canRun", false).containsEntry("note", why);
        refusedAndWaiting(approve(said), 409, why, said);

        taskIs(TaskCheck.Result.EDITED);
        assertThat(onlyCard()).containsEntry("canRun", false).containsEntry("note", why)
                .containsEntry("request", null);
        taskIs(TaskCheck.Result.VALID);
        rows.clear();
        service.setCardWords(null, null, null);
        UUID fine = earlierHold("TSLA", new EarlierUse(List.of(new EarlierUse.Used(0, null)), null));
        assertThat(onlyCard()).as("the request is read for this alone").containsEntry("canRun", true);
        runs(ApprovedRun.Outcome.DONE, ok());
        assertThat(approve(fine).status()).isEqualTo(200);
    }

    /** A request that names no company the app knows, with the names the person typed that no alias matched. */
    private void readRequestWithUnmatched(String words, String... names) {
        List<TaskSlot> kept = new ArrayList<>();
        for (String n : names) {
            int at = words.indexOf(n);
            kept.add(new TaskSlot(n, at, at + n.length()));
        }
        envelope = new TaskEnvelope(1, taskId.toString(), TENANT, new TaskEnvelope.Owner(SUB, IDP, "agent-console",
                EMAIL), "turn-1", words, TaskFixtures.spec(TaskMode.READ, true, List.of(), null, null, false, null,
                new CaptureInfo(CaptureMethod.MODEL, null, "m", "h", "p", "v")).withUnmatched(kept), envelope.iat(),
                envelope.exp());
        taskIs(TaskCheck.Result.VALID);
    }

    @Test
    @DisplayName("Build order step 78: the Add card says first, in the door's words, which names the person typed that "
            + "the app doesn't know, each once; worded for one name and for several")
    void unmatchedNamesOnTheAddCard() {
        cardWords("advisor", TENANT);
        readRequestWithUnmatched("What's Cerebras trading at?", "Cerebras");
        addHold(BATCH, new HashMap<>(Map.of("symbols", "NVDA,AMD")), BATCH_SCHEMA, "NVDA", "AMD");
        Map<String, Object> card = listed().stream().filter(c -> "add".equals(c.get("kind"))).findFirst()
                .orElseThrow();
        assertThat((List<?>) card.get("warnings")).first().isEqualTo("You named Cerebras, which isn't a company this "
                + "app knows, so your request doesn't include it. Check this is the company you mean.");

        List<String> warned = new ArrayList<>(List.of("other"));
        readRequestWithUnmatched("news on Cerebras, Groq and Cerebras", "Cerebras", "Groq");
        ApprovalService.unmatchedWarning(envelope, Wording.NEUTRAL, warned);
        assertThat(warned).containsExactly("You named Cerebras and Groq, which aren't names this app knows, so your "
                + "request doesn't include them. Check that what is added is what you mean.", "other");
        List<String> none = new ArrayList<>();
        orderRequest();
        ApprovalService.unmatchedWarning(envelope, Wording.NEUTRAL, none);
        ApprovalService.unmatchedWarning(null, Wording.NEUTRAL, none);
        assertThat(none).isEmpty();
    }

    @Test
    @DisplayName("Build order step 78: only the Add card says it; a card for an action has no such line")
    void unmatchedNamesOnlyOnTheAddCard() {
        cardWords("advisor", TENANT);
        readRequestWithUnmatched("What's Cerebras trading at?", "Cerebras");
        quoteHold("H");
        assertThat(listed()).allSatisfy(c -> assertThat(String.valueOf(c.get("warnings"))).doesNotContain("Cerebras"));
    }

    // ── Run outcomes ───────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("a refused re-check leaves the action waiting (409, or 503 to try again when the service is down)")
    void reCheckRefused() {
        UUID id = quoteHold();
        doReturn(ApprovedRun.notRun("RULES_DENY", "The rules no longer allow this action.", false, "c", "t")).when(orchestrator).runApproved(any(), any(), any());
        ApprovalService.Reply r = approve(id);
        assertThat(r.status()).isEqualTo(409);
        assertThat(r.body()).containsEntry("stillWaiting", true)
                .containsEntry("error", "The rules no longer allow this action.");
        assertThat(status(id)).isEqualTo(HoldStatus.PENDING);

        doReturn(ApprovedRun.notRun("SERVER_DOWN", "down", true, "c", "t")).when(orchestrator).runApproved(any(), any(), any());
        ApprovalService.Reply down = approve(id);
        assertThat(down.status()).isEqualTo(503);
        assertThat(down.retryAfter()).isEqualTo(5);
        assertThat(down.body()).containsEntry("tryAgain", true).containsEntry("stillWaiting", true);
        assertThat(status(id)).isEqualTo(HoldStatus.PENDING);

        doThrow(new IllegalStateException("before the claim")).when(orchestrator).runApproved(any(), any(), any());
        assertThat(approve(id).body()).containsEntry("stillWaiting", true);
        assertThat(status(id)).isEqualTo(HoldStatus.PENDING);
    }

    // ── Build order step 56: an answer counts only once it's on record ─────────────────────────────────────

    /** A transaction over the in-memory cards: a card's change is undone when its work throws, as the database does. */
    private TransactionOperations undoneOnFailure() {
        return new TransactionOperations() {
            @Override
            public <T> T execute(TransactionCallback<T> action) {
                Map<UUID, Object[]> before = new HashMap<>();
                rows.forEach((id, e) -> before.put(id, new Object[]{e.getStatus(), e.getStatusReason(),
                        e.getStatusChangedAt()}));
                try {
                    return action.doInTransaction(new SimpleTransactionStatus());
                } catch (RuntimeException ex) {
                    before.forEach((id, v) -> {
                        IntentHoldEntity e = rows.get(id);
                        e.setStatus((String) v[0]);
                        e.setStatusReason((String) v[1]);
                        e.setStatusChangedAt((LocalDateTime) v[2]);
                    });
                    throw ex;
                }
            }
        };
    }

    private void answersLost() {
        holds.setAnswerTransactions(undoneOnFailure());
        doThrow(new RecordNotSavedException("lost", new IllegalStateException("database down"))).when(audit)
                .recordIntentApprovalNow(any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any(),
                        any(), any(), any());
    }

    @Test
    @DisplayName("approve whose answer can't be recorded: not used, nothing runs, the action still waits, and the "
            + "person is told to try again in a moment")
    void approveNotRecorded() {
        UUID id = quoteHold();
        runs(ApprovedRun.Outcome.DONE, ok());
        answersLost();

        ApprovalService.Reply r = approve(id);
        assertThat(r.status()).isEqualTo(503);
        assertThat(r.retryAfter()).isEqualTo(5);
        assertThat(r.body()).containsEntry("tryAgain", true).containsEntry("stillWaiting", true)
                .containsEntry("error", ApprovalService.ANSWER_NOT_RECORDED);
        assertThat(ApprovalService.ANSWER_NOT_RECORDED).doesNotContain("\u2014");
        assertThat(status(id)).isEqualTo(HoldStatus.PENDING);
        assertThat(r.body()).doesNotContainKey("result");
        @SuppressWarnings("unchecked")
        ArgumentCaptor<Map<String, Object>> payload = ArgumentCaptor.forClass(Map.class);
        verify(audit).auditIntentApproval(eq(AuditEventType.INTENT_HOLD_ANSWER_REFUSED), eq(AuditStatus.DENIED),
                eq(TENANT), any(), any(), eq("amit"), eq(SUB), any(), any(), payload.capture(), any(),
                any(LocalDateTime.class), any());
        assertThat(payload.getValue()).containsEntry("why", "NOT_RECORDED");
        assertThat(logs.list).noneMatch(e -> e.getFormattedMessage().contains("database down"));

        // Once records can be saved again, the same answer runs it, once.
        org.mockito.Mockito.reset(audit);
        assertThat(approve(id).status()).isEqualTo(200);
        assertThat(status(id)).isEqualTo(HoldStatus.DONE);
    }

    @Test
    @DisplayName("an approved action whose decision can't be recorded: not run, still waiting, try again (503)")
    void approvedRunNotRecorded() {
        UUID id = quoteHold();
        doReturn(ApprovedRun.notRun("RECORD_NOT_SAVED", "The gateway couldn't save its record of this action.", true,
                "c", "t")).when(orchestrator).runApproved(any(), any(), any());
        ApprovalService.Reply r = approve(id);
        assertThat(r.status()).isEqualTo(503);
        assertThat(r.body()).containsEntry("tryAgain", true).containsEntry("stillWaiting", true);
        assertThat(status(id)).isEqualTo(HoldStatus.PENDING);
    }

    @Test
    @DisplayName("continue whose answer can't be recorded: not used, no more steps allowed, the question still waits")
    void continueNotRecorded() {
        UUID q = question();
        answersLost();
        ApprovalService.Reply r = service.continueRequest(person, q.toString(), null, Instant.now());
        assertThat(r.status()).isEqualTo(503);
        assertThat(r.body()).containsEntry("error", ApprovalService.ANSWER_NOT_RECORDED);
        assertThat(status(q)).isEqualTo(HoldStatus.PENDING);
        assertThat(state.allowanceGrants()).isZero();
        assertThat(state.budgetQuestionPending()).isTrue();
    }

    @Test
    @DisplayName("decline and stop count even when their record can't be saved: a stop never waits on a record")
    void declineAndStopCountAnyway() {
        UUID call = quoteHold();
        answersLost();
        ApprovalService.Reply declined = service.decline(person, call.toString(), Instant.now());
        assertThat(declined.status()).isEqualTo(200);
        assertThat(status(call)).isEqualTo(HoldStatus.REJECTED);
        verify(audit).recordIntentApprovalNow(eq(AuditGapTracker.Reason.SAVE_FAILED),
                eq(AuditEventType.INTENT_HOLD_ANSWERED), any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), any(), any());

        UUID q = question();
        when(tasks.stop(eq(taskId), any(), any())).thenReturn(true);
        ApprovalService.Reply stopped = service.stop(person, q.toString(), Instant.now());
        assertThat(stopped.status()).isEqualTo(200);
        assertThat(status(q)).isEqualTo(HoldStatus.CANCELLED);
        assertThat(state.isStopped()).isTrue();
    }

    @Test
    @DisplayName("once claimed, the hold is always finished: the tool's own error is FAILED (its text goes to the person), "
            + "no clear answer is OUTCOME_UNKNOWN, a failure after sending is unknown and before sending FAILED")
    void claimedRunsAlwaysFinish() {
        UUID failed = quoteHold();
        runs(ApprovedRun.Outcome.FAILED, CapabilityResult.error("the tool said no"));
        ApprovalService.Reply f = approve(failed);
        assertThat(f.body()).containsEntry("outcome", "failed");
        assertThat(f.body().get("result")).isEqualTo(Map.of("text", "the tool said no", "truncated", false));
        assertThat(status(failed)).isEqualTo(HoldStatus.FAILED);

        UUID unknown = hold(QUOTE, Map.of("symbol", "U"), QUOTE_SCHEMA, facts("READ"), chain("advisor", true), false,
                AGENT_ID, "admin-quotes");
        runs(ApprovedRun.Outcome.OUTCOME_UNKNOWN, null);
        assertThat(approve(unknown).body()).containsEntry("outcome", "unknown").containsEntry("result", null);
        assertThat(status(unknown)).isEqualTo(HoldStatus.OUTCOME_UNKNOWN);

        for (boolean dispatched : new boolean[]{true, false}) {
            UUID id = hold(QUOTE, Map.of("symbol", "T" + dispatched), QUOTE_SCHEMA, facts("READ"),
                    chain("advisor", true), false, AGENT_ID, "admin-quotes");
            doAnswer(inv -> {
                ((BooleanSupplier) inv.getArgument(2)).getAsBoolean();
                if (dispatched) {
                    ((Hop) inv.getArgument(1)).markDispatched();
                }
                throw new IllegalStateException("after the claim");
            }).when(orchestrator).runApproved(any(), any(), any());
            ApprovalService.Reply r = approve(id);
            assertThat(r.status()).isEqualTo(200);
            assertThat(r.body()).containsEntry("outcome", dispatched ? "unknown" : "failed");
            assertThat(status(id)).isEqualTo(dispatched ? HoldStatus.OUTCOME_UNKNOWN : HoldStatus.FAILED);
        }
    }

    @Test
    @DisplayName("a long result is cut at 64 KiB for the person")
    void longResult() {
        UUID id = quoteHold();
        String big = "x".repeat(ApprovalService.MAX_RESULT_CHARS + 10);
        runs(ApprovedRun.Outcome.DONE, CapabilityResult.ok(null, "s", big, 1, "TEXT"));
        @SuppressWarnings("unchecked")
        Map<String, Object> result = (Map<String, Object>) approve(id).body().get("result");
        assertThat((String) result.get("text")).hasSize(ApprovalService.MAX_RESULT_CHARS);
        assertThat(result.get("truncated")).isEqualTo(true);
    }

    @Test
    @DisplayName("an answer that loses to another answer says where the hold is now, and runs nothing")
    void lostClaim() {
        UUID id = quoteHold();
        doAnswer(inv -> {
            assertThat(service.decline(person, id.toString(), Instant.now()).status()).isEqualTo(200);
            return ((BooleanSupplier) inv.getArgument(2)).getAsBoolean()
                    ? null : ApprovedRun.notClaimed("c", "t");
        }).when(orchestrator).runApproved(any(), any(), any());
        ApprovalService.Reply r = approve(id);
        assertThat(r.status()).isEqualTo(409);
        assertThat(r.body()).containsEntry("error", "This was already declined.");
        assertThat(status(id)).isEqualTo(HoldStatus.REJECTED);
    }

    // ── Decline ────────────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("decline: REJECTED, it never runs, a later approve is refused, and the agent's retry is told it was "
            + "declined")
    void decline() {
        UUID id = quoteHold();
        ApprovalService.Reply r = service.decline(person, id.toString(), Instant.now());
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body()).containsEntry("outcome", "declined").containsEntry("message", ApprovalService.DECLINED);
        assertThat(status(id)).isEqualTo(HoldStatus.REJECTED);
        assertThat(approve(id).body()).containsEntry("error", "This was already declined.");

        Hop retry = hop(CapabilityType.TOOL, QUOTE, Map.of("symbol", SECRET_VALUE));
        Optional<HoldOutcome> prior = holds.priorHold(new HoldRequest(retry, chain("advisor", true), TENANT, "MCP",
                AGENT_ID, "session-1", "corr-2", "advisor", PolicyEvaluationRequest.builder()
                .customAttributes(facts("READ")).build(), PolicyEvaluationResult.allow(Set.of("permit"), 1L), 4, false,
                QUOTE_SCHEMA));
        assertThat(prior).hasValueSatisfying(o -> assertThat(o.result()).isEqualTo(HoldOutcome.Result.DECLINED));
        verify(orchestrator, never()).runApproved(any(), any(), any());
    }

    // ── Continue and Stop ──────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("continue on a question with no call: DONE, one more allowance, the question closed; an ended request "
            + "can't be continued")
    void continueWithoutCall() {
        UUID q = question();
        assertThat(state.budgetQuestionPending()).isTrue();
        ApprovalService.Reply r = service.continueRequest(person, q.toString(), null, Instant.now());
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body()).containsEntry("outcome", "continued").containsEntry("ran", null)
                .containsEntry("message", "Continued: more lookups are allowed for this request.")
                .containsEntry("message", ApprovalService.continued(FinanceWording.get()));
        assertThat(ApprovalService.continued(com.ws.wsAgenticSecurityGateway.intent.wording.Wording.NEUTRAL))
                .as("a door without the finance wording").isEqualTo("Continued: more steps are allowed for this request.");
        assertThat(status(q)).isEqualTo(HoldStatus.DONE);
        assertThat(state.allowanceGrants()).isEqualTo(1);
        assertThat(state.budgetQuestionPending()).isFalse();
        verify(tasks).check(eq(taskId), eq(S256), eq(SUB), eq(IDP), eq(TENANT), any(), eq(false));

        UUID q2 = question();
        taskIs(TaskCheck.Result.EXPIRED);
        assertThat(service.continueRequest(person, q2.toString(), null, Instant.now()).status()).isEqualTo(410);
        assertThat(status(q2)).isEqualTo(HoldStatus.PENDING);
        assertThat(state.allowanceGrants()).isEqualTo(1);
    }

    @Test
    @DisplayName("step 71: a question asked while finishing the answer can still be continued after the request's own "
            + "time while a result the person approved is kept for it, and not once that time is over")
    void continueWhileFinishing() {
        com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore results =
                mock(com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore.class);
        service.setResultStore(results);
        Instant until = Instant.now().plusSeconds(90);
        when(results.window(eq(taskId), eq(TENANT), any())).thenReturn(Optional.of(
                new com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore.Window(until, 1, 1,
                        Map.of())));
        StoredTask task = new StoredTask(taskId, envelope, "ACTIVE", "trace");
        when(tasks.check(eq(taskId), eq(S256), eq(SUB), eq(IDP), eq(TENANT), any(), eq(false), eq(until)))
                .thenReturn(new TaskCheck(TaskCheck.Result.VALID, task));
        UUID q = question();
        taskIs(TaskCheck.Result.EXPIRED);

        ApprovalService.Reply r = service.continueRequest(person, q.toString(), null, Instant.now());
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body()).containsEntry("outcome", "continued");
        assertThat(status(q)).isEqualTo(HoldStatus.DONE);

        UUID q2 = question();
        taskIs(TaskCheck.Result.EXPIRED);
        when(results.window(eq(taskId), eq(TENANT), any())).thenReturn(Optional.empty());
        assertThat(service.continueRequest(person, q2.toString(), null, Instant.now()).status()).isEqualTo(410);
        assertThat(status(q2)).isEqualTo(HoldStatus.PENDING);

        when(results.window(eq(taskId), eq(TENANT), any())).thenThrow(new IllegalStateException("down"));
        assertThat(service.continueRequest(person, q2.toString(), null, Instant.now()).status())
                .as("kept results that can't be read allow nothing more").isEqualTo(410);
    }

    @Test
    @DisplayName("continue on a question carrying a call: the allowance is granted at the claim, before anything is "
            + "sent, and the call runs once")
    void continueWithCall() {
        UUID q = questionWithCall(false);
        AtomicInteger grantsAtSend = new AtomicInteger(-1);
        doAnswer(inv -> {
            assertThat(((BooleanSupplier) inv.getArgument(2)).getAsBoolean()).isTrue();
            grantsAtSend.set(state.allowanceGrants());
            ((Hop) inv.getArgument(1)).markDispatched();
            return new ApprovedRun(ApprovedRun.Outcome.DONE, "DONE", "Done. It ran once.", false, ok(), "c", "t");
        }).when(orchestrator).runApproved(any(), any(), any());
        ApprovalService.Reply r = service.continueRequest(person, q.toString(), null, Instant.now());
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body()).containsEntry("outcome", "continued").containsEntry("ran", "done")
                .containsEntry("message", "Continued: more lookups are allowed for this request. Done. It ran once.");
        assertThat(grantsAtSend.get()).isEqualTo(1);
        assertThat(state.budgetQuestionPending()).isFalse();
        assertThat(status(q)).isEqualTo(HoldStatus.DONE);
    }

    @Test
    @DisplayName("continue when the waiting call can't run (here, or any more): the question is still answered, the call "
            + "isn't sent and is recorded as not run; a step on the agent's own sign-in left no call to run (build "
            + "order step 91)")
    void continueWhenTheCallCantRun() {
        UUID own = questionWithCall(true);
        ApprovalService.Reply r = service.continueRequest(person, own.toString(), null, Instant.now());
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body()).containsEntry("ran", null)
                .containsEntry("message", "Continued: more lookups are allowed for this request.");
        assertThat(state.allowanceGrants()).isEqualTo(1);
        verify(orchestrator, never()).runApproved(any(), any(), any());

        newTaskState();
        UUID gone = hold(QUOTE, new HashMap<>(Map.of("symbol", SECRET_VALUE)), QUOTE_SCHEMA,
                facts("READ", IntentFacts.BUDGET_REACHED), chain("advisor", true), false, null, IntentRules.CALL_BUDGET);
        ApprovalService.Reply r0 = service.continueRequest(person, gone.toString(), null, Instant.now());
        assertThat(r0.body()).containsEntry("ran", "not_run");
        assertThat((String) r0.body().get("message")).startsWith("Continued: more lookups are allowed for this "
                + "request, but the waiting lookup wasn't run.");
        assertThat(status(gone)).isEqualTo(HoldStatus.FAILED);
        assertThat(state.allowanceGrants()).isEqualTo(1);
        verify(orchestrator, never()).runApproved(any(), any(), any());

        newTaskState();
        UUID refused = questionWithCall(false);
        doReturn(ApprovedRun.notRun("RULES_DENY", "The rules no longer allow this action.", false, "c", "t")).when(orchestrator).runApproved(any(), any(), any());
        ApprovalService.Reply r2 = service.continueRequest(person, refused.toString(), null, Instant.now());
        assertThat(r2.body()).containsEntry("ran", "not_run");
        assertThat(status(refused)).isEqualTo(HoldStatus.FAILED);
        assertThat(state.allowanceGrants()).isEqualTo(1);

        UUID down = questionWithCall2();
        doReturn(ApprovedRun.notRun("SERVER_DOWN", "down", true, "c", "t")).when(orchestrator).runApproved(any(), any(), any());
        assertThat(service.continueRequest(person, down.toString(), null, Instant.now()).status()).isEqualTo(503);
        assertThat(status(down)).isEqualTo(HoldStatus.PENDING);
    }

    /** A second question with a call, in a fresh task (one question per task). */
    private UUID questionWithCall2() {
        newTaskState();
        return questionWithCall(false);
    }

    private void newTaskState() {
        taskId = UUID.randomUUID();
        long exp = Instant.now().getEpochSecond() + 900;
        state = registry.register(taskId, Instant.ofEpochSecond(exp));
        envelope = new TaskEnvelope(1, taskId.toString(), TENANT, new TaskEnvelope.Owner(SUB, IDP, "agent-console",
                EMAIL), "turn", "w", envelope.task(), exp - 900, exp);
        taskIs(TaskCheck.Result.VALID);
    }

    @Test
    @DisplayName("stop: the request is stopped and every waiting action in it withdrawn; repeating it is fine")
    void stop() {
        UUID call = quoteHold();
        UUID q = question();
        when(tasks.stop(eq(taskId), any(), any())).thenReturn(true, false);
        ApprovalService.Reply r = service.stop(person, q.toString(), Instant.now());
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body()).containsEntry("outcome", "stopped").containsEntry("message", ApprovalService.STOPPED_NOW);
        assertThat(status(q)).isEqualTo(HoldStatus.CANCELLED);
        assertThat(status(call)).isEqualTo(HoldStatus.CANCELLED);
        assertThat(state.isStopped()).isTrue();
        verify(tasks).stop(eq(taskId), eq("stopped by the person"), any());

        assertThat(service.stop(person, q.toString(), Instant.now()).status()).isEqualTo(200);
        assertThat(approve(call).status()).isEqualTo(409);
    }

    @Test
    @DisplayName("M1 D33: a store failure keeps the in-memory stop (set first), still withdraws every waiting action, "
            + "records the stop once, and answers the not-saved 503; pressing Stop again saves it without a second "
            + "record")
    void stopStoreFailureKeepsTheStop() {
        UUID call = quoteHold();
        UUID q = question();
        java.util.List<Boolean> stoppedInMemoryWhenStored = new java.util.ArrayList<>();
        when(tasks.stop(eq(taskId), any(), any())).thenAnswer(inv -> {
            stoppedInMemoryWhenStored.add(state.isStopped());
            throw new IllegalStateException("database down");
        });

        ApprovalService.Reply r = service.stop(person, q.toString(), Instant.now());

        assertThat(r.status()).isEqualTo(503);
        assertThat(r.body()).containsEntry("error", "Stopped for now, but it couldn't be saved. Press Stop again.")
                .containsEntry("tryAgain", true);
        assertThat(stoppedInMemoryWhenStored).as("the in-memory stop comes first").containsExactly(true);
        assertThat(state.isStopped()).isTrue();
        assertThat(state.stopCode()).isEqualTo(TaskStore.STOP_PERSON);
        assertThat(status(q)).isEqualTo(HoldStatus.CANCELLED);
        assertThat(status(call)).isEqualTo(HoldStatus.CANCELLED);
        verify(audit).auditIntentTaskStopped(eq(TENANT), eq(taskId), eq(TaskStore.STOP_PERSON), org.mockito.ArgumentMatchers.isNull(), any(), any());

        // Pressed again: the store works now and is written, the reply is the normal one, and nothing is recorded twice.
        org.mockito.Mockito.reset(tasks);
        taskIs(TaskCheck.Result.VALID);
        when(tasks.stop(eq(taskId), any(), any())).thenReturn(true);
        ApprovalService.Reply again = service.stop(person, q.toString(), Instant.now());
        assertThat(again.status()).isEqualTo(200);
        assertThat(again.body()).containsEntry("message", ApprovalService.STOPPED_NOW);
        verify(tasks).stop(eq(taskId), eq(TaskStore.STOP_PERSON), any());
        verify(audit, org.mockito.Mockito.times(1)).auditIntentTaskStopped(any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("M1: a request the store already shows stopped answers the normal 200 even when the store can't be "
            + "written, and records nothing more")
    void stopOfAStoppedRequestWithStoreFailure() {
        UUID q = question();
        taskIs(TaskCheck.Result.STOPPED);
        when(tasks.stop(eq(taskId), any(), any())).thenThrow(new IllegalStateException("database down"));
        ApprovalService.Reply r = service.stop(person, q.toString(), Instant.now());
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body()).containsEntry("outcome", "stopped");
        verify(audit, never()).auditIntentTaskStopped(any(), any(), any(), any(), any(), any());
    }

    /** A state source that puts every tenant in one state. */
    private static com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeSource fixed(
            com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode mode) {
        return new com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeSource() {
            @Override
            public com.ws.wsAgenticSecurityGateway.intent.mode.StepMode modeFor(String tenant) {
                return new com.ws.wsAgenticSecurityGateway.intent.mode.StepMode(tenant, mode, 3L,
                        com.ws.wsAgenticSecurityGateway.intent.mode.StepMode.Source.STORED);
            }

            @Override
            public com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode strictest() {
                return mode;
            }

            @Override
            public com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode startingValue() {
                return mode;
            }
        };
    }

    @Test
    @DisplayName("Stop answers in every state, and says what it means in the card tenant's state: under Off the "
            + "waiting actions are withdrawn but other steps still run (M0b step 5)")
    void stop_inEachState() {
        UUID q = question();
        when(tasks.stop(eq(taskId), any(), any())).thenReturn(true);
        service.setIntentModeSource(fixed(com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode.OFF));
        ApprovalService.Reply off = service.stop(person, q.toString(), Instant.now());
        assertThat(off.status()).isEqualTo(200);
        assertThat(off.body()).containsEntry("outcome", "stopped")
                .containsEntry("message", ApprovalService.STOPPED_CHECKS_OFF);
        assertThat(status(q)).as("withdrawn under Off too").isEqualTo(HoldStatus.CANCELLED);
        assertThat(ApprovalService.STOPPED_CHECKS_OFF).isEqualTo("Stopped. Its waiting actions were withdrawn. Task "
                + "checks are off right now, so other steps the assistant takes for this request still run.");

        service.setIntentModeSource(fixed(com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode.WATCH));
        assertThat(service.stop(person, q.toString(), Instant.now()).body()).as("Watch only checks no later step: "
                + "Off's words").containsEntry("message", ApprovalService.STOPPED_CHECKS_OFF);

        service.setIntentModeSource(fixed(com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode.ON));
        assertThat(service.stop(person, q.toString(), Instant.now()).body())
                .containsEntry("message", ApprovalService.STOPPED_NOW);

        service.setIntentModeSource(new com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeSource() {
            @Override
            public com.ws.wsAgenticSecurityGateway.intent.mode.StepMode modeFor(String tenant) {
                throw new IllegalStateException("no state");
            }

            @Override
            public com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode strictest() {
                throw new IllegalStateException("no state");
            }

            @Override
            public com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode startingValue() {
                return com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode.ON;
            }
        });
        assertThat(service.stop(person, q.toString(), Instant.now()).body()).as("a state that can't be read: On's "
                + "words, the safe reading").containsEntry("message", ApprovalService.STOPPED_NOW);
    }

    @Test
    @DisplayName("the list says whether the person's tenant is On, read on every list, and lists waiting cards in "
            + "every state (a card can outlive a switch to Off)")
    void list_inEachState() {
        UUID call = quoteHold();
        assertThat(service.list(person, Instant.now()).body()).as("no state source: On")
                .containsEntry("intent", "on");

        service.setIntentModeSource(fixed(com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode.OFF));
        ApprovalService.Reply off = service.list(person, Instant.now());
        assertThat(off.body()).containsEntry("intent", "off");
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> cards = (List<Map<String, Object>>) off.body().get("approvals");
        assertThat(cards).extracting(c -> c.get("id")).containsExactly(call.toString());

        service.setIntentModeSource(fixed(com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode.WATCH));
        ApprovalService.Reply watch = service.list(person, Instant.now());
        assertThat(watch.body()).as("Watch only shows the person Off's screens").containsEntry("intent", "off");
        assertThat(watch.body().get("approvals")).isEqualTo(off.body().get("approvals"));

        service.setIntentModeSource(fixed(com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode.ON));
        assertThat(service.list(person, Instant.now()).body()).containsEntry("intent", "on");
    }

    @Test
    @DisplayName("step 73: the list says what a new message does at the person's door, read on every list: the door's "
            + "own choice, and the default (end earlier steps) with no door or when doors can't be read")
    void list_newerMessage() {
        assertThat(service.list(person, Instant.now()).body()).as("no doors known")
                .containsEntry("newerMessage", "end-earlier");
        DoorRegistry doors = mock(DoorRegistry.class);
        when(doors.newerMessageOf(TENANT, "agent-console"))
                .thenReturn(com.ws.wsAgenticSecurityGateway.intent.door.NewerMessage.ONE_AT_A_TIME);
        service.setDoorRegistry(doors);
        ApprovalGuard.Person console = new ApprovalGuard.Person(SUB, IDP, TENANT, "amit",
                Instant.now().minusSeconds(30), "agent-console");
        assertThat(service.list(console, Instant.now()).body()).containsEntry("newerMessage", "one-at-a-time");
        when(doors.newerMessageOf(TENANT, "agent-console"))
                .thenReturn(com.ws.wsAgenticSecurityGateway.intent.door.NewerMessage.END_EARLIER);
        assertThat(service.list(console, Instant.now()).body()).as("a change shows on the next list")
                .containsEntry("newerMessage", "end-earlier");
        when(doors.newerMessageOf(any(), any())).thenThrow(new IllegalStateException("not read yet"));
        assertThat(service.list(console, Instant.now()).body()).containsEntry("newerMessage", "end-earlier");
    }

    @Test
    @DisplayName("doors (step 44): an app answers only the cards of the doors that send their approvals to it; the "
            + "list's state, the stop message and the approved run follow the card's door")
    void doorsAnswerTheirOwnCards() {
        UUID call = quoteHold();
        UUID question = question();
        when(tasks.findInTenant(TENANT, taskId)).thenReturn(Optional.of(new StoredTask(taskId, envelope, "ACTIVE",
                "trace")));
        DoorRegistry doors = mock(DoorRegistry.class);
        when(doors.answers(TENANT, "agent-console", "agent-console")).thenReturn(true);
        when(doors.door(TENANT, "agent-console")).thenReturn(Optional.of(new DoorRegistry.Door(UUID.randomUUID(),
                TENANT, "agent-console", "Agent console", true, "agent-console", DoorSetting.WATCH, true, 2L, null,
                null, null, null, true)));
        service.setDoorRegistry(doors);
        // the tenant is On; the console door has its own Watch only
        service.setIntentModeSource(new com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeSource() {
            @Override
            public com.ws.wsAgenticSecurityGateway.intent.mode.StepMode modeFor(String tenant) {
                return new com.ws.wsAgenticSecurityGateway.intent.mode.StepMode(tenant,
                        com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode.ON, 4L,
                        com.ws.wsAgenticSecurityGateway.intent.mode.StepMode.Source.STORED);
            }

            @Override
            public com.ws.wsAgenticSecurityGateway.intent.mode.StepMode modeFor(String tenant, String door) {
                return "agent-console".equals(door)
                        ? new com.ws.wsAgenticSecurityGateway.intent.mode.StepMode(tenant,
                        com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode.WATCH, 2L,
                        com.ws.wsAgenticSecurityGateway.intent.mode.StepMode.Source.DOOR, door)
                        : modeFor(tenant);
            }

            @Override
            public com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode strictest() {
                return com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode.ON;
            }

            @Override
            public com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode startingValue() {
                return com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode.ON;
            }
        });
        ApprovalGuard.Person console = new ApprovalGuard.Person(SUB, IDP, TENANT, "amit",
                Instant.now().minusSeconds(30), "agent-console");
        ApprovalGuard.Person portal = new ApprovalGuard.Person(SUB, IDP, TENANT, "amit",
                Instant.now().minusSeconds(30), "support-portal");

        ApprovalService.Reply here = service.list(console, Instant.now());
        assertThat(here.body()).as("the console door's own Watch only").containsEntry("intent", "off");
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> cards = (List<Map<String, Object>>) here.body().get("approvals");
        assertThat(cards).extracting(c -> c.get("id")).contains(call.toString());

        ApprovalService.Reply there = service.list(portal, Instant.now());
        assertThat(there.body()).as("the other app's door follows the tenant's On").containsEntry("intent", "on");
        assertThat((List<?>) there.body().get("approvals")).as("another door's cards").isEmpty();
        assertThat(service.status(portal, call.toString(), Instant.now()).status()).isEqualTo(404);
        assertThat(service.approve(portal, call.toString(), null, Instant.now()).status()).isEqualTo(404);
        assertThat(status(call)).isEqualTo(HoldStatus.PENDING);

        when(tasks.stop(eq(taskId), any(), any())).thenReturn(true);
        assertThat(service.stop(console, question.toString(), Instant.now()).body())
                .as("the card's door is in Watch only: Off's words").containsEntry("message",
                        ApprovalService.STOPPED_CHECKS_OFF);
    }

    @Test
    @DisplayName("doors (step 44): the approved run carries the card's door, from its verified task")
    void approvedRunCarriesDoor() {
        UUID id = quoteHold();
        when(tasks.findInTenant(TENANT, taskId)).thenReturn(Optional.of(new StoredTask(taskId, envelope, "ACTIVE",
                "trace")));
        DoorRegistry doors = mock(DoorRegistry.class);
        when(doors.answers(TENANT, "agent-console", "agent-console")).thenReturn(true);
        when(doors.door(TENANT, "agent-console")).thenReturn(Optional.of(new DoorRegistry.Door(UUID.randomUUID(),
                TENANT, "agent-console", "Agent console", true, "agent-console", DoorSetting.FOLLOW, true, 0L, null,
                null, null, null, false)));
        service.setDoorRegistry(doors);
        runs(ApprovedRun.Outcome.DONE, ok());
        assertThat(approve(id).status()).isEqualTo(200);
        ArgumentCaptor<ApprovedCall> call = ArgumentCaptor.forClass(ApprovedCall.class);
        verify(orchestrator).runApproved(call.capture(), any(), any());
        assertThat(call.getValue().door()).isEqualTo("agent-console");
    }

    // ── Reading ────────────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("build order step 20: a card raised by an ask policy shows the admin's reason, marked as theirs")
    void listShowsAdminReason() {
        holds.setAskReasons((tenant, ref) -> "admin-quotes".equals(ref)
                ? java.util.Optional.of("Quotes need your OK while we test the new data feed.") : java.util.Optional.empty());
        UUID call = quoteHold();
        ApprovalService.Reply r = service.list(person, Instant.now());
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> cards = (List<Map<String, Object>>) r.body().get("approvals");
        assertThat(cards).extracting(c -> c.get("id")).containsExactly(call.toString());
        assertThat(cards.get(0)).containsEntry("title", "An approval rule asks you to confirm this action")
                .containsEntry("reason", "Quotes need your OK while we test the new data feed.")
                .containsEntry("reasonBy", "admin")
                .containsEntry("adminReason", null);
    }

    @Test
    @DisplayName("build order step 20: an order card the intent check leads also shows the reason of an ask policy "
            + "that asked with it; an intent rule alone adds none")
    void orderCardAlsoShowsAdminReason() {
        holds.setAskReasons((tenant, ref) -> "admin-orders".equals(ref)
                ? java.util.Optional.of("orders need your OK while we review limits") : java.util.Optional.empty());
        hold(ORDER, new HashMap<>(Map.of("symbol", "TSLA", "side", "BUY", "quantity", 10)), ORDER_SCHEMA,
                facts("WRITE", IntentFacts.CHANGE_NOT_CONFIRMED), chain("advisor", true), false, AGENT_ID,
                "admin-orders", "intent-confirm-order");
        @SuppressWarnings("unchecked")
        Map<String, Object> card = ((List<Map<String, Object>>) service.list(person, Instant.now()).body()
                .get("approvals")).get(0);
        assertThat(card).containsEntry("title", "Confirm this order").containsEntry("reasonBy", null)
                .containsEntry("adminReason", "Orders need your OK while we review limits.");
        assertThat(card.get("reason")).isNotEqualTo("Orders need your OK while we review limits.");

        rows.clear();
        hold(ORDER, new HashMap<>(Map.of("symbol", "TSLA", "side", "BUY", "quantity", 10)), ORDER_SCHEMA,
                facts("WRITE", IntentFacts.CHANGE_NOT_CONFIRMED), chain("advisor", true), false, AGENT_ID,
                "intent-confirm-order");
        @SuppressWarnings("unchecked")
        Map<String, Object> only = ((List<Map<String, Object>>) service.list(person, Instant.now()).body()
                .get("approvals")).get(0);
        assertThat(only).containsEntry("adminReason", null);
    }

    @Test
    @DisplayName("the list shows only this person's waiting actions, in plain words with every exact value, and never "
            + "rule ids or internal names")
    void list() throws Exception {
        UUID call = quoteHold();
        UUID q = question();
        UUID expired = hold(QUOTE, Map.of("symbol", "OLD"), QUOTE_SCHEMA, facts("READ"), chain("advisor", true), false,
                AGENT_ID, "admin-quotes");
        rows.get(expired).setStatus("EXPIRED");

        ApprovalService.Reply r = service.list(person, Instant.now());
        assertThat(r.status()).isEqualTo(200);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> cards = (List<Map<String, Object>>) r.body().get("approvals");
        assertThat(cards).extracting(c -> c.get("id")).containsExactly(call.toString(), q.toString());
        Map<String, Object> card = cards.get(0);
        assertThat(card).containsEntry("kind", "action")
                .containsEntry("title", "An approval rule asks you to confirm this action")
                .containsEntry("reason", "An approval rule asked for this action.")
                .containsEntry("reasonBy", null)
                .containsEntry("values", Map.of("symbol", SECRET_VALUE))
                .containsEntry("retype", null)
                .containsEntry("answers", List.of("approve", "reject"))
                .containsEntry("canRun", true)
                .containsEntry("note", null)
                // Build order step 53: the same label, meaning and who asked as every other screen.
                .containsEntry("label", "Waiting for you")
                .containsEntry("meaning", null)
                .containsEntry("ruleKind", "ACCESS");
        assertThat(cards.get(1)).containsEntry("label", "Waiting for you").containsEntry("ruleKind", "REQUEST");
        assertThat((String) cards.get(1).get("meaning")).startsWith("Continue allows more ")
                .endsWith(" for this request. Stop ends this request.");
        assertThat(card.get("tool")).isEqualTo(Map.of("name", QUOTE, "service", "alphavantage", "action", QUOTE));
        // Engine plan step 16: without the card's word sources (as here), only the recorded effect; the page then
        // words the card from the rest.
        assertThat(card).containsEntry("effect", "READ").containsEntry("roles", null).containsEntry("agent", null)
                .containsEntry("request", null);
        assertThat(cards.get(1)).containsEntry("kind", "continue").containsEntry("values", null)
                .containsEntry("answers", List.of("continue", "stop"));
        @SuppressWarnings("unchecked")
        Map<String, Object> signIn = (Map<String, Object>) r.body().get("signIn");
        assertThat(signIn).containsEntry("maxAgeSeconds", 300L);
        // Engine plan step 14: the console learns from the gateway which answers need the recent sign-in.
        assertThat(signIn).containsEntry("neededFor", List.of("approve"));
        assertThat((Long) signIn.get("signedInSecondsAgo")).isBetween(29L, 31L);

        String json = new ObjectMapper().writeValueAsString(r.body());
        assertThat(json).doesNotContain("admin-quotes").doesNotContain(IntentRules.CALL_BUDGET)
                .doesNotContain("REQUIRE_APPROVAL").doesNotContain("POLICY").doesNotContain("PENDING");

        assertThat((List<?>) service.list(new ApprovalGuard.Person("someone-else", IDP, TENANT, "x", null),
                Instant.now()).body().get("approvals")).isEmpty();
    }

    @Test
    @DisplayName("a card for an action that can't run here says so, and offers Decline")
    void cardCantRun() {
        hold(QUOTE, Map.of("symbol", "A"), QUOTE_SCHEMA, facts("READ"), chain("advisor", true), false, null,
                "admin-quotes");
        @SuppressWarnings("unchecked")
        Map<String, Object> card = ((List<Map<String, Object>>) service.list(person, Instant.now()).body()
                .get("approvals")).get(0);
        assertThat(card).containsEntry("canRun", false).containsEntry("values", Map.of("symbol", "A"));
        assertThat((String) card.get("note")).contains("isn't recorded").endsWith("You can decline it.");
    }

    @Test
    @DisplayName("a flagged order's card asks to re-type its amount and warns about the outside content")
    void cardFlagged() {
        state.markOutsideContentRead("alphavantage_NEWS_SENTIMENT");
        hold(ORDER, new HashMap<>(Map.of("symbol", "TSLA", "side", "BUY", "quantity", 10)), ORDER_SCHEMA,
                facts("WRITE", IntentFacts.CHANGE_NOT_CONFIRMED), chain("advisor", true), false, AGENT_ID,
                "intent-confirm-order");
        @SuppressWarnings("unchecked")
        Map<String, Object> card = ((List<Map<String, Object>>) service.list(person, Instant.now()).body()
                .get("approvals")).get(0);
        assertThat(card).containsEntry("title", "Confirm this order")
                .containsEntry("retype", Map.of("field", "quantity", "what", "quantity", "because", "outside"));
        // Build order step 90: the note is the card's banner, said once, not one of its warnings.
        assertThat((String) card.get("outside")).contains("outside content");
        assertThat((List<?>) card.get("warnings")).noneSatisfy(w -> assertThat((String) w).contains("outside content"));
    }

    @Test
    @DisplayName("Build order step 83: a card asking about inputs nobody has reviewed shows each with the exact value "
            + "this step gives it, in name order, a long one shortened; the label's own checks aren't listed")
    void cardUncoveredInput() {
        hold(QUOTE, new HashMap<>(Map.of("symbol", "TSLA", "region", "US", "filters", Map.of("a", 1), "note",
                        "\uD83D\uDE00".repeat(250))), QUOTE_SCHEMA, facts("READ", IntentFacts.UNCOVERED_INPUT),
                chain("advisor", true), false, AGENT_ID, IntentRules.UNCOVERED_INPUT);
        Map<String, Object> card = onlyCard();
        assertThat(card).containsEntry("title", "This uses an input of the tool nobody has reviewed");
        @SuppressWarnings("unchecked")
        List<String> warned = (List<String>) card.get("warnings");
        assertThat(warned).containsSubsequence(
                "Nobody has said what the input 'filters' is for. This step gives it: {\"a\":1}",
                "Nobody has said what the input 'note' is for. This step gives it: " + "\uD83D\uDE00".repeat(200)
                        + "\u2026",
                "Nobody has said what the input 'region' is for. This step gives it: US");
        assertThat(String.valueOf(card.get("warnings"))).doesNotContain("'symbol'");
        assertThat(ApprovalService.uncoveredWarning("n", 5)).endsWith("This step gives it: 5");
        assertThat(ApprovalService.uncoveredWarning("n", "x".repeat(200))).endsWith(": " + "x".repeat(200));
    }

    @Test
    @DisplayName("a card reads the words of the door its request came through (build order step 52), in every app "
            + "that answers it; a request from a door without wording of its own reads the neutral words")
    @SuppressWarnings("unchecked")
    void cardWordsFollowTheCardsDoor() {
        service.setWording(new WordingRenderer((tenant, door) ->
                "agent-console".equals(door) ? FinanceWording.get() : Wording.NEUTRAL));
        DoorRegistry doors = mock(DoorRegistry.class);
        when(doors.answers(eq(TENANT), any(), any())).thenReturn(true);
        service.setDoorRegistry(doors);
        ApprovalGuard.Person portal = new ApprovalGuard.Person(SUB, IDP, TENANT, "amit",
                Instant.now().minusSeconds(30), "approvals-portal");

        hold(ORDER, new HashMap<>(Map.of("symbol", "TSLA", "side", "BUY", "quantity", 10)), ORDER_SCHEMA,
                facts("WRITE", IntentFacts.CHANGE_NOT_CONFIRMED), chain("advisor", true), false, AGENT_ID,
                "intent-confirm-order");
        when(tasks.findInTenant(TENANT, taskId)).thenReturn(Optional.of(new StoredTask(taskId, envelope, "ACTIVE",
                "trace")));
        for (ApprovalGuard.Person who : List.of(person, portal)) {
            Map<String, Object> card = ((List<Map<String, Object>>) service.list(who, Instant.now()).body()
                    .get("approvals")).get(0);
            assertThat(card).as(String.valueOf(who.client())).containsEntry("title", "Confirm this order");
        }

        rows.clear();
        newTaskState();
        envelope = new TaskEnvelope(1, taskId.toString(), TENANT, new TaskEnvelope.Owner(SUB, IDP, "support-portal",
                EMAIL), "turn", "w", envelope.task(), envelope.iat(), envelope.exp());
        hold(ORDER, new HashMap<>(Map.of("symbol", "TSLA", "side", "BUY", "quantity", 10)), ORDER_SCHEMA,
                facts("WRITE", IntentFacts.CHANGE_NOT_CONFIRMED), chain("advisor", true), false, AGENT_ID,
                "intent-confirm-order");
        when(tasks.findInTenant(TENANT, taskId)).thenReturn(Optional.of(new StoredTask(taskId, envelope, "ACTIVE",
                "trace")));
        for (ApprovalGuard.Person who : List.of(person, portal)) {
            Map<String, Object> card = ((List<Map<String, Object>>) service.list(who, Instant.now()).body()
                    .get("approvals")).get(0);
            assertThat(card).as(String.valueOf(who.client())).containsEntry("title", "Confirm this change");
        }
    }

    // ── What a card says first (engine plan step 16) ───────────────────────────────────────────────────────

    /** The card's word sources on, with the asking assistant registered under this name, in this tenant. */
    private void cardWords(String agentName, String agentTenant) {
        agentRepo = mock(GatewayAgentRepository.class);
        GatewayAgentEntity agent = new GatewayAgentEntity();
        agent.setId(AGENT_ID);
        agent.setAgentName(agentName);
        agent.setWsTenantName(agentTenant);
        when(agentRepo.findById(AGENT_ID)).thenReturn(Optional.of(agent));
        service.setCardWords(view(), labels, agentRepo);
    }

    /** The request is an order: buy 10 MSFT, sent to the person themselves. */
    private void orderRequest() {
        envelope = new TaskEnvelope(1, taskId.toString(), TENANT, new TaskEnvelope.Owner(SUB, IDP, "agent-console",
                EMAIL), "turn-1", "w", TaskFixtures.spec(TaskMode.WRITE, false, List.of(target("MSFT")),
                new TaskSlot("BUY", 0, 3), new TaskSlot("10", 4, 6), false, null,
                new CaptureInfo(CaptureMethod.MODEL, null, "m", "h", "p", "v")), envelope.iat(), envelope.exp());
        taskIs(TaskCheck.Result.VALID);
    }

    @SuppressWarnings("unchecked")
    private List<Map<String, Object>> listed() {
        return (List<Map<String, Object>>) service.list(person, Instant.now()).body().get("approvals");
    }

    private Map<String, Object> onlyCard() {
        List<Map<String, Object>> cards = listed();
        assertThat(cards).hasSize(1);
        return cards.get(0);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> roles(Map<String, Object> card) {
        return (Map<String, Object>) card.get("roles");
    }

    @Test
    @DisplayName("step 16: a card says what will happen from the exact call (not from the request), which assistant "
            + "asked, and the request it belongs to with the time of the person's message; never internal ids")
    @SuppressWarnings("unchecked")
    void cardSaysWhatHappens() throws Exception {
        cardWords("advisor", TENANT);
        orderRequest();
        hold(ORDER, new HashMap<>(Map.of("symbol", "MSFT", "side", "BUY", "quantity", 100)), ORDER_SCHEMA,
                facts("WRITE", IntentFacts.CHANGE_NOT_CONFIRMED), chain("advisor", true), false, AGENT_ID,
                "intent-confirm-order");

        Map<String, Object> card = onlyCard();
        assertThat(card).containsEntry("effect", "WRITE").containsEntry("agent", "advisor")
                .containsEntry("values", Map.of("symbol", "MSFT", "side", "BUY", "quantity", 100));
        assertThat(roles(card)).as("the call's own values: it asks for 100, whatever the request said")
                .containsEntry("targets", List.of("MSFT")).containsEntry("moreTargets", 0)
                .containsEntry("action", "BUY").containsEntry("quantity", "100")
                .containsEntry("recipient", null).containsEntry("toYou", null);
        Map<String, Object> request = (Map<String, Object>) card.get("request");
        assertThat(request).as("the request, as the request box words it, to compare with")
                .containsEntry("kind", "change").containsEntry("named", List.of("MSFT"))
                .containsEntry("direction", "BUY").containsEntry("quantity", "10")
                .containsEntry("line", "An order: buy 10 MSFT")
                .containsEntry("createdAt", Instant.ofEpochSecond(envelope.iat()).toString());
        assertThat(new ObjectMapper().writeValueAsString(card)).doesNotContain(AGENT_ID.toString())
                .doesNotContain("id-advisor").doesNotContain(EMAIL).doesNotContain("intent-confirm-order")
                .doesNotContain(taskId.toString());
    }

    /** The support door, whose pack's refund goes through the refund tool. */
    private void refundsNamed() {
        service.setKinds(ValueKinds.always(TestKinds.support()
                .withChangeTools(Map.of("billing_create_refund", "refund"))));
    }

    @Test
    @DisplayName("A refund's card says what its tool does, by the config pack's word for it, and how much money it "
            + "moves, with its currency; its exact values stay beside them")
    void cardNamesTheChangeAndItsMoney() {
        cardWords("advisor", TENANT);
        refundHold(84, "USD");
        refundsNamed();
        assertThat(roles(onlyCard())).containsEntry("does", "refund").containsEntry("amount", "USD 84.00")
                .containsEntry("targets", List.of("PAY-90314")).containsEntry("action", "requested_by_customer")
                .containsEntry("quantity", "84");
    }

    @Test
    @DisplayName("A card's money is read as it is counted: in the step's own currency, or the door's when it names "
            + "none; a value that isn't one plain number, or whose currency can't be read, is no amount, and the card "
            + "shows it only as it is")
    void cardMoneyInItsOwnCurrency() {
        cardWords("advisor", TENANT);
        List<List<Object>> cases = List.of(List.of("1500", "EUR", "EUR 1500.00", "1500"),
                List.of(" 8,400.50 ", "USD", "USD 8400.50", "8,400.50"),
                List.of(42.5, "", "USD 42.50", "42.5"), List.of(42.5, "the usual", "", "42.5"),
                List.of(42.005, "USD", "", "42.005"), List.of(-42, "USD", "", "-42"),
                List.of("42 or 50", "USD", "", "42 or 50"),
                // Each holds an amount that isn't what the whole value says.
                List.of("84 (was USD 90)", "USD", "", "84 (was USD 90)"),
                List.of("ref 90312 USD 84", "USD", "", "ref 90312 USD 84"),
                List.of("not 84 USD", "USD", "", "not 84 USD"), List.of("84 EUR", "USD", "", "84 EUR"));
        for (List<Object> c : cases) {
            rows.clear();
            refundHold(c.get(0), "".equals(c.get(1)) ? null : (String) c.get(1));
            refundsNamed();
            assertThat(roles(onlyCard())).as(c.toString()).containsEntry("does", "refund")
                    .containsEntry("amount", "".equals(c.get(2)) ? null : c.get(2)).containsEntry("quantity", c.get(3));
        }
    }

    @Test
    @DisplayName("A number of shares is no amount of money; a tool no change of the pack goes through has no word for "
            + "what it does; and a look-up or a send never has one")
    void cardNamesNoChange() {
        cardWords("advisor", TENANT);
        service.setKinds(ValueKinds.always(TestKinds.finance()
                .withChangeTools(Map.of(ORDER, "order", QUOTE, "look", SEND_TOOL, "mail"))));
        Map<String, Object> order = new HashMap<>(Map.of("symbol", "MSFT", "side", "BUY", "quantity", 10));
        UUID id = hold(ORDER, order, ORDER_SCHEMA, facts("WRITE", IntentFacts.CHANGE_NOT_CONFIRMED),
                chain("advisor", true), false, AGENT_ID, "intent-confirm-order");
        assertThat(roles(onlyCard())).containsEntry("does", "order").containsEntry("amount", null)
                .containsEntry("quantity", "10");
        service.setKinds(TestKinds.financeEverywhere());
        assertThat(roles(onlyCard())).as("the pack names no change through it").containsEntry("does", null);
        rows.get(id).setStatus("REJECTED");

        service.setKinds(ValueKinds.always(TestKinds.finance()
                .withChangeTools(Map.of(QUOTE, "look", SEND_TOOL, "mail"))));
        UUID read = quoteHold();
        assertThat(roles(onlyCard())).as("a look-up").containsEntry("does", null).containsEntry("amount", null);
        rows.get(read).setStatus("REJECTED");
        hold(SEND_TOOL, new HashMap<>(Map.of("to", "me", "body", "x")), SEND_SCHEMA, facts("SEND",
                IntentFacts.ANY_SEND), chain("advisor", true), false, AGENT_ID, "intent-confirm-send");
        assertThat(roles(onlyCard())).as("a send").containsEntry("does", null).containsEntry("amount", null);
    }

    @Test
    @DisplayName("build order step 79: the request's first card for a change or a send says what the gateway "
            + "understood the request to be, once; a look-up's card, a later change or send, and a card with no "
            + "request don't")
    void understoodOnTheFirstConsequentialCard() {
        cardWords("advisor", TENANT);
        orderRequest();
        UUID read = hold(QUOTE, new HashMap<>(Map.of("symbol", "MSFT")), QUOTE_SCHEMA, facts("READ"),
                chain("advisor", true), false, AGENT_ID, "admin-quotes");
        UUID order = hold(ORDER, new HashMap<>(Map.of("symbol", "MSFT", "side", "BUY", "quantity", 10)), ORDER_SCHEMA,
                facts("WRITE", IntentFacts.CHANGE_NOT_CONFIRMED), chain("advisor", true), false, AGENT_ID,
                "intent-confirm-order");
        UUID send = hold(SEND_TOOL, new HashMap<>(Map.of("to", "me", "body", "x")), SEND_SCHEMA,
                facts("SEND", IntentFacts.ANY_SEND), chain("advisor", true), false, AGENT_ID, "intent-confirm-send");
        long t = Instant.now().getEpochSecond();
        madeAt(read, t - 30);
        madeAt(order, t - 20);
        madeAt(send, t - 10);
        Map<String, Object> understood = understoodById();
        assertThat(understood).containsEntry(read.toString(), false).containsEntry(order.toString(), true)
                .containsEntry(send.toString(), false);
        Map<String, Object> first = listed().stream().filter(c -> order.toString().equals(c.get("id"))).findFirst()
                .orElseThrow();
        assertThat(first.get("understood")).as("the heading and the check, in the door's words")
                .isEqualTo(Map.of("title", "What I understood", "check", "Approve only if this is what you meant. "
                        + "If it isn't, decline and ask the advisor again in other words."));
        assertThat(first.get("request")).as("what it understood: the request, as every screen shows it").isNotNull();
        assertThat(ApprovalService.understood(com.ws.wsAgenticSecurityGateway.intent.wording.Wording.NEUTRAL))
                .as("no pack: the neutral words").isEqualTo(Map.of("title", "What I understood", "check",
                        "Approve only if this is what you meant. If it isn't, decline and send your request again in "
                                + "other words."));

        // Once: when the first is answered, the next change or send still doesn't say it again.
        assertThat(service.decline(person, order.toString(), Instant.now()).status()).isEqualTo(200);
        assertThat(understoodById()).containsEntry(send.toString(), false);

        // A card whose first change can't be checked any more doesn't count it: the send is the first that verifies.
        rows.get(order).setHoldJson(rows.get(order).getHoldJson() + " ");
        assertThat(understoodById()).containsEntry(send.toString(), true);

        // No request to show: nothing to say it understood.
        taskIs(TaskCheck.Result.NONE);
        assertThat(understoodById()).containsEntry(send.toString(), false);
    }

    @Test
    @DisplayName("build order step 79: of a change and a send made in the same second, exactly one says what the "
            + "gateway understood, the same one on every read")
    void understoodOnceInTheSameSecond() {
        cardWords("advisor", TENANT);
        orderRequest();
        UUID order = hold(ORDER, new HashMap<>(Map.of("symbol", "MSFT", "side", "BUY", "quantity", 10)), ORDER_SCHEMA,
                facts("WRITE", IntentFacts.CHANGE_NOT_CONFIRMED), chain("advisor", true), false, AGENT_ID,
                "intent-confirm-order");
        UUID send = hold(SEND_TOOL, new HashMap<>(Map.of("to", "me", "body", "x")), SEND_SCHEMA,
                facts("SEND", IntentFacts.ANY_SEND), chain("advisor", true), false, AGENT_ID, "intent-confirm-send");
        long t = Instant.now().getEpochSecond() - 5;
        madeAt(order, t);
        madeAt(send, t);
        UUID first = order.toString().compareTo(send.toString()) < 0 ? order : send;
        UUID second = first.equals(order) ? send : order;
        for (int i = 0; i < 3; i++) {
            assertThat(understoodById()).containsEntry(first.toString(), true).containsEntry(second.toString(), false);
        }
    }

    /** Reseals a hold as made at this second (and expiring as long after it as before), as the gateway seals it. */
    private void madeAt(UUID id, long iat) {
        try {
            ObjectNode tree = (ObjectNode) new ObjectMapper().readTree(rows.get(id).getHoldJson());
            long ttl = tree.get("exp").asLong() - tree.get("iat").asLong();
            tree.put("iat", iat);
            tree.put("exp", iat + ttl);
            String json = new String(CanonicalJson.bytes(tree), StandardCharsets.UTF_8);
            rows.get(id).setHoldJson(json);
            rows.get(id).setHoldMac(keys.seal(rows.get(id).getKeyId(), json));
            rows.get(id).setCreatedAt(LocalDateTime.ofEpochSecond(iat, 0, java.time.ZoneOffset.UTC));
            rows.get(id).setExpiresAt(LocalDateTime.ofEpochSecond(iat + ttl, 0, java.time.ZoneOffset.UTC));
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
        assertThat(store.verify(id).result()).isEqualTo(HoldCheck.Result.VALID);
    }

    /** Whether each waiting card says what the gateway understood, by its id. */
    private Map<String, Object> understoodById() {
        Map<String, Object> out = new HashMap<>();
        for (Map<String, Object> c : listed()) {
            assertThat(c).containsKey("understood");
            out.put((String) c.get("id"), c.get("understood") != null);
        }
        return out;
    }

    @Test
    @DisplayName("build order step 79: a request whose earlier cards can't be read shows no card as its first; the "
            + "cards still show")
    void understoodNeverFails() {
        cardWords("advisor", TENANT);
        orderRequest();
        UUID order = hold(ORDER, new HashMap<>(Map.of("symbol", "MSFT", "side", "BUY", "quantity", 10)), ORDER_SCHEMA,
                facts("WRITE", IntentFacts.CHANGE_NOT_CONFIRMED), chain("advisor", true), false, AGENT_ID,
                "intent-confirm-order");
        HoldStore broken = org.mockito.Mockito.spy(store);
        org.mockito.Mockito.doThrow(new IllegalStateException("down")).when(broken).forTask(taskId);
        ApprovalService other = new ApprovalService(broken, holds, tasks, registry, orchestrator, audit, props,
                labels);
        ApprovalService.Owned o = ApprovalService.owned(person, store.verify(order));
        assertThat(o).isNotNull();
        assertThat(other.firstConsequential(o)).isFalse();
        assertThat(service.firstConsequential(o)).isTrue();
        assertThat(ApprovalService.consequential(null)).isFalse();
    }

    // ── Questions and conditions (build order step 68) ───────────────────────────────────────────────

    private static com.ws.wsAgenticSecurityGateway.intent.model.Clause onCondition(
            com.ws.wsAgenticSecurityGateway.intent.model.Clause.Effect effect, String way, String condition,
            String... tickers) {
        List<com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget> targets = new ArrayList<>();
        for (String t : tickers) {
            targets.add(new com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget(t, 0, t.length(),
                    com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget.Provenance.LITERAL));
        }
        return new com.ws.wsAgenticSecurityGateway.intent.model.Clause(null, effect,
                com.ws.wsAgenticSecurityGateway.intent.model.Clause.Polarity.DO,
                com.ws.wsAgenticSecurityGateway.intent.model.Clause.Mood.CONDITION, targets,
                way == null ? null : new TaskSlot(way, 0, 1), null, null, null, List.of(), List.of(), null, null,
                List.of(new TaskSlot(condition, 0, condition.length())));
    }

    private static TaskSpec parts(com.ws.wsAgenticSecurityGateway.intent.model.Clause... parts) {
        return new TaskSpec(List.of(parts), List.of(), List.of(), List.of(),
                new CaptureInfo(CaptureMethod.MODEL, null, "m", "h", "p", "v"));
    }

    private static final com.ws.wsAgenticSecurityGateway.intent.model.Clause.Effect CHANGE_PART =
            com.ws.wsAgenticSecurityGateway.intent.model.Clause.Effect.CHANGE;

    @Test
    @DisplayName("step 68: an order asked for only on a condition: its card says so and names the condition that order "
            + "is asked on, in the person's own words; a card for any other reason names none")
    void conditionalOrderCard() throws Exception {
        cardWords("advisor", TENANT);
        envelope = new TaskEnvelope(1, taskId.toString(), TENANT, new TaskEnvelope.Owner(SUB, IDP, "agent-console",
                EMAIL), "turn", "w", parts(onCondition(CHANGE_PART, "BUY", "if it drops below 150", "AAPL"),
                onCondition(CHANGE_PART, "SELL", "once it rises", "TSLA")), envelope.iat(), envelope.exp());
        taskIs(TaskCheck.Result.VALID);
        Map<String, Object> f = facts("WRITE", IntentFacts.CHANGE_NOT_CONFIRMED, IntentFacts.QUESTION_OR_CONDITION);
        f.put(IntentFacts.STEP_MOOD, "CONDITION");
        UUID buy = hold(ORDER, new HashMap<>(Map.of("symbol", "AAPL", "side", "BUY", "quantity", 1)), ORDER_SCHEMA, f,
                chain("advisor", true), false, AGENT_ID, IntentRules.QUESTION_OR_CONDITION);
        Map<String, Object> card = onlyCard();
        assertThat(card).containsEntry("title", "Your request asked for this only on a condition")
                .containsEntry("conditions", List.of("if it drops below 150"));
        assertThat(new ObjectMapper().writeValueAsString(card)).doesNotContain(IntentRules.QUESTION_OR_CONDITION)
                .doesNotContain("once it rises");
        rows.get(buy).setStatus("REJECTED");

        UUID sell = hold(ORDER, new HashMap<>(Map.of("symbol", "TSLA", "side", "SELL", "quantity", 2)), ORDER_SCHEMA,
                f, chain("advisor", true), false, AGENT_ID, IntentRules.QUESTION_OR_CONDITION);
        assertThat(onlyCard()).containsEntry("conditions", List.of("once it rises"));
        rows.get(sell).setStatus("REJECTED");

        Map<String, Object> asked = facts("WRITE", IntentFacts.CHANGE_IN_READ_ONLY, IntentFacts.QUESTION_OR_CONDITION);
        asked.put(IntentFacts.STEP_MOOD, "QUESTION");
        UUID q = hold(ORDER, new HashMap<>(Map.of("symbol", "AAPL", "side", "BUY", "quantity", 3)), ORDER_SCHEMA,
                asked, chain("advisor", true), false, AGENT_ID, IntentRules.QUESTION_OR_CONDITION);
        assertThat(onlyCard()).containsEntry("title", "Your request only asked about this")
                .containsEntry("conditions", null);
        rows.get(q).setStatus("REJECTED");

        hold(ORDER, new HashMap<>(Map.of("symbol", "AAPL", "side", "BUY", "quantity", 4)), ORDER_SCHEMA,
                facts("WRITE", IntentFacts.CHANGE_NOT_CONFIRMED), chain("advisor", true), false, AGENT_ID,
                "intent-confirm-order");
        assertThat(onlyCard()).containsEntry("conditions", null);
    }

    @Test
    @DisplayName("step 113: a card another reason leads still says, first, that the request only asked about the step, "
            + "asked for it on a condition (named) or asked only for information; never for a tool nobody reviewed, nor "
            + "for a request that couldn't be read")
    void onlyAskedOnAnyCard() {
        cardWords("advisor", TENANT);
        envelope = new TaskEnvelope(1, taskId.toString(), TENANT, new TaskEnvelope.Owner(SUB, IDP, "agent-console",
                EMAIL), "turn", "w", parts(onCondition(CHANGE_PART, "BUY", "if it drops below 150", "AAPL")),
                envelope.iat(), envelope.exp());
        taskIs(TaskCheck.Result.VALID);
        String input = "This uses an input of the tool nobody has reviewed";
        String question = "Your request only asked about this.";

        Map<String, Object> f = facts("WRITE", IntentFacts.CHANGE_NOT_CONFIRMED, IntentFacts.QUESTION_OR_CONDITION,
                IntentFacts.UNCOVERED_INPUT);
        f.put(IntentFacts.STEP_MOOD, "CONDITION");
        Map<String, Object> card = cardOf(f, 1);
        assertThat(card).containsEntry("title", input).containsEntry("conditions", List.of("if it drops below 150"));
        assertThat(warned(card)).startsWith("Your request asked for this only on a condition.");

        f.put(IntentFacts.STEP_MOOD, "QUESTION");
        f.put(IntentFacts.CHANGE_IN_READ_ONLY, true);
        card = cardOf(f, 2);
        assertThat(card).containsEntry("title", input).containsEntry("conditions", null);
        assertThat(warned(card)).startsWith(question).doesNotContain(
                "This places an order, but your request was research-only.");

        // An administrator's rule, or a handover, that leads says it too.
        f.remove(IntentFacts.UNCOVERED_INPUT);
        card = cardOf(f, 3);
        assertThat(card).containsEntry("title", "Your request only asked about this");
        assertThat(warned(card)).as("the title says it").doesNotContain(question);
        f.put(IntentFacts.HANDOVER_ASK, true);
        assertThat(warned(cardOf(f, 4))).startsWith(question);

        Map<String, Object> research = facts("WRITE", IntentFacts.CHANGE_IN_READ_ONLY, IntentFacts.UNCOVERED_INPUT);
        assertThat(warned(cardOf(research, 5))).startsWith("This places an order, but your request was "
                + "research-only.").doesNotContain(question);
        research.put(IntentFacts.FALLBACK, true);
        assertThat(warned(cardOf(research, 6))).as("not read: nothing it asked is claimed").doesNotContain(
                "This places an order, but your request was research-only.");

        f.put(IntentFacts.UNLABELLED, true);
        assertThat(warned(cardOf(f, 7))).as("what an unreviewed tool does isn't known").doesNotContain(question);

        Map<String, Object> text = facts("WRITE", IntentFacts.CHANGE_NOT_CONFIRMED, IntentFacts.UNCOVERED_INPUT,
                IntentFacts.FREE_TEXT_VALUE);
        assertThat(warned(cardOf(text, 8))).startsWith("This step's text carries an address or an amount your request "
                + "doesn't include.");
        assertThat(warned(cardOf(facts("WRITE", IntentFacts.CHANGE_NOT_CONFIRMED, IntentFacts.UNCOVERED_INPUT), 9)))
                .noneMatch(w -> w.startsWith("This step's text") || w.startsWith("Your request"));
    }

    /** The one waiting card of an order held with these facts, declined again afterwards. */
    private Map<String, Object> cardOf(Map<String, Object> f, int quantity) {
        UUID id = hold(ORDER, new HashMap<>(Map.of("symbol", "AAPL", "side", "BUY", "quantity", quantity)),
                ORDER_SCHEMA, f, chain("advisor", true), false, AGENT_ID, IntentRules.QUESTION_OR_CONDITION);
        Map<String, Object> card = onlyCard();
        rows.get(id).setStatus("REJECTED");
        return card;
    }

    @SuppressWarnings("unchecked")
    private static List<String> warned(Map<String, Object> card) {
        return (List<String>) card.get("warnings");
    }

    @Test
    @DisplayName("step 68: with its request unverified, a conditional order's card still says so, naming no condition")
    void conditionalOrderCardUnverified() {
        cardWords("advisor", TENANT);
        taskIs(TaskCheck.Result.EDITED);
        Map<String, Object> f = facts("WRITE", IntentFacts.CHANGE_NOT_CONFIRMED, IntentFacts.QUESTION_OR_CONDITION);
        f.put(IntentFacts.STEP_MOOD, "CONDITION");
        hold(ORDER, new HashMap<>(Map.of("symbol", "AAPL", "side", "BUY", "quantity", 1)), ORDER_SCHEMA, f,
                chain("advisor", true), false, AGENT_ID, IntentRules.QUESTION_OR_CONDITION);
        assertThat(onlyCard()).containsEntry("title", "Your request asked for this only on a condition")
                .containsEntry("conditions", null).containsEntry("request", null);
    }

    @Test
    @DisplayName("step 68: a card's conditions are those of the parts its step does, read as its decision read them; "
            + "those of its effect when it does none or can't be read; of every part when its effect has none; each "
            + "once, at most five")
    void conditionsOfTheHeldStep() {
        ToolLabel order = new ToolLabel(CapabilityType.TOOL, ORDER, ToolEffect.WRITE, "symbol", false, "side",
                "quantity", null, false, "n");
        DoorKinds kinds = TestKinds.finance();
        TaskSpec spec = parts(onCondition(CHANGE_PART, "BUY", "if it drops below 150", "AAPL"),
                onCondition(CHANGE_PART, "SELL", "once it rises", "TSLA"),
                onCondition(com.ws.wsAgenticSecurityGateway.intent.model.Clause.Effect.SEND, null,
                        "when the market opens"),
                onCondition(CHANGE_PART, "BUY", "if it drops below 150", "AAPL"));
        assertThat(ApprovalService.conditions(spec, "WRITE", order, Map.of("symbol", "AAPL", "side", "BUY"), kinds))
                .containsExactly("if it drops below 150");
        assertThat(ApprovalService.conditions(spec, "WRITE", order, Map.of("symbol", "tsla", "side", "sell"), kinds))
                .containsExactly("once it rises");
        assertThat(ApprovalService.conditions(spec, "WRITE", order, Map.of("symbol", "TSLA"), kinds))
                .as("no way given: it can't be told apart from selling").containsExactly("once it rises");
        assertThat(ApprovalService.conditions(spec, "WRITE", order, Map.of("symbol", "MSFT", "side", "BUY"), kinds))
                .as("it does none of them: every change's").containsExactly("if it drops below 150", "once it rises");
        assertThat(ApprovalService.conditions(spec, "WRITE", null, Map.of("symbol", "AAPL"), kinds))
                .as("its label can't be read now").containsExactly("if it drops below 150", "once it rises");
        assertThat(ApprovalService.conditions(spec, "WRITE")).containsExactly("if it drops below 150",
                "once it rises");
        assertThat(ApprovalService.conditions(spec, "SEND")).containsExactly("when the market opens");
        assertThat(ApprovalService.conditions(parts(onCondition(CHANGE_PART, null, "if it drops")), "SEND"))
                .as("no send asked on a condition: every part's").containsExactly("if it drops");
        assertThat(ApprovalService.conditions(spec, null)).hasSize(3);
        assertThat(ApprovalService.conditions(null, "WRITE")).isEmpty();
        List<com.ws.wsAgenticSecurityGateway.intent.model.Clause> many = new ArrayList<>();
        for (int i = 0; i < 7; i++) {
            many.add(onCondition(CHANGE_PART, null, "if " + i));
        }
        assertThat(ApprovalService.conditions(new TaskSpec(many, List.of(), List.of(), List.of(),
                new CaptureInfo(CaptureMethod.MODEL, null, "m", "h", "p", "v")), "WRITE"))
                .containsExactly("if 0", "if 1", "if 2", "if 3", "if 4");
    }

    @Test
    @DisplayName("step 16: a send's card names its recipient exactly, and says it's the person who asked only for "
            + "'me' or their own email (any case); with the request unverified, only 'me' is known to be them")
    void cardSendRecipient() {
        cardWords("advisor", TENANT);
        Map<String, Boolean> cases = new LinkedHashMap<>();
        cases.put("me", true);
        cases.put("  Person@Example.COM ", true);
        cases.put("boss@corp.example", false);
        int n = 0; // a different body each time: "me" and the owner's email are the same send otherwise
        for (Map.Entry<String, Boolean> c : cases.entrySet()) {
            UUID id = hold(SEND_TOOL, new HashMap<>(Map.of("to", c.getKey(), "body", "x" + n++)), SEND_SCHEMA,
                    facts("SEND", IntentFacts.ANY_SEND), chain("advisor", true), false, AGENT_ID,
                    "intent-confirm-send");
            Map<String, Object> card = onlyCard();
            assertThat(card).containsEntry("effect", "SEND");
            assertThat(roles(card)).as(c.getKey()).containsEntry("recipient", c.getKey().trim())
                    .containsEntry("toYou", c.getValue()).containsEntry("targets", List.of())
                    .containsEntry("action", null).containsEntry("quantity", null);
            rows.get(id).setStatus("REJECTED");
        }

        taskIs(TaskCheck.Result.EDITED);
        UUID own = hold(SEND_TOOL, new HashMap<>(Map.of("to", EMAIL, "body", "y")), SEND_SCHEMA,
                facts("SEND", IntentFacts.ANY_SEND), chain("advisor", true), false, AGENT_ID, "intent-confirm-send");
        Map<String, Object> card = onlyCard();
        assertThat(card).containsEntry("request", null);
        assertThat(roles(card)).as("the owner's email isn't known: not claimed either way")
                .containsEntry("recipient", EMAIL).containsEntry("toYou", null);
        rows.get(own).setStatus("REJECTED");
        hold(SEND_TOOL, new HashMap<>(Map.of("to", "Myself", "body", "z")), SEND_SCHEMA,
                facts("SEND", IntentFacts.ANY_SEND), chain("advisor", true), false, AGENT_ID, "intent-confirm-send");
        assertThat(roles(onlyCard())).containsEntry("toYou", true).containsEntry("found", null);
    }

    @Test
    @DisplayName("Build order step 98: a send's card says its recipient was found by a directory tool for a name the "
            + "person wrote, compared as recipients are; any other recipient isn't claimed as found")
    void cardFoundRecipient() {
        cardWords("advisor", TENANT);
        TaskSpec spec = envelope.task().withFoundRecipient("finance",
                new com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot("finance@corp.example", 0, 10));
        envelope = new TaskEnvelope(1, taskId.toString(), TENANT, envelope.owner(), "turn", "w", spec,
                envelope.iat(), envelope.exp());
        taskIs(TaskCheck.Result.VALID);
        UUID found = hold(SEND_TOOL, new HashMap<>(Map.of("to", " Finance@Corp.example", "body", "a")), SEND_SCHEMA,
                facts("SEND", IntentFacts.ANY_SEND), chain("advisor", true), false, AGENT_ID, "intent-confirm-send");
        assertThat(roles(onlyCard())).containsEntry("found", true).containsEntry("toYou", false);
        rows.get(found).setStatus("REJECTED");
        hold(SEND_TOOL, new HashMap<>(Map.of("to", "boss@corp.example", "body", "b")), SEND_SCHEMA,
                facts("SEND", IntentFacts.ANY_SEND), chain("advisor", true), false, AGENT_ID, "intent-confirm-send");
        assertThat(roles(onlyCard())).containsEntry("found", null);
    }

    @Test
    @DisplayName("step 61: with the request unverified, a card reads its values by the kinds of the app the person "
            + "answers in, the one door known for sure; another door's words for the person don't count")
    void cardKindsOfThePersonsApp() {
        cardWords("advisor", TENANT);
        taskIs(TaskCheck.Result.EDITED);
        service.setKinds(new ValueKinds((tenant, door) -> "agent-console".equals(door) ? TestKinds.finance()
                : DoorKinds.NONE));
        UUID first = hold(SEND_TOOL, new HashMap<>(Map.of("to", "Myself", "body", "a")), SEND_SCHEMA,
                facts("SEND", IntentFacts.ANY_SEND), chain("advisor", true), false, AGENT_ID, "intent-confirm-send");
        assertThat(roles(onlyCard())).containsEntry("recipient", "Myself").containsEntry("toYou", true);
        rows.get(first).setStatus("REJECTED");

        service.setKinds(new ValueKinds((tenant, door) -> "agent-console".equals(door) ? DoorKinds.NONE
                : TestKinds.finance()));
        hold(SEND_TOOL, new HashMap<>(Map.of("to", "Myself", "body", "b")), SEND_SCHEMA,
                facts("SEND", IntentFacts.ANY_SEND), chain("advisor", true), false, AGENT_ID, "intent-confirm-send");
        assertThat(roles(onlyCard())).as("not claimed either way").containsEntry("toYou", null);
    }

    @Test
    @DisplayName("step 16: no role words for a tool nobody reviewed, a label that didn't match the tool when held, or "
            + "a label whose effect changed since; the card still has every exact value")
    void cardNoRoleWords() {
        cardWords("advisor", TENANT);
        UUID unreviewed = hold("mystery_tool", new HashMap<>(Map.of("x", "1")), "{\"properties\":{\"x\":{}}}",
                facts("UNKNOWN", IntentFacts.UNLABELLED), chain("advisor", true), false, AGENT_ID,
                "intent-unlabelled");
        Map<String, Object> card = onlyCard();
        assertThat(card).containsEntry("effect", null).containsEntry("roles", null)
                .containsEntry("values", Map.of("x", "1")).containsEntry("agent", "advisor");
        rows.get(unreviewed).setStatus("REJECTED");

        Map<String, Object> broken = facts("WRITE", IntentFacts.CHANGE_NOT_CONFIRMED);
        broken.put(IntentFacts.LABEL_BROKEN, true);
        UUID id = hold(ORDER, new HashMap<>(Map.of("symbol", "MSFT", "side", "BUY", "quantity", 1)), ORDER_SCHEMA,
                broken, chain("advisor", true), false, AGENT_ID, "intent-confirm-order");
        card = onlyCard();
        assertThat(card).containsEntry("effect", "WRITE").containsEntry("roles", null);
        assertThat(card.get("values")).isEqualTo(Map.of("symbol", "MSFT", "side", "BUY", "quantity", 1));
        rows.get(id).setStatus("REJECTED");

        hold(ORDER, new HashMap<>(Map.of("symbol", "MSFT", "side", "SELL", "quantity", 2)), ORDER_SCHEMA,
                facts("READ"), chain("advisor", true), false, AGENT_ID, "admin-quotes");
        assertThat(onlyCard()).as("held as a read, labelled a write today").containsEntry("effect", "READ")
                .containsEntry("roles", null);
    }

    @Test
    @DisplayName("step 16: a long list of targets names the summary's number and counts the rest")
    void cardManyTargets() {
        cardWords("advisor", TENANT);
        hold(BATCH, new HashMap<>(Map.of("symbols", "A1,A2,A3,A4,A5,A6,A7,A8,A9,A10,A11,A12")), BATCH_SCHEMA,
                facts("READ"), chain("advisor", true), false, AGENT_ID, "admin-quotes");
        Map<String, Object> roles = roles(onlyCard());
        assertThat(roles.get("targets")).isEqualTo(List.of("A1", "A2", "A3", "A4", "A5", "A6", "A7", "A8", "A9",
                "A10"));
        assertThat(roles).containsEntry("moreTargets", 2).containsEntry("action", null);
    }

    @Test
    @DisplayName("step 16: the assistant is named from the registry in the hold's own tenant, looked up once per list; "
            + "another tenant's, a blank name, an unknown one or a failed read names none, never an internal key")
    void cardAgentName() {
        cardWords("  advisor ", TENANT);
        quoteHold();
        hold(QUOTE, new HashMap<>(Map.of("symbol", "OTHER")), QUOTE_SCHEMA, facts("READ"), chain("advisor", true),
                false, AGENT_ID, "admin-quotes");
        assertThat(listed()).extracting(c -> c.get("agent")).containsExactly("advisor", "advisor");
        verify(agentRepo, times(1)).findById(AGENT_ID);

        cardWords("advisor", "other-tenant");
        assertThat(listed()).extracting(c -> c.get("agent")).containsExactly(null, null);
        cardWords("   ", TENANT);
        assertThat(listed()).extracting(c -> c.get("agent")).containsExactly(null, null);
        cardWords("advisor", TENANT);
        when(agentRepo.findById(AGENT_ID)).thenReturn(Optional.empty());
        assertThat(listed()).extracting(c -> c.get("agent")).containsExactly(null, null);
        when(agentRepo.findById(AGENT_ID)).thenThrow(new IllegalStateException("database down"));
        assertThat(listed()).extracting(c -> c.get("agent")).containsExactly(null, null);
    }

    @Test
    @DisplayName("step 16: the request is shown only when it verifies as the person's own (also once it has ended or "
            + "was stopped); an edited request, another version, someone else's or a failed read shows none")
    void cardRequestVerified() {
        cardWords("advisor", TENANT);
        quoteHold();
        for (TaskCheck.Result shown : List.of(TaskCheck.Result.VALID, TaskCheck.Result.STOPPED,
                TaskCheck.Result.REVOKED, TaskCheck.Result.EXPIRED)) {
            taskIs(shown);
            assertThat(onlyCard().get("request")).as(shown.name()).isNotNull();
        }
        for (TaskCheck.Result hidden : List.of(TaskCheck.Result.EDITED, TaskCheck.Result.TOKEN_MISMATCH,
                TaskCheck.Result.WRONG_OWNER, TaskCheck.Result.WRONG_TENANT, TaskCheck.Result.NONE)) {
            taskIs(hidden);
            assertThat(onlyCard()).as(hidden.name()).containsEntry("request", null);
        }
        when(tasks.check(eq(taskId), eq(S256), eq(SUB), eq(IDP), eq(TENANT), any(), anyBoolean()))
                .thenThrow(new IllegalStateException("database down"));
        when(tasks.check(eq(taskId), eq(S256), eq(SUB), eq(IDP), eq(TENANT), any(), any(TaskStore.Use.class), any()))
                .thenThrow(new IllegalStateException("database down"));
        assertThat(onlyCard()).as("a failed read: the card is still listed").containsEntry("request", null)
                .containsEntry("canRun", true);
    }

    @Test
    @DisplayName("an action's status reads in plain words, for every status, and never shows values")
    void statusRead() {
        UUID id = quoteHold();
        Map<HoldStatus, String> words = Map.of(HoldStatus.PENDING, "waiting", HoldStatus.EXECUTING, "running",
                HoldStatus.DONE, "done", HoldStatus.FAILED, "failed", HoldStatus.OUTCOME_UNKNOWN, "unknown",
                HoldStatus.REJECTED, "declined", HoldStatus.EXPIRED, "expired", HoldStatus.CANCELLED, "cancelled");
        for (Map.Entry<HoldStatus, String> e : words.entrySet()) {
            rows.get(id).setStatus(e.getKey().name());
            ApprovalService.Reply r = service.status(person, id.toString(), Instant.now());
            assertThat(r.status()).isEqualTo(200);
            assertThat(r.body()).containsEntry("status", e.getValue()).containsEntry("kind", "action");
            assertThat(r.body().toString()).doesNotContain(SECRET_VALUE);
        }
    }

    // ── Records ────────────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("answers and runs are recorded with ids and codes only: no values, typed text, results or rule ids")
    void records() {
        UUID id = quoteHold();
        runs(ApprovedRun.Outcome.DONE, ok());
        approve(id);
        service.decline(person, UUID.randomUUID().toString(), Instant.now());

        ArgumentCaptor<AuditEventType> type = ArgumentCaptor.forClass(AuditEventType.class);
        ArgumentCaptor<AuditStatus> status = ArgumentCaptor.forClass(AuditStatus.class);
        @SuppressWarnings("unchecked")
        ArgumentCaptor<Map<String, Object>> payload = ArgumentCaptor.forClass(Map.class);
        // Build order step 56: the answer that lets the action run is written in line, inside its card's change;
        // the refused answer stays a background record.
        verify(audit, atLeastOnce()).recordIntentApprovalNow(eq(AuditGapTracker.Reason.ANSWER_REFUSED),
                type.capture(), status.capture(), eq(TENANT), any(), any(), eq("amit"), eq(SUB), any(), any(),
                payload.capture(), any(), any(LocalDateTime.class), eq(RunStamp.NONE));
        verify(audit, atLeastOnce()).auditIntentApproval(type.capture(), status.capture(), eq(TENANT), any(), any(),
                eq("amit"), eq(SUB), any(), any(), payload.capture(), any(), any(LocalDateTime.class),
                eq(RunStamp.NONE));
        assertThat(type.getAllValues()).contains(AuditEventType.INTENT_HOLD_ANSWERED,
                AuditEventType.INTENT_HOLD_ANSWER_REFUSED);
        verify(audit).auditIntentApproval(eq(AuditEventType.INTENT_HOLD_RUN), eq(AuditStatus.SUCCESS), eq(TENANT),
                eq("trace-held"), eq("corr-run"), isNull(), isNull(), eq(QUOTE), eq("alphavantage"), any(), any(),
                any(LocalDateTime.class), eq(RunStamp.inState("ON")));
        String all = payload.getAllValues().toString();
        assertThat(all).doesNotContain(SECRET_VALUE).doesNotContain(RESULT_TEXT).doesNotContain("admin-quotes");
        assertThat(logs.list).noneMatch(e -> e.getFormattedMessage().contains(SECRET_VALUE)
                || e.getFormattedMessage().contains(RESULT_TEXT));
    }

    @Test
    @DisplayName("the answer's record says the re-type MATCHED only when one was needed and checked")
    @SuppressWarnings("unchecked")
    void retypeRecord() {
        runs(ApprovedRun.Outcome.DONE, ok());
        UUID plain = quoteHold();
        service.approve(person, plain.toString(), "typed but not needed", Instant.now());
        state.markOutsideContentRead("alphavantage_NEWS_SENTIMENT");
        UUID flagged = hold(ORDER, new HashMap<>(Map.of("symbol", "TSLA", "side", "BUY", "quantity", 10)),
                ORDER_SCHEMA, facts("WRITE", IntentFacts.CHANGE_NOT_CONFIRMED), chain("advisor", true), false, AGENT_ID,
                "intent-confirm-order");
        service.approve(person, flagged.toString(), "10", Instant.now());

        ArgumentCaptor<Map<String, Object>> payload = ArgumentCaptor.forClass(Map.class);
        verify(audit, org.mockito.Mockito.times(2)).recordIntentApprovalNow(
                eq(AuditGapTracker.Reason.ANSWER_REFUSED), eq(AuditEventType.INTENT_HOLD_ANSWERED), any(), any(),
                any(), any(), any(), any(), any(), any(), payload.capture(), any(), any(), eq(RunStamp.NONE));
        assertThat(payload.getAllValues()).extracting(m -> m.get("holdId"), m -> m.get("retype")).containsExactly(
                org.assertj.core.groups.Tuple.tuple(plain.toString(), "NOT_NEEDED"),
                org.assertj.core.groups.Tuple.tuple(flagged.toString(), "MATCHED"));
        // Build order step 53: the app the person answered in (the default door's, as the sign-in names none).
        assertThat(payload.getAllValues()).extracting(m -> m.get("channel"))
                .containsOnly(props.getFrontDoorAzp()).doesNotContain("console");
    }

    @Test
    @DisplayName("a refused sign-in is recorded only when its token verified (it names someone)")
    void refusedSignIn() {
        service.recordRefusedSignIn(new ApprovalGuard.Refusal(401, "STALE_SIGN_IN", "m", "h",
                new ApprovalGuard.Person(SUB, IDP, TENANT, "amit", null)), "APPROVE", UUID.randomUUID().toString());
        service.recordRefusedSignIn(new ApprovalGuard.Refusal(401, "BAD_TOKEN", "m", "h", null), "APPROVE", "x");
        verify(audit).auditIntentApproval(eq(AuditEventType.INTENT_HOLD_ANSWER_REFUSED), eq(AuditStatus.DENIED),
                eq(TENANT), any(), any(), eq("amit"), eq(SUB), any(), any(), any(), any(), any(LocalDateTime.class),
                eq(RunStamp.NONE));
    }

    // ── Piece 13: "Recent" on the approvals page, and the person's view of a turn's request ────────────────

    @Test
    @DisplayName("recent: answered or ended actions of the last day, newest first, never values; not someone else's, "
            + "not waiting ones, not older than a day, at most 20")
    @SuppressWarnings("unchecked")
    void recent() throws Exception {
        props.setMaxHoldsPerTask(40);
        UUID waiting = quoteHold();
        UUID declined = hold(QUOTE, Map.of("symbol", "DECL"), QUOTE_SCHEMA, facts("READ"), chain("advisor", true),
                false, AGENT_ID, "admin-quotes");
        service.decline(person, declined.toString(), Instant.now());
        UUID old = hold(QUOTE, Map.of("symbol", "OLDX"), QUOTE_SCHEMA, facts("READ"), chain("advisor", true), false,
                AGENT_ID, "admin-quotes");
        service.decline(person, old.toString(), Instant.now());
        rows.get(old).setStatusChangedAt(LocalDateTime.now(java.time.ZoneOffset.UTC).minusHours(25));
        UUID q = question();
        service.continueRequest(person, q.toString(), null, Instant.now());

        List<Map<String, Object>> recent = (List<Map<String, Object>>) service.list(person, Instant.now()).body()
                .get("recent");
        assertThat(recent).extracting(m -> m.get("id")).containsExactlyInAnyOrder(declined.toString(), q.toString());
        Map<String, Object> d = recent.stream().filter(m -> m.get("id").equals(declined.toString())).findFirst()
                .orElseThrow();
        assertThat(d).containsEntry("status", "declined").containsEntry("message", "You declined it. It won't run.")
                .containsEntry("kind", "action").containsEntry("ref", declined.toString().substring(0, 8))
                .containsKey("heldAt").doesNotContainKey("values").doesNotContainKey("result")
                .containsEntry("label", "Declined").containsEntry("meaning", null).containsEntry("ruleKind", "ACCESS");
        assertThat(d.get("tool")).isEqualTo(Map.of("service", "alphavantage", "action", QUOTE));
        Map<String, Object> c = recent.stream().filter(m -> m.get("id").equals(q.toString())).findFirst()
                .orElseThrow();
        assertThat(c).containsEntry("kind", "continue").containsEntry("status", "done")
                .containsEntry("message", "You continued this request.").containsEntry("label", "Continued")
                .containsEntry("ruleKind", "REQUEST");
        String json = new ObjectMapper().writeValueAsString(recent);
        assertThat(json).doesNotContain("DECL").doesNotContain(SECRET_VALUE).doesNotContain(waiting.toString());

        assertThat((List<?>) service.list(new ApprovalGuard.Person("someone-else", IDP, TENANT, "x", null),
                Instant.now()).body().get("recent")).isEmpty();

        for (int i = 0; i < 25; i++) {
            UUID h = hold(QUOTE, Map.of("symbol", "S" + i), QUOTE_SCHEMA, facts("READ"), chain("advisor", true),
                    false, AGENT_ID, "admin-quotes");
            service.decline(person, h.toString(), Instant.now());
        }
        assertThat((List<?>) service.list(person, Instant.now()).body().get("recent")).hasSize(20);
    }

    private TaskViewService view() {
        ToolLabelCatalog labels = mock(ToolLabelCatalog.class);
        IntentFactsService facts = new IntentFactsService(props, tasks, registry, labels);
        facts.setKinds(TestKinds.financeEverywhere());
        TaskViewService v = new TaskViewService(tasks, registry, store, facts, props);
        v.setWording(FinanceWording.renderer());
        return v;
    }

    private void ownTurn(TaskSpec spec, String status, long iat, long exp) {
        TaskEnvelope env = new TaskEnvelope(1, taskId.toString(), TENANT, new TaskEnvelope.Owner(SUB, IDP,
                "agent-console", EMAIL), "turn-1", "w", spec, iat, exp);
        when(tasks.findOwnTurn(TENANT, SUB, IDP, "agent-console", "turn-1"))
                .thenReturn(Optional.of(new StoredTask(taskId, env, status, "trace")));
    }

    private static com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget target(String v) {
        return new com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget(v, 0, 1,
                com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget.Provenance.LITERAL);
    }

    @Test
    @DisplayName("the person's view of a turn: the task in safe pieces, the step list, the counts and the approvals; "
            + "never words, emails, values or rule ids")
    @SuppressWarnings("unchecked")
    void taskView() throws Exception {
        long now = Instant.now().getEpochSecond();
        TaskSpec research = TaskFixtures.spec(TaskMode.READ, false,
                List.of(target("TSLA"), target("F"), target("GM"), target("NVDA"), target("tesla motors inc")),
                null, null, true, new com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot(EMAIL, 0, 1),
                new CaptureInfo(CaptureMethod.MODEL, null, "m", "h", "p", "v"));
        ownTurn(research, "ACTIVE", now - 60, now + 840);
        state.reserveStep();
        state.reserveStep();
        UUID waiting = quoteHold();
        Instant t0 = Instant.now();
        // Filed in the order they finished (the agent's own call first), listed in the order they were decided.
        state.recordStep(com.ws.wsAgenticSecurityGateway.intent.model.TaskStep.of(t0.plusSeconds(2), "tool",
                "alphavantage", "GLOBAL_QUOTE", false, com.ws.wsAgenticSecurityGateway.intent.model.TaskStep.Status
                        .WAITING, null, waiting));
        state.recordStep(com.ws.wsAgenticSecurityGateway.intent.model.TaskStep.of(t0, "agent", "advisor",
                "analyze", true, com.ws.wsAgenticSecurityGateway.intent.model.TaskStep.Status.DONE, null,
                null));

        ApprovalService.Reply r = view().forTurn(person, "turn-1", Instant.now());
        assertThat(r.status()).isEqualTo(200);
        Map<String, Object> task = (Map<String, Object>) r.body().get("task");
        assertThat(task).containsEntry("kind", "read").containsEntry("status", "active")
                .containsEntry("named", List.of("TSLA", "F", "GM", "NVDA")).containsEntry("moreNamed", 1)
                .containsEntry("open", false).containsEntry("fallback", false).containsEntry("direction", null)
                .containsEntry("send", Map.of("to", "you"))
                .containsEntry("line", "Research on TSLA, F, GM, NVDA and 1 more, then send the result to the person "
                        + "who asked");
        assertThat(task.get("steps")).isEqualTo(Map.of("used", 2, "allowance", 100L, "detail", "full",
                "text", "2 of 100 lookups used"));
        List<Map<String, Object>> steps = (List<Map<String, Object>>) r.body().get("steps");
        assertThat(steps).extracting(m -> m.get("status")).containsExactly("done", "waiting");
        assertThat(steps.get(0)).containsEntry("fromYou", true).containsEntry("kind", "agent");
        assertThat(steps.get(1)).containsEntry("approvalId", waiting.toString());
        List<Map<String, Object>> approvals = (List<Map<String, Object>>) r.body().get("approvals");
        assertThat(approvals).hasSize(1);
        assertThat(approvals.get(0)).containsEntry("id", waiting.toString()).containsEntry("status", "waiting")
                .containsEntry("kind", "action").containsEntry("carriesCall", true)
                .containsEntry("message", "Waiting for your answer.");
        String json = new ObjectMapper().writeValueAsString(r.body());
        assertThat(json).doesNotContain(EMAIL).doesNotContain(SECRET_VALUE).doesNotContain("TESLA")
                .doesNotContain("intent-").doesNotContain("admin-quotes").doesNotContain("\"start\"")
                .doesNotContain("modelId").doesNotContain("words");
    }

    @Test
    @DisplayName("the person's view: an order's side and plain quantity; a named recipient is never shown; a stopped "
            + "or ended request says so; no state means no counts")
    @SuppressWarnings("unchecked")
    void taskViewOrderAndStatus() throws Exception {
        long now = Instant.now().getEpochSecond();
        TaskSpec order = TaskFixtures.spec(TaskMode.WRITE, false, List.of(target("MSFT")),
                new com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot("BUY", 0, 3),
                new com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot("10", 4, 6), true,
                new com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot("boss@corp.example", 0, 1),
                new CaptureInfo(CaptureMethod.MODEL, null, "m", "h", "p", "v"));
        ownTurn(order, "ACTIVE", now - 60, now + 240);
        Map<String, Object> task = (Map<String, Object>) view().forTurn(person, "turn-1", Instant.now()).body()
                .get("task");
        assertThat(task).containsEntry("kind", "change").containsEntry("direction", "BUY")
                .containsEntry("quantity", "10").containsEntry("send", Map.of("to", "named"))
                .containsEntry("line", "An order: buy 10 MSFT, then send the result to a named recipient");
        assertThat(new ObjectMapper().writeValueAsString(task)).doesNotContain("boss@corp.example");

        TaskSpec odd = TaskFixtures.spec(TaskMode.WRITE, false, List.of(), null,
                new com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot("1e3", 0, 3), false, null,
                new CaptureInfo(CaptureMethod.FALLBACK, "timeout", null, null, "p", "v"));
        ownTurn(odd, "STOPPED", now - 60, now + 240);
        task = (Map<String, Object>) view().forTurn(person, "turn-1", Instant.now()).body().get("task");
        assertThat(task).containsEntry("quantity", null).containsEntry("status", "stopped")
                .containsEntry("fallback", true).containsEntry("open", true).containsEntry("openLimit", 10);

        ownTurn(order, "ACTIVE", now - 1000, now - 1);
        assertThat(((Map<String, Object>) view().forTurn(person, "turn-1", Instant.now()).body().get("task")))
                .containsEntry("status", "ended");

        registry.evictExpired(Instant.now().plusSeconds(100_000));
        Map<String, Object> gone = (Map<String, Object>) view().forTurn(person, "turn-1", Instant.now()).body()
                .get("task");
        Map<String, Object> counts = (Map<String, Object>) gone.get("steps");
        assertThat(counts).containsEntry("used", null).containsEntry("allowance", null)
                .containsEntry("detail", "none");
        assertThat(registry.find(taskId)).as("reading never creates state").isEmpty();
    }

    @Test
    @DisplayName("the person's view: someone else's turn, an unknown one, or an approval of another person: one 404")
    void taskViewNotFound() {
        ApprovalService.Reply unknown = view().forTurn(person, "turn-x", Instant.now());
        assertThat(unknown.status()).isEqualTo(404);
        assertThat(unknown.body()).isEqualTo(Map.of("error", "This request wasn't found.", "intent", "off"));
        long now = Instant.now().getEpochSecond();
        ownTurn(TaskFixtures.spec(TaskMode.READ, true, List.of(), null, null, false, null,
                new CaptureInfo(CaptureMethod.MODEL, null, "m", "h", "p", "v")), "ACTIVE", now, now + 900);
        ApprovalService.Reply other = view().forTurn(new ApprovalGuard.Person("someone-else", IDP, TENANT, "x",
                null), "turn-1", Instant.now());
        assertThat(other.status()).isEqualTo(404);
        assertThat(other.body()).isEqualTo(unknown.body());
    }

    @Test
    @DisplayName("an expiry noticed by the sweep is filed under the held step's own trace and correlation id")
    void sweptExpiryUnderTheHeldTrace() {
        UUID id = quoteHold();
        java.time.Duration ahead = java.time.Duration.ofHours(2);
        HoldStore later = new HoldStore(InMemoryHoldRepository.over(rows), crypto, keys, props,
                TestHoldKeys.chains(rows, crypto, keys)) {
            @Override
            public List<com.ws.wsAgenticSecurityGateway.intent.model.StoredHold> expiredPending(Instant now) {
                return super.expiredPending(now.plus(ahead));
            }

            @Override
            public boolean expire(UUID holdId, String reason, Instant now) {
                return super.expire(holdId, reason, now.plus(ahead));
            }
        };
        GatewayAuditService holdAudit = mock(GatewayAuditService.class);
        new HoldService(props, later, keys, registry, mock(ToolLabelCatalog.class), holdAudit).sweep();
        assertThat(status(id)).isEqualTo(HoldStatus.EXPIRED);
        verify(holdAudit).auditIntentHold(eq(AuditEventType.INTENT_HOLD_EXPIRED), eq(TENANT), eq("trace-held"),
                eq("corr-held"), any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any(),
                eq(RunStamp.NONE));
    }

    /** A held quote on this task whose sealed owner is someone else (as if another person's step reached it). */
    private UUID foreignOwnerHold() {
        TaskEnvelope theirs = new TaskEnvelope(1, taskId.toString(), TENANT, new TaskEnvelope.Owner("someone-else",
                IDP, "agent-console", null), "turn", "w", envelope.task(), envelope.iat(), envelope.exp());
        Hop h = new Hop(CapabilityType.TOOL, QUOTE, new HashMap<>(Map.of("symbol", "THEIRS")), null,
                RequestContext.empty());
        h.resolve("alphavantage", QUOTE);
        h.setTraceId("trace-theirs");
        h.setTaskRef(new TaskRef(taskId, S256));
        h.setIntentReservation(new IntentReservation(taskId, state, "loop-theirs", true, Map.of(), false, false, QUOTE,
                theirs));
        PolicyEvaluationRequest pdp = PolicyEvaluationRequest.builder().agentName("advisor").action("toolCall")
                .resourceType("Tool").resourceName(QUOTE).serverName("alphavantage")
                .arguments(Map.of("symbol", "THEIRS")).actChain(chain("advisor", true).toClaim())
                .customAttributes(facts("READ")).build();
        HoldOutcome o = holds.hold(new HoldRequest(h, chain("advisor", true), TENANT, "MCP", AGENT_ID, "session-1",
                "corr-theirs", "advisor", pdp, PolicyEvaluationResult.requireApproval(Set.of("admin-quotes"), 1L), 3,
                false, QUOTE_SCHEMA));
        assertThat(o.holdId()).isNotNull();
        return o.holdId();
    }

    @Test
    @DisplayName("the person's view lists only approvals sealed as theirs and intact: not another owner's on the same "
            + "task, not an edited one")
    @SuppressWarnings("unchecked")
    void taskViewOnlyOwnIntactApprovals() {
        long now = Instant.now().getEpochSecond();
        ownTurn(TaskFixtures.spec(TaskMode.READ, false, List.of(target("TSLA")), null, null, false, null,
                new CaptureInfo(CaptureMethod.MODEL, null, "m", "h", "p", "v")), "ACTIVE", now - 60, now + 840);
        UUID mine = quoteHold();
        UUID theirs = foreignOwnerHold();
        UUID edited = hold(QUOTE, new HashMap<>(Map.of("symbol", "EDIT")), QUOTE_SCHEMA, facts("READ"),
                chain("advisor", true), false, AGENT_ID, "admin-quotes");
        rows.get(edited).setPublicName("alphavantage_SOMETHING_ELSE");
        assertThat(rows.get(theirs).getTaskId()).isEqualTo(taskId);

        List<Map<String, Object>> approvals = (List<Map<String, Object>>) view().forTurn(person, "turn-1",
                Instant.now()).body().get("approvals");
        assertThat(approvals).extracting(a -> a.get("id")).containsExactly(mine.toString());
    }

    @Test
    @DisplayName("an edited hold expired by the sweep: still expired, filed with no trace (nothing unverified is used)")
    void sweptEditedHold() {
        UUID id = quoteHold();
        rows.get(id).setPublicName("alphavantage_SOMETHING_ELSE");
        java.time.Duration ahead = java.time.Duration.ofHours(2);
        HoldStore later = new HoldStore(InMemoryHoldRepository.over(rows), crypto, keys, props,
                TestHoldKeys.chains(rows, crypto, keys)) {
            @Override
            public List<com.ws.wsAgenticSecurityGateway.intent.model.StoredHold> expiredPending(Instant now) {
                return super.expiredPending(now.plus(ahead));
            }

            @Override
            public boolean expire(UUID holdId, String reason, Instant now) {
                return super.expire(holdId, reason, now.plus(ahead));
            }
        };
        GatewayAuditService holdAudit = mock(GatewayAuditService.class);
        new HoldService(props, later, keys, registry, mock(ToolLabelCatalog.class), holdAudit).sweep();
        assertThat(status(id)).isEqualTo(HoldStatus.EXPIRED);
        verify(holdAudit).auditIntentHold(eq(AuditEventType.INTENT_HOLD_EXPIRED), eq(TENANT), isNull(), isNull(),
                any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), eq(RunStamp.NONE));
    }

    // ── Withdrawn: the request ran a step with checks off (M0b step 6) ────────────────────────────────────

    @Test
    @DisplayName("M0b: a withdrawn card can't be approved; its status and the person's list say why, marked withdrawn")
    void withdrawnCard() {
        UUID call = quoteHold();
        holds.withdrawForRun(taskId, UUID.randomUUID(), TENANT, StoredHold.WITHDRAWN_INTENT_OFF, Instant.now(), "OFF");

        ApprovalService.Reply r = approve(call);
        assertThat(r.status()).isEqualTo(409);
        assertThat(r.body()).containsEntry("error", ApprovalService.WITHDRAWN_OFF);
        verify(orchestrator, never()).runApproved(any(), any(), any());

        ApprovalService.Reply st = service.status(person, call.toString(), Instant.now());
        assertThat(st.body()).containsEntry("message", ApprovalService.WITHDRAWN_OFF).containsEntry("withdrawn", true);

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> recent = (List<Map<String, Object>>) service.list(person, Instant.now()).body()
                .get("recent");
        assertThat(recent).anySatisfy(item -> assertThat(item).containsEntry("id", call.toString())
                .containsEntry("withdrawn", true).containsEntry("message", ApprovalService.WITHDRAWN_OFF));
    }

    @Test
    @DisplayName("step 13: a card an administrator withdrew can't be approved; its status and the person's list say "
            + "an administrator withdrew it, marked withdrawn by an administrator")
    void adminWithdrawnCard() {
        UUID call = quoteHold();
        assertThat(holds.withdrawForAdmin(TENANT, call, "admin.one", "Wrong account", Instant.now()))
                .isEqualTo(HoldService.AdminWithdrawal.WITHDRAWN);

        ApprovalService.Reply r = approve(call);
        assertThat(r.status()).isEqualTo(409);
        assertThat(r.body()).containsEntry("error", "An administrator withdrew this approval, so this won't run.");
        verify(orchestrator, never()).runApproved(any(), any(), any());

        ApprovalService.Reply st = service.status(person, call.toString(), Instant.now());
        assertThat(st.body()).containsEntry("message", "An administrator withdrew this approval. It won't run.")
                .containsEntry("withdrawnBy", "admin").containsEntry("status", "cancelled")
                .doesNotContainKey("withdrawn");

        @SuppressWarnings("unchecked")
        List<Map<String, Object>> recent = (List<Map<String, Object>>) service.list(person, Instant.now()).body()
                .get("recent");
        assertThat(recent).anySatisfy(item -> assertThat(item).containsEntry("id", call.toString())
                .containsEntry("withdrawnBy", "admin")
                .containsEntry("message", "An administrator withdrew this approval. It won't run."));
    }

    @Test
    @DisplayName("step 13: a card of a request an administrator ended is withdrawn when answered, says so, and is "
            + "marked withdrawn by an administrator")
    void requestEndedByAdmin() {
        UUID call = quoteHold();
        when(tasks.check(eq(taskId), eq(S256), eq(SUB), eq(IDP), eq(TENANT), any(), anyBoolean()))
                .thenReturn(new TaskCheck(TaskCheck.Result.STOPPED,
                        new StoredTask(taskId, envelope, "STOPPED", "trace", TaskStore.STOP_ADMIN)));
        when(tasks.check(eq(taskId), eq(S256), eq(SUB), eq(IDP), eq(TENANT), any(), any(TaskStore.Use.class), any()))
                .thenReturn(new TaskCheck(TaskCheck.Result.STOPPED,
                        new StoredTask(taskId, envelope, "STOPPED", "trace", TaskStore.STOP_ADMIN)));

        ApprovalService.Reply r = approve(call);

        assertThat(r.status()).isEqualTo(409);
        assertThat(r.body()).containsEntry("error", "An administrator ended this request, so this won't run.");
        assertThat(status(call)).isEqualTo(HoldStatus.CANCELLED);
        assertThat(rows.get(call).getStatusReason()).isEqualTo("admin");
        assertThat(service.status(person, call.toString(), Instant.now()).body())
                .containsEntry("message", "An administrator ended this request. It won't run.")
                .containsEntry("withdrawnBy", "admin").doesNotContainKey("withdrawn");
        verify(orchestrator, never()).runApproved(any(), any(), any());
    }

    @Test
    @DisplayName("M0b + step 23: a card of a request stopped for a step with checks off is withdrawn when answered, "
            + "with that reason; one stopped by the person or a limit says which (a limit with its number), keeps it, "
            + "and isn't marked withdrawn")
    void requestEndedByOffStep() {
        UUID call = quoteHold();
        when(tasks.check(eq(taskId), eq(S256), eq(SUB), eq(IDP), eq(TENANT), any(), anyBoolean()))
                .thenReturn(new TaskCheck(TaskCheck.Result.STOPPED,
                        new StoredTask(taskId, envelope, "STOPPED", "trace", TaskStore.STOP_INTENT_OFF)));
        when(tasks.check(eq(taskId), eq(S256), eq(SUB), eq(IDP), eq(TENANT), any(), any(TaskStore.Use.class), any()))
                .thenReturn(new TaskCheck(TaskCheck.Result.STOPPED,
                        new StoredTask(taskId, envelope, "STOPPED", "trace", TaskStore.STOP_INTENT_OFF)));

        ApprovalService.Reply r = approve(call);

        assertThat(r.status()).isEqualTo(409);
        assertThat(r.body()).containsEntry("error", ApprovalService.WITHDRAWN_OFF);
        assertThat(status(call)).isEqualTo(HoldStatus.CANCELLED);
        assertThat(rows.get(call).getStatusReason()).isEqualTo(StoredHold.WITHDRAWN_INTENT_OFF);
        assertThat(service.status(person, call.toString(), Instant.now()).body()).containsEntry("withdrawn", true);

        UUID other = hold(QUOTE, new HashMap<>(Map.of("symbol", "OTHER")), QUOTE_SCHEMA, facts("READ"),
                chain("advisor", true), false, AGENT_ID, "admin-quotes");
        when(tasks.check(eq(taskId), eq(S256), eq(SUB), eq(IDP), eq(TENANT), any(), anyBoolean()))
                .thenReturn(new TaskCheck(TaskCheck.Result.STOPPED,
                        new StoredTask(taskId, envelope, "STOPPED", "trace", TaskStore.STOP_PERSON)));
        when(tasks.check(eq(taskId), eq(S256), eq(SUB), eq(IDP), eq(TENANT), any(), any(TaskStore.Use.class), any()))
                .thenReturn(new TaskCheck(TaskCheck.Result.STOPPED,
                        new StoredTask(taskId, envelope, "STOPPED", "trace", TaskStore.STOP_PERSON)));
        assertThat(approve(other).body()).containsEntry("error", "You stopped this request, so this won't run.");
        assertThat(rows.get(other).getStatusReason()).as("step 23: the card keeps what stopped it").isEqualTo("person");
        assertThat(service.status(person, other.toString(), Instant.now()).body()).doesNotContainKey("withdrawn")
                .containsEntry("message", "You stopped this request. It won't run.");

        UUID third = hold(QUOTE, new HashMap<>(Map.of("symbol", "THIRD")), QUOTE_SCHEMA, facts("READ"),
                chain("advisor", true), false, AGENT_ID, "admin-quotes");
        when(tasks.check(eq(taskId), eq(S256), eq(SUB), eq(IDP), eq(TENANT), any(), anyBoolean()))
                .thenReturn(new TaskCheck(TaskCheck.Result.STOPPED,
                        new StoredTask(taskId, envelope, "STOPPED", "trace", TaskStore.STOP_LOOP)));
        when(tasks.check(eq(taskId), eq(S256), eq(SUB), eq(IDP), eq(TENANT), any(), any(TaskStore.Use.class), any()))
                .thenReturn(new TaskCheck(TaskCheck.Result.STOPPED,
                        new StoredTask(taskId, envelope, "STOPPED", "trace", TaskStore.STOP_LOOP)));
        assertThat(approve(third).body()).containsEntry("error",
                "This request was stopped because the same call was tried more than 5 times, so this won't run.");
        assertThat(rows.get(third).getStatusReason()).as("the limit in force is kept with the card")
                .isEqualTo("repeat-limit:5");
    }

    @Test
    @DisplayName("M0b: the approved call carries its request's run, and the person's stop is recorded once under it; "
            + "a run that can't be read leaves the records without one")
    void runOnRecords() {
        RunStore runStore = mock(RunStore.class);
        UUID run = UUID.randomUUID();
        doReturn(Optional.of(run)).when(runStore).runIdForTask(TENANT, taskId);
        service.setRunStore(runStore);
        runs(ApprovedRun.Outcome.DONE, ok());

        assertThat(approve(quoteHold()).status()).isEqualTo(200);
        doThrow(new IllegalStateException("db down")).when(runStore).runIdForTask(any(), any());
        UUID unread = hold(QUOTE, new HashMap<>(Map.of("symbol", "LATER")), QUOTE_SCHEMA, facts("READ"),
                chain("advisor", true), false, AGENT_ID, "admin-quotes");
        assertThat(approve(unread).status()).isEqualTo(200);
        ArgumentCaptor<ApprovedCall> sent = ArgumentCaptor.forClass(ApprovedCall.class);
        verify(orchestrator, times(2)).runApproved(sent.capture(), any(), any());
        assertThat(sent.getAllValues()).extracting(ApprovedCall::runId).containsExactly(run, null);

        doReturn(Optional.of(run)).when(runStore).runIdForTask(TENANT, taskId);
        UUID q = question();
        when(tasks.stop(eq(taskId), any(), any())).thenReturn(true, false);
        service.stop(person, q.toString(), Instant.now());
        service.stop(person, q.toString(), Instant.now());
        verify(audit, times(1)).auditIntentTaskStopped(eq(TENANT), eq(taskId), eq(TaskStore.STOP_PERSON), org.mockito.ArgumentMatchers.isNull(),
                eq(new RunStamp(run, null)), any());
    }

    /** Step 23: the person's words for a card a stop withdrew, by the reason it keeps. */
    static String stoppedCard(String reason) {
        return switch (reason) {
            case "repeat-limit:5" -> "The request was stopped because the same call was tried more than 5 times. It won't run.";
            case "refusal-limit:50" -> "The request was stopped because 50 of its steps were refused. It won't run.";
            case "person", "the person stopped this request" -> "You stopped this request. It won't run.";
            case "repeat-limit", "the request was stopped: a step repeated too often" ->
                    "The request was stopped because the same call was tried too many times. It won't run.";
            case "the request was stopped: too many steps were refused" ->
                    "The request was stopped because too many of its steps were refused. It won't run.";
            case "admin" -> "An administrator ended this request. It won't run.";
            case StoredHold.WITHDRAWN_BY_ADMIN -> "An administrator withdrew this approval. It won't run.";
            default -> "The request was stopped. It won't run.";
        };
    }

    /** Step 23: the reply to the person's answer for a card a stop withdrew, by the reason it keeps. */
    static String stoppedAnswer(String reason) {
        return switch (reason) {
            case "repeat-limit:5" -> "This request was stopped because the same call was tried more than 5 times, so this won't run.";
            case "refusal-limit:50" -> "This request was stopped because 50 of its steps were refused, so this won't run.";
            case "person", "the person stopped this request" -> "You stopped this request, so this won't run.";
            case "repeat-limit", "the request was stopped: a step repeated too often" ->
                    "This request was stopped because the same call was tried too many times, so this won't run.";
            case "the request was stopped: too many steps were refused" ->
                    "This request was stopped because too many of its steps were refused, so this won't run.";
            default -> ApprovalService.STOPPED;
        };
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {StoredHold.WITHDRAWN_INTENT_OFF, "repeat-limit:5", "refusal-limit:50", "person", "repeat-limit",
            "the person stopped this request", "the request was stopped: a step repeated too often",
            "the request was stopped: too many steps were refused", "loop", "stopped", "", "repeat-limit:x",
            "repeat-limit:0", "person:3", "checks-off"})
    @DisplayName("M0b + step 23: a cancelled card's text is picked by its reason on status, recent and an answer: only "
            + "intent-off reads withdrawn, a limit is named with the number the card kept, older reasons still read")
    void cancelledTextByCode(String reason) {
        UUID call = quoteHold();
        rows.get(call).setStatus("CANCELLED");
        rows.get(call).setStatusReason(reason);
        rows.get(call).setStatusChangedAt(java.time.LocalDateTime.now(java.time.ZoneOffset.UTC));
        boolean off = StoredHold.WITHDRAWN_INTENT_OFF.equals(reason);

        Map<String, Object> st = service.status(person, call.toString(), Instant.now()).body();
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> recent = (List<Map<String, Object>>) service.list(person, Instant.now()).body()
                .get("recent");
        Map<String, Object> item = recent.stream().filter(m -> call.toString().equals(m.get("id"))).findFirst()
                .orElseThrow();
        ApprovalService.Reply answer = approve(call);

        assertThat(answer.status()).isEqualTo(409);
        if (off) {
            assertThat(st).containsEntry("withdrawn", true).containsEntry("message", ApprovalService.WITHDRAWN_OFF);
            assertThat(item).containsEntry("withdrawn", true).containsEntry("message", ApprovalService.WITHDRAWN_OFF);
            assertThat(answer.body()).containsEntry("error", ApprovalService.WITHDRAWN_OFF);
        } else {
            assertThat(st).doesNotContainKey("withdrawn").containsEntry("message", stoppedCard(reason));
            assertThat(item).doesNotContainKey("withdrawn").containsEntry("message", stoppedCard(reason));
            assertThat(answer.body()).containsEntry("error", stoppedAnswer(reason));
        }
        verify(orchestrator, never()).runApproved(any(), any(), any());
    }

    // ── Values to add (build order step 69) ───────────────────────────────────────────────────────────────

    private static String valueKey(String value) {
        return TestKinds.finance().key(DoorKinds.TARGET, value);
    }

    /** A read of values the request doesn't name, as the gateway holds it: on the request's "Add these?" card. */
    private HoldOutcome addHold(String tool, Map<String, Object> args, String schema, String... values) {
        Map<String, String> toAdd = new LinkedHashMap<>();
        for (String v : values) {
            toAdd.put(valueKey(v), v);
        }
        return addHold(tool, args, schema, toAdd);
    }

    /** The same, with each row to add by its key (data about no one value has {@link AddAnswers#WIDE}). */
    private HoldOutcome addHold(String tool, Map<String, Object> args, String schema, Map<String, String> toAdd) {
        Hop h = hop(CapabilityType.TOOL, tool, args);
        h.setIntentReservation(new IntentReservation(taskId, state, "loop-key", true, toAdd, false, false, tool,
                envelope, 3));
        PolicyEvaluationRequest pdp = PolicyEvaluationRequest.builder().agentName("advisor").action("toolCall")
                .resourceType("Tool").resourceName(tool).serverName("alphavantage").arguments(args)
                .actChain(chain("advisor", true).toClaim())
                .customAttributes(facts("READ", IntentFacts.ADD_OFFERED)).build();
        return holds.hold(new HoldRequest(h, chain("advisor", true), TENANT, "MCP", AGENT_ID, "session-1",
                "corr-add", "advisor", pdp, PolicyEvaluationResult.requireApproval(Set.of(IntentRules.ADD_OFFERED),
                1L), 3, false, schema));
    }

    private UUID addRow(String value) {
        String id = keys.addId(taskId, valueKey(value));
        return rows.values().stream().filter(r -> id.equals(r.getAddKey())).findFirst().orElseThrow().getId();
    }

    private UUID carrier() {
        return rows.values().stream().filter(r -> "ADD".equals(r.getKind()) && r.getArgsEnc() != null).findFirst()
                .orElseThrow().getId();
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> list(Map<String, Object> m, String key) {
        return (List<Map<String, Object>>) m.get(key);
    }

    @Test
    @DisplayName("step 69: a request's values to add share one card, beside its other cards: each value answered on its "
            + "own, the step waiting on them, and no value kept in plain in the stored card")
    @SuppressWarnings("unchecked")
    void addCard() {
        quoteHold("H");
        HoldOutcome o = addHold(BATCH, new HashMap<>(Map.of("symbols", "NVDA,AMD")), BATCH_SCHEMA, "NVDA", "AMD");
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.ADD_ASKED);
        // Both rows are stored with the same second, and rows that tie come back in no fixed order: here the
        // database lists NVDA first.
        UUID amd = addRow("AMD");
        assertThat(rows.get(amd).getCreatedAt()).isEqualTo(rows.get(addRow("NVDA")).getCreatedAt());
        rows.put(amd, rows.remove(amd));
        List<Map<String, Object>> cards = listed();
        assertThat(cards).hasSize(2);
        Map<String, Object> card = cards.stream().filter(c -> "add".equals(c.get("kind"))).findFirst().orElseThrow();
        assertThat(card.get("title")).isEqualTo("Add these companies to your request?");
        // Values asked in one step show in a steady order (by value), whatever order they are stored or named in, and
        // the card is known by its first value's id.
        assertThat(list(card, "values")).extracting(v -> v.get("value")).containsExactly("AMD", "NVDA");
        assertThat(list(card, "values").get(0).get("id")).isEqualTo(card.get("id"))
                .isEqualTo(addRow("AMD").toString());
        assertThat((String) card.get("reason")).contains("NVDA").contains("AMD");
        List<Map<String, Object>> waiting = list(card, "waiting");
        assertThat(waiting).hasSize(1);
        assertThat(((Map<?, ?>) waiting.get(0).get("tool")).get("name")).isEqualTo(BATCH);
        assertThat((List<Object>) waiting.get(0).get("needs")).containsExactlyInAnyOrder("NVDA", "AMD");
        assertThat((List<Object>) waiting.get(0).get("added")).isEmpty();
        assertThat(card.get("answers")).isEqualTo(List.of("approve", "reject"));
        // What the answers do, saying where a waiting step's result shows, as the "continue?" card does.
        assertThat(card.get("meaning")).isEqualTo("Add lets this request use it from now on, and a lookup waiting on "
                + "it runs once when everything it needs is added (its result shows on the approvals page). Don't add "
                + "leaves it out of this request.");
        for (IntentHoldEntity row : rows.values()) {
            assertThat(row.getHoldJson()).doesNotContain("\"NVDA\"").doesNotContain("\"AMD\"");
        }
    }

    @Test
    @DisplayName("Build order step 86: a read about no one company is one row of words on the request's card, named in "
            + "its title and reason; beside a company the card asks about both")
    void addCardWide() {
        String movers = "alphavantage_TOP_GAINERS_LOSERS";
        HoldOutcome o = addHold(movers, new HashMap<>(), "{\"properties\":{}}",
                Map.of(AddAnswers.WIDE, "market-wide data"));
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.ADD_ASKED);
        Map<String, Object> card = listed().stream().filter(c -> "add".equals(c.get("kind"))).findFirst()
                .orElseThrow();
        assertThat(card.get("title")).isEqualTo("Add market-wide data to your request?");
        assertThat(card.get("reason"))
                .isEqualTo("Your request doesn't ask for market-wide data, so you're asked whether to add it.");
        assertThat(list(card, "values")).singleElement().satisfies(v -> assertThat(v)
                .containsEntry("value", "market-wide data").containsEntry("scope", true));

        addHold(BATCH, new HashMap<>(Map.of("symbols", "NVDA")), BATCH_SCHEMA, "NVDA");
        card = listed().stream().filter(c -> "add".equals(c.get("kind"))).findFirst().orElseThrow();
        assertThat(card.get("title")).isEqualTo("Add these to your request?");
        assertThat(card.get("reason")).isEqualTo("Your request doesn't name the company NVDA, so you're asked whether to add it. "
                + "Your request doesn't ask for market-wide data, so you're asked whether to add it.");
        assertThat(list(card, "values")).extracting(v -> v.get("value"), v -> v.get("scope"))
                .containsExactlyInAnyOrder(tuple("NVDA", false), tuple("market-wide data", true));
        assertThat(ApprovalService.addReason(List.of(), null, Wording.NEUTRAL)).as("as before step 86")
                .isEqualTo(ApprovalService.sentence(Wording.NEUTRAL.reason(ReasonCode.ADD_TO_REQUEST, 0,
                        Map.of("tried", "a value")).text()));
    }

    @Test
    @DisplayName("step 69: Add runs the read once: adding one value runs nothing yet; adding the last one it needs runs "
            + "it once, as answered by every rule except the add rule; answering again runs nothing")
    void addRunsTheReadOnce() {
        runs(ApprovedRun.Outcome.DONE, ok());
        addHold(BATCH, new HashMap<>(Map.of("symbols", "NVDA,AMD")), BATCH_SCHEMA, "NVDA", "AMD");
        UUID nvda = addRow("NVDA");
        UUID amd = addRow("AMD");

        ApprovalService.Reply first = approve(nvda);
        assertThat(first.status()).isEqualTo(200);
        assertThat(first.body()).containsEntry("outcome", "added").containsEntry("value", "NVDA");
        assertThat(list(first.body(), "runs")).isEmpty();
        verify(orchestrator, never()).runApproved(any(), any(), any());
        assertThat(status(nvda)).isEqualTo(HoldStatus.APPROVED);

        ApprovalService.Reply last = approve(amd);
        assertThat(last.status()).isEqualTo(200);
        List<Map<String, Object>> ran = list(last.body(), "runs");
        assertThat(ran).hasSize(1);
        assertThat(ran.get(0)).containsEntry("outcome", "done");
        assertThat((String) last.body().get("message")).contains("ran once");
        ArgumentCaptor<ApprovedCall> call = ArgumentCaptor.forClass(ApprovedCall.class);
        verify(orchestrator, times(1)).runApproved(call.capture(), any(), any());
        assertThat(call.getValue().askedBy()).doesNotContain(IntentRules.ADD_OFFERED);
        assertThat(status(carrier())).isEqualTo(HoldStatus.DONE);

        ApprovalService.Reply again = approve(nvda);
        assertThat(again.status()).isEqualTo(409);
        assertThat((String) again.body().get("error")).isEqualTo("This was already added.");
        verify(orchestrator, times(1)).runApproved(any(), any(), any());
        assertThat(listed()).isEmpty();
        assertThat(state.addedCount()).isEqualTo(2);
    }

    @Test
    @DisplayName("Build order step 88: Add runs a read waiting on its value once, at the exact address it read through "
            + "an address template, under the template's own label")
    void addRunsAWaitingTemplateRead() {
        String template = "flights://{flight_number}/status";
        fake.put("ops", template, new ToolLabel(CapabilityType.RESOURCE_TEMPLATE, template, ToolEffect.READ,
                "flight_number", false, null, null, null, false, "n"));
        StoredLabel label = fake.store().deciding(TENANT).byKey(CapabilityType.RESOURCE_TEMPLATE, "ops", template)
                .get(0);
        Hop read = new Hop(CapabilityType.RESOURCE, "ops_flight_status", null, "flights://AI305/status",
                RequestContext.empty());
        read.resolveTemplate("ops", template, Map.of("flight_number", "AI305"));
        read.setTraceId("trace-held");
        read.setTaskRef(new TaskRef(taskId, S256));
        read.setIntentReservation(new IntentReservation(taskId, state, "loop-key", true,
                new LinkedHashMap<>(Map.of(valueKey("AI305"), "AI305")), false, false, "ops_flight_status", envelope,
                3));
        PolicyEvaluationRequest pdp = PolicyEvaluationRequest.builder().agentName("advisor").action("resourceRead")
                .resourceType("Resource").resourceName("ops_flight_status").serverName("ops")
                .actChain(chain("advisor", true).toClaim())
                .customAttributes(facts("READ", IntentFacts.ADD_OFFERED)).build();
        HoldOutcome o = holds.hold(new HoldRequest(read, chain("advisor", true), TENANT, "MCP", AGENT_ID,
                "session-1", "corr-add", "advisor", pdp, PolicyEvaluationResult.requireApproval(
                Set.of(IntentRules.ADD_OFFERED), 1L), 3, false, null));
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.ADD_ASKED);
        UUID row = addRow("AI305");
        assertThat(store.verify(row).hold().envelope().label())
                .isEqualTo(new HoldEnvelope.Label(label.id().toString(), label.version()));

        runs(ApprovedRun.Outcome.DONE, ok());
        ApprovalService.Reply added = approve(row);
        assertThat(added.status()).isEqualTo(200);
        assertThat(added.body()).containsEntry("outcome", "added");
        List<Map<String, Object>> ran = list(added.body(), "runs");
        assertThat(ran).hasSize(1);
        assertThat(ran.get(0)).containsEntry("outcome", "done");
        ArgumentCaptor<Hop> hop = ArgumentCaptor.forClass(Hop.class);
        verify(orchestrator, times(1)).runApproved(any(), hop.capture(), any());
        assertThat(hop.getValue().capabilityType()).isEqualTo(CapabilityType.RESOURCE);
        assertThat(hop.getValue().resourceUri()).isEqualTo("flights://AI305/status");
        assertThat(hop.getValue().labelRead().label().id()).isEqualTo(label.id());
        assertThat(status(row)).isEqualTo(HoldStatus.DONE);
    }

    @Test
    @DisplayName("step 69: Don't add leaves the value out: the step waiting on it never runs, even when its other value "
            + "is added, and the answer's record keeps the value hidden")
    @SuppressWarnings("unchecked")
    void addDeclined() {
        runs(ApprovedRun.Outcome.DONE, ok());
        addHold(BATCH, new HashMap<>(Map.of("symbols", "NVDA,AMD")), BATCH_SCHEMA, "NVDA", "AMD");
        UUID nvda = addRow("NVDA");
        UUID amd = addRow("AMD");
        ApprovalService.Reply no = service.decline(person, nvda.toString(), Instant.now());
        assertThat(no.status()).isEqualTo(200);
        assertThat(no.body()).containsEntry("outcome", "not_added");
        assertThat(status(nvda)).isEqualTo(HoldStatus.REJECTED);
        ApprovalService.Reply yes = approve(amd);
        assertThat(yes.status()).isEqualTo(200);
        assertThat(list(yes.body(), "runs")).isEmpty();
        verify(orchestrator, never()).runApproved(any(), any(), any());
        assertThat(service.approve(person, nvda.toString(), null, Instant.now()).status()).isEqualTo(409);

        ArgumentCaptor<Map<String, Object>> payload = ArgumentCaptor.forClass(Map.class);
        verify(audit, times(2)).recordIntentApprovalNow(any(), eq(AuditEventType.INTENT_HOLD_ANSWERED), any(),
                any(), any(), any(), any(), any(), any(), any(), payload.capture(), any(), any(), any());
        assertThat(payload.getAllValues()).extracting(m -> m.get("answer")).containsExactly("REJECT", "APPROVE");
        assertThat(payload.getAllValues()).allSatisfy(m -> {
            assertThat(m.get("kind")).isEqualTo("ADD");
            assertThat(m.get("value")).isInstanceOf(Map.class);
            assertThat(((Map<String, Object>) m.get("value"))).containsEntry("hidden", "text");
        });
        assertThat(payload.getAllValues().toString()).doesNotContain("NVDA").doesNotContain("AMD");
    }

    @Test
    @DisplayName("step 70: each answer about a value joins the request's record in the order given, and a value left "
            + "out isn't offered again in that request: the step needing it is refused with no new card")
    void addAnswersChained() {
        runs(ApprovedRun.Outcome.DONE, ok());
        addHold(BATCH, new HashMap<>(Map.of("symbols", "NVDA,AMD")), BATCH_SCHEMA, "NVDA", "AMD");
        UUID nvda = addRow("NVDA");
        UUID amd = addRow("AMD");
        assertThat(service.decline(person, nvda.toString(), Instant.now()).status()).isEqualTo(200);
        assertThat(approve(amd).status()).isEqualTo(200);
        GrantChain.Check chain = store.answersChain(taskId);
        assertThat(chain.intact()).isTrue();
        assertThat(chain.answers()).containsExactly(Map.entry(nvda, GrantChain.Answer.NOT_ADDED),
                Map.entry(amd, GrantChain.Answer.ADDED));
        assertThat(rows.get(nvda).getGrantSeq()).isEqualTo(1);
        assertThat(rows.get(amd).getGrantSeq()).isEqualTo(2);
        int stored = rows.size();
        HoldOutcome again = addHold(QUOTE, new HashMap<>(Map.of("symbol", "NVDA")), QUOTE_SCHEMA, "NVDA");
        assertThat(again.result()).isEqualTo(HoldOutcome.Result.ADD_DECLINED);
        assertThat(again.waiting()).isFalse();
        assertThat(rows).as("no new card").hasSize(stored);
        assertThat(listed()).isEmpty();
    }

    @Test
    @DisplayName("step 70: a record of answers changed outside the gateway: Add is refused with a plain reason and "
            + "nothing is added, Don't add still leaves the value out, and no value is offered again")
    void addRecordChanged() {
        addHold(BATCH, new HashMap<>(Map.of("symbols", "NVDA,AMD,TSLA")), BATCH_SCHEMA, "NVDA", "AMD", "TSLA");
        UUID nvda = addRow("NVDA");
        UUID amd = addRow("AMD");
        UUID tsla = addRow("TSLA");
        assertThat(service.decline(person, nvda.toString(), Instant.now()).status()).isEqualTo(200);
        rows.get(nvda).setStatus("PENDING"); // the answer turned back in the database

        ApprovalService.Reply add = approve(amd);
        assertThat(add.status()).isEqualTo(409);
        assertThat(add.body()).containsEntry("error", ApprovalService.ADD_RECORD_CHANGED)
                .containsEntry("stillWaiting", true);
        assertThat(status(amd)).isEqualTo(HoldStatus.PENDING);
        assertThat(rows.get(amd).getGrantLink()).isNull();
        assertThat(state.addedCount()).isZero();
        assertThat(store.answersChain(taskId).intact()).isFalse();

        assertThat(service.decline(person, tsla.toString(), Instant.now()).status()).isEqualTo(200);
        assertThat(status(tsla)).isEqualTo(HoldStatus.REJECTED);
        assertThat(rows.get(tsla).getGrantLink()).as("not joined to a record that doesn't check out").isNull();

        int stored = rows.size();
        HoldOutcome o = addHold(QUOTE, new HashMap<>(Map.of("symbol", "MSFT")), QUOTE_SCHEMA, "MSFT");
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.ADD_RECORD_CHANGED);
        assertThat(rows).as("no new card").hasSize(stored);
        verify(orchestrator, never()).runApproved(any(), any(), any());
    }

    @Test
    @DisplayName("step 69: a value to add has no continue or stop answer; its own words say so")
    void addAnswersOnlyAddOrNot() {
        addHold(QUOTE, new HashMap<>(Map.of("symbol", "NVDA")), QUOTE_SCHEMA, "NVDA");
        UUID nvda = addRow("NVDA");
        ApprovalService.Reply r = service.continueRequest(person, nvda.toString(), null, Instant.now());
        assertThat(r.status()).isEqualTo(409);
        assertThat(service.stop(person, nvda.toString(), Instant.now()).status()).isEqualTo(409);
        assertThat(status(nvda)).isEqualTo(HoldStatus.PENDING);
    }

    @Test
    @DisplayName("step 69: with another reason to ask, the action's own card runs that one action once and adds "
            + "nothing")
    void addWithAnotherReasonAddsNothing() {
        runs(ApprovedRun.Outcome.DONE, ok());
        UUID id = hold(QUOTE, new HashMap<>(Map.of("symbol", "NVDA")), QUOTE_SCHEMA,
                facts("READ", IntentFacts.ADD_OFFERED), chain("advisor", true), false, AGENT_ID,
                IntentRules.ADD_OFFERED, "admin-quotes");
        assertThat(rows.get(id).getKind()).isEqualTo("CALL");
        Map<String, Object> card = onlyCard();
        assertThat(card.get("kind")).isEqualTo("action");
        assertThat(approve(id).status()).isEqualTo(200);
        ArgumentCaptor<ApprovedCall> call = ArgumentCaptor.forClass(ApprovedCall.class);
        verify(orchestrator).runApproved(call.capture(), any(), any());
        assertThat(call.getValue().askedBy()).contains(IntentRules.ADD_OFFERED, "admin-quotes");
        assertThat(store.addLedger(taskId).asked()).isZero();
        assertThat(state.addedCount()).isZero();
    }

    // ── A newer message (build order step 72) ──────────────────────────────────────────────────────────────

    /** The request as the store reads it once the person's newer message ended it. */
    private void endedByNewerMessage() {
        StoredTask ended = new StoredTask(taskId, envelope, "SUPERSEDED", "trace", TaskStore.END_NEWER_MESSAGE);
        when(tasks.check(eq(taskId), eq(S256), eq(SUB), eq(IDP), eq(TENANT), any(), anyBoolean()))
                .thenReturn(new TaskCheck(TaskCheck.Result.SUPERSEDED, ended));
        when(tasks.check(eq(taskId), eq(S256), eq(SUB), eq(IDP), eq(TENANT), any(), any(TaskStore.Use.class), any()))
                .thenAnswer(inv -> new TaskCheck(inv.getArgument(6) == TaskStore.Use.APPROVED_EXACT_ACTION
                        ? TaskCheck.Result.VALID : TaskCheck.Result.SUPERSEDED, ended));
    }

    @Test
    @DisplayName("step 72: after the person's newer message, a waiting exact action of the old request still runs "
            + "once when approved, checked as an approved exact action")
    void exactActionRunsAfterNewerMessage() {
        UUID id = quoteHold();
        endedByNewerMessage();
        runs(ApprovedRun.Outcome.DONE, ok());

        ApprovalService.Reply r = approve(id);

        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body()).containsEntry("outcome", "done");
        assertThat(status(id)).isEqualTo(HoldStatus.DONE);
        verify(tasks).check(eq(taskId), eq(S256), eq(SUB), eq(IDP), eq(TENANT), any(),
                eq(TaskStore.Use.APPROVED_EXACT_ACTION), any());
        ArgumentCaptor<Hop> hop = ArgumentCaptor.forClass(Hop.class);
        verify(orchestrator).runApproved(any(), hop.capture(), any());
        assertThat(hop.getValue().exactApprovedAction()).as("its step is checked as the approved action").isTrue();
        assertThat(approve(id).status()).as("once").isEqualTo(409);
    }

    @Test
    @DisplayName("step 72: after the person's newer message, a \"continue?\" question of the old request is closed as "
            + "no longer needed when answered, and says so; nothing runs")
    void questionNoLongerNeeded() {
        UUID q = questionWithCall(false);
        endedByNewerMessage();

        ApprovalService.Reply r = service.continueRequest(person, q.toString(), null, Instant.now());

        assertThat(r.status()).isEqualTo(409);
        assertThat(r.body()).containsEntry("error",
                "This is no longer needed: your newer message ended this request, so it won't run.");
        assertThat(status(q)).isEqualTo(HoldStatus.CANCELLED);
        assertThat(rows.get(q).getStatusReason()).isEqualTo(StoredHold.WITHDRAWN_NO_LONGER_NEEDED);
        assertThat(service.status(person, q.toString(), Instant.now()).body())
                .containsEntry("withdrawnBy", "newer-message");
        verify(orchestrator, never()).runApproved(any(), any(), any());
    }

    @Test
    @DisplayName("step 72: 'Stop the request' on a question of a request the person's newer message ended closes the "
            + "question as no longer needed: nothing is stopped, and the request's exact action still waits")
    void stopAfterNewerMessage() {
        UUID call = quoteHold();
        UUID q = question();
        endedByNewerMessage();

        ApprovalService.Reply r = service.stop(person, q.toString(), Instant.now());

        assertThat(r.status()).isEqualTo(409);
        assertThat(r.body()).containsEntry("error",
                "This is no longer needed: your newer message ended this request, so it won't run.");
        assertThat(status(q)).isEqualTo(HoldStatus.CANCELLED);
        assertThat(rows.get(q).getStatusReason()).isEqualTo(StoredHold.WITHDRAWN_NO_LONGER_NEEDED);
        assertThat(status(call)).as("its exact action keeps waiting").isEqualTo(HoldStatus.PENDING);
        assertThat(state.isStopped()).isFalse();
        verify(tasks, never()).stop(any(), any(), any());
    }

    @Test
    @DisplayName("step 72: a card replaced by the person's newer request reads as replaced, and answering it says to "
            + "answer the newer card")
    void replacedCard() {
        UUID id = quoteHold();
        rows.get(id).setStatus(HoldStatus.CANCELLED.name());
        rows.get(id).setStatusReason(StoredHold.WITHDRAWN_REPLACED);

        assertThat(service.status(person, id.toString(), Instant.now()).body())
                .containsEntry("withdrawnBy", "replaced");
        ApprovalService.Reply r = approve(id);
        assertThat(r.status()).isEqualTo(409);
        assertThat(r.body()).containsEntry("error",
                "Your newer request replaced this, so it won't run. Answer the newer card instead.");
        verify(orchestrator, never()).runApproved(any(), any(), any());
    }
}
