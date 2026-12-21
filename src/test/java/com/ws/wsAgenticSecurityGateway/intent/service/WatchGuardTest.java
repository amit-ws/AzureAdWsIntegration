package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.common.crypto.TestCrypto;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.setup.TestLabels;
import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.audit.service.RunStamp;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldRequest;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentReservation;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskRef;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.run.RunOrigin;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestContext;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import com.ws.wsAgenticSecurityGateway.sts.model.Principal;
import com.ws.wsAgenticSecurityGateway.support.Steps;
import com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Watch only's card rules (engine plan M0b, step 7). A Watch only step never holds and is never refused by a card: it
 * follows Off. Its request's waiting cards are withdrawn at its first Watch only step, with Off's code and text, but the
 * request isn't stopped. Every tool call a Watch only step sends is kept with its task, so that under On no card is
 * made for it and no approved card runs it again.
 */
class WatchGuardTest {

    private static final String TENANT = "amitdev.local";
    private static final String SUB = "person-sub";
    private static final String IDP = "http://localhost:8180/realms/ws-gateway";
    private static final String S256 = CanonicalJson.s256("the task's canonical bytes");
    private static final String QUOTE = "alphavantage_GLOBAL_QUOTE";
    private static final String ORDER = "broker_place_order";
    private static final String WITHDRAWN = "Withdrawn: the request ran a step in Watch only";

    private IntentProperties props;
    private FakeHoldStore store;
    private TaskStateRegistry registry;
    private GatewayAuditService audit;
    private HoldService service;
    private UUID taskId;
    private TaskState state;
    private TaskEnvelope envelope;
    private ListAppender<ILoggingEvent> logs;

    @BeforeEach
    void setUp() {
        props = new IntentProperties();
        store = new FakeHoldStore(props);
        registry = new TaskStateRegistry(props);
        ToolLabelCatalog labels = TestLabels.fake()
                .put("server", QUOTE, new ToolLabel(CapabilityType.TOOL, QUOTE,
                        ToolEffect.READ, "symbol", false, null, null, null, false, "n"))
                .put("server", ORDER, new ToolLabel(CapabilityType.TOOL, ORDER,
                        ToolEffect.WRITE, "symbol", false, "side", "quantity", null, false, "n"))
                .catalog();
        HoldKeys keys = TestHoldKeys.of(TestCrypto.crypto(), TENANT);
        audit = mock(GatewayAuditService.class);
        service = new HoldService(props, store, keys, registry, labels, audit);
        service.setKinds(TestKinds.financeEverywhere());
        newTask();
        logs = new ListAppender<>();
        logs.start();
        ((Logger) LoggerFactory.getLogger(HoldService.class)).addAppender(logs);
    }

    @AfterEach
    void tearDown() {
        ((Logger) LoggerFactory.getLogger(HoldService.class)).detachAppender(logs);
    }

    private void newTask() {
        taskId = UUID.randomUUID();
        long exp = Instant.now().getEpochSecond() + 900;
        state = registry.register(taskId, Instant.ofEpochSecond(exp));
        TaskSpec spec = TaskFixtures.spec(TaskMode.READ, false, List.of(), null, null, false, null,
                new CaptureInfo(CaptureMethod.MODEL, null, "m", "h", "p", "v"));
        envelope = new TaskEnvelope(1, taskId.toString(), TENANT,
                new TaskEnvelope.Owner(SUB, IDP, "agent-console", "person@example.com"), "turn", "w", spec,
                exp - 900, exp);
    }

    /** A step of the task, in the given state and the tenant, with a valid reservation. */
    private Hop hop(IntentMode mode, CapabilityType type, String name, Map<String, Object> args) {
        Hop h = new Hop(type, name, args, null, RequestContext.empty());
        h.resolve("server", name);
        h.setTraceId("trace-1");
        h.setTaskRef(new TaskRef(taskId, S256));
        h.setIntentReservation(new IntentReservation(taskId, state, "loop-key", true, Map.of(), false, false, name,
                envelope));
        return Steps.stamp(h, mode, TENANT);
    }

    private static Map<String, Object> args(Object... kv) {
        Map<String, Object> m = new HashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            m.put((String) kv[i], kv[i + 1]);
        }
        return m;
    }

    private Map<String, Object> facts(String... trueFacts) {
        Map<String, Object> f = new HashMap<>();
        f.put(IntentFacts.ON, true);
        f.put(IntentFacts.TASK_VALID, true);
        f.put(IntentFacts.TASK_ID, taskId.toString());
        for (String t : trueFacts) {
            f.put(t, true);
        }
        return f;
    }

    private HoldRequest request(Hop hop, Map<String, Object> facts, String... askedBy) {
        return withSchema(hop, facts, null, askedBy);
    }

    private HoldRequest withSchema(Hop hop, Map<String, Object> facts, String inputSchema, String... askedBy) {
        PolicyEvaluationRequest pdp = PolicyEvaluationRequest.builder().agentName("advisor").action("toolCall")
                .resourceName(hop.publicName()).customAttributes(facts).build();
        Set<String> asked = askedBy.length == 0 ? Set.of("ask-rule") : Set.of(askedBy);
        return new HoldRequest(hop, chain(), TENANT, "MCP", null, "session-1", "corr-1", "advisor", pdp,
                PolicyEvaluationResult.requireApproval(asked, 1L), 3, false, inputSchema);
    }

    private static ActChain chain() {
        return new ActChain(List.of(Principal.human(SUB, "person", IDP, true),
                Principal.agent("id-advisor", "advisor", "KEYCLOAK", true)));
    }

    /** The order On holds: a change in a research request. */
    private HoldOutcome holdOrder(IntentMode mode, Map<String, Object> args) {
        return service.hold(request(hop(mode, CapabilityType.TOOL, ORDER, args),
                facts(IntentFacts.CHANGE_IN_READ_ONLY)));
    }

    /** A step over the allowance, asked for by the call-budget rule alone: the "continue?" question. */
    private HoldOutcome overBudget(Map<String, Object> args) {
        return service.hold(request(hop(IntentMode.ON, CapabilityType.TOOL, QUOTE, args),
                facts(IntentFacts.BUDGET_REACHED), IntentRules.CALL_BUDGET));
    }

    private static Map<String, Object> order() {
        return args("symbol", "TSLA", "side", "BUY", "quantity", 10);
    }

    private void verifyWithdrawnRecords(int n, UUID run) {
        verify(audit, times(n)).auditIntentHold(eq(AuditEventType.INTENT_HOLD_WITHDRAWN), eq(TENANT), any(), any(),
                any(), any(), any(), any(), any(), any(), any(), any(), eq(WITHDRAWN), any(), any(),
                eq(new RunStamp(run, "WATCH")));
    }

    // ── A Watch only step is never held ───────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("a Watch only step is never held and never refused by a card: Off's reply, nothing stored or recorded")
    void neverHeld() {
        UUID onCard = holdOrder(IntentMode.ON, order()).holdId();
        clearInvocations(audit);
        Hop watch = hop(IntentMode.WATCH, CapabilityType.TOOL, ORDER, order());

        HoldOutcome o = service.hold(request(watch, facts(IntentFacts.CHANGE_IN_READ_ONLY)));
        Optional<HoldOutcome> prior = service.priorHold(request(watch, facts()));

        assertThat(o.result()).isEqualTo(HoldOutcome.Result.OFF);
        assertThat(prior).as("the same call as a waiting card still goes ahead, as in Off").isEmpty();
        assertThat(store.created).hasSize(1);
        assertThat(store.rows.get(onCard).status()).isEqualTo(HoldStatus.PENDING);
        verify(audit, never()).auditIntentHold(any(), any(), any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), any(), any(), any(), any());
    }

    // ── The request's first Watch only step ──────────────────────────────────────────────────────────────

    @Test
    @DisplayName("the first Watch only step withdraws the waiting card and question with Off's code, records each "
            + "under the run, and doesn't stop the request; the next one withdraws nothing")
    void firstStepWithdraws() {
        UUID card = holdOrder(IntentMode.ON, order()).holdId();
        UUID question = overBudget(args("symbol", "F")).holdId();
        assertThat(state.budgetQuestionPending()).isTrue();
        UUID run = UUID.randomUUID();
        Hop watch = hop(IntentMode.WATCH, CapabilityType.TOOL, QUOTE, args("symbol", "TSLA"));
        watch.setRun(run, RunOrigin.CONSOLE);

        service.firstWatchStep(watch, Instant.now());

        assertThat(store.rows.get(card).status()).isEqualTo(HoldStatus.CANCELLED);
        assertThat(store.rows.get(card).withdrawnForIntentOff()).as("Off's code, so every screen says Off's words")
                .isTrue();
        assertThat(store.rows.get(question).withdrawnForIntentOff()).isTrue();
        assertThat(state.budgetQuestionPending()).isFalse();
        assertThat(state.isStopped()).as("Watch only never stops the request").isFalse();
        verifyWithdrawnRecords(2, run);

        service.firstWatchStep(hop(IntentMode.WATCH, CapabilityType.TOOL, QUOTE, args()), Instant.now());
        verifyWithdrawnRecords(2, run);
    }

    @Test
    @DisplayName("a card made under On after a Watch only step is withdrawn again by the next Watch only step, as no "
            + "card of a request outlives an Off step of it")
    void newCardRearms() {
        UUID run = UUID.randomUUID();
        Hop first = hop(IntentMode.WATCH, CapabilityType.TOOL, QUOTE, args());
        first.setRun(run, RunOrigin.CONSOLE);
        service.firstWatchStep(first, Instant.now());

        UUID card = holdOrder(IntentMode.ON, order()).holdId();
        assertThat(store.rows.get(card).status()).isEqualTo(HoldStatus.PENDING);
        Hop next = hop(IntentMode.WATCH, CapabilityType.TOOL, QUOTE, args());
        next.setRun(run, RunOrigin.CONSOLE);
        service.firstWatchStep(next, Instant.now());

        assertThat(store.rows.get(card).withdrawnForIntentOff()).isTrue();
        verifyWithdrawnRecords(1, run);
    }

    @Test
    @DisplayName("a 'continue?' question raised under On after a Watch only step is withdrawn again by the next Watch "
            + "only step, as a card is")
    void newQuestionRearms() {
        UUID run = UUID.randomUUID();
        Hop first = hop(IntentMode.WATCH, CapabilityType.TOOL, QUOTE, args());
        first.setRun(run, RunOrigin.CONSOLE);
        service.firstWatchStep(first, Instant.now());

        UUID question = overBudget(args("symbol", "F")).holdId();
        assertThat(store.rows.get(question).status()).isEqualTo(HoldStatus.PENDING);
        assertThat(state.budgetQuestionPending()).isTrue();
        Hop next = hop(IntentMode.WATCH, CapabilityType.TOOL, QUOTE, args());
        next.setRun(run, RunOrigin.CONSOLE);
        service.firstWatchStep(next, Instant.now());

        assertThat(store.rows.get(question).withdrawnForIntentOff()).isTrue();
        assertThat(state.budgetQuestionPending()).isFalse();
        assertThat(state.isStopped()).isFalse();
        verifyWithdrawnRecords(1, run);
    }

    @Test
    @DisplayName("only a Watch only step withdraws: an Off step goes through its run, an On step leaves cards alone")
    void onlyWatchWithdraws() {
        UUID card = holdOrder(IntentMode.ON, order()).holdId();
        service.firstWatchStep(hop(IntentMode.OFF, CapabilityType.TOOL, QUOTE, args()), Instant.now());
        service.firstWatchStep(hop(IntentMode.ON, CapabilityType.TOOL, QUOTE, args()), Instant.now());
        service.firstWatchStep(null, Instant.now());
        assertThat(store.rows.get(card).status()).isEqualTo(HoldStatus.PENDING);
        assertThat(state.firstWatchWithdraw()).as("still armed for the first Watch only step").isTrue();
    }

    @Test
    @DisplayName("a request whose task lapsed while it ran: its first Watch only step still withdraws its cards")
    void lapsedTaskWithdraws() {
        UUID card = holdOrder(IntentMode.ON, order()).holdId();
        Hop watch = hop(IntentMode.WATCH, CapabilityType.TOOL, QUOTE, args());
        watch.setIntentReservation(null); // the task check said EXPIRED: no reservation, only the envelope it carried
        watch.setLapsedTask(envelope);

        service.firstWatchStep(watch, Instant.now());

        assertThat(store.rows.get(card).withdrawnForIntentOff()).isTrue();
        assertThat(state.isStopped()).isFalse();
    }

    // ── The calls Watch only sent ────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("under On, a call a Watch only step already sent gets no card: refused, no reference, and said plainly")
    void sentCallGetsNoCard() {
        service.noteWatchSent(hop(IntentMode.WATCH, CapabilityType.TOOL, ORDER, order()), null);

        HoldOutcome same = holdOrder(IntentMode.ON, order());
        HoldOutcome other = holdOrder(IntentMode.ON, args("symbol", "TSLA", "side", "BUY", "quantity", 11));

        assertThat(same.result()).isEqualTo(HoldOutcome.Result.ALREADY_HANDLED);
        assertThat(same.waiting()).isFalse();
        assertThat(same.holdId()).as("no card exists, so there is no reference").isNull();
        assertThat(same.detail()).isEqualTo(HoldService.WATCH_SENT).doesNotContain("ref");
        assertThat(other.result()).as("a different order is held as usual").isEqualTo(HoldOutcome.Result.HELD);
        assertThat(store.created).hasSize(1);
    }

    @Test
    @DisplayName("only a Watch only tool call is kept: Off and On calls, and Watch only agent skills, are not")
    void onlyWatchToolsKept() {
        service.noteWatchSent(hop(IntentMode.OFF, CapabilityType.TOOL, ORDER, order()), null);
        service.noteWatchSent(hop(IntentMode.ON, CapabilityType.TOOL, ORDER, order()), null);
        service.noteWatchSent(hop(IntentMode.WATCH, CapabilityType.SKILL, ORDER, order()), null);
        service.noteWatchSent(null, null);

        assertThat(holdOrder(IntentMode.ON, order()).result()).isEqualTo(HoldOutcome.Result.HELD);
    }

    @Test
    @DisplayName("the kept call is keyed exactly as a card keys it: the tool's registered inputs, and its own task")
    void keptAsACardKeysIt() {
        String schema = "{\"type\":\"object\",\"properties\":{\"symbol\":{\"type\":\"string\"},"
                + "\"side\":{\"type\":\"string\"},\"quantity\":{\"type\":\"integer\"}}}";
        service.noteWatchSent(hop(IntentMode.WATCH, CapabilityType.TOOL, ORDER, order()), schema);

        HoldOutcome same = service.hold(withSchema(hop(IntentMode.ON, CapabilityType.TOOL, ORDER, order()),
                facts(IntentFacts.CHANGE_IN_READ_ONLY), schema));
        assertThat(same.result()).isEqualTo(HoldOutcome.Result.ALREADY_HANDLED);

        newTask();
        assertThat(holdOrder(IntentMode.ON, order()).result()).as("another request's call is its own")
                .isEqualTo(HoldOutcome.Result.HELD);
    }

    @Test
    @DisplayName("a call a Watch only step sent after its card was made: approving the card withdraws it (Off's code) "
            + "instead of running it, and records why")
    void approvedCardOfSentCallWithdrawn() {
        UUID card = holdOrder(IntentMode.ON, order()).holdId(); // On made the card before the Watch only step sent it
        UUID run = UUID.randomUUID();
        Hop watch = hop(IntentMode.WATCH, CapabilityType.TOOL, ORDER, order());
        watch.setRun(run, RunOrigin.CONSOLE);
        service.noteWatchSent(watch, null);

        HoldService.Claim claim = service.claimForRun(new HoldCheck(HoldCheck.Result.VALID, store.rows.get(card)),
                state, Instant.now());

        assertThat(claim).isEqualTo(HoldService.Claim.LOST);
        assertThat(store.rows.get(card).status()).as("never running").isEqualTo(HoldStatus.CANCELLED);
        assertThat(store.rows.get(card).withdrawnForIntentOff()).isTrue();
        verify(audit).auditIntentHold(eq(AuditEventType.INTENT_HOLD_WITHDRAWN), eq(TENANT), any(), any(), any(), any(),
                eq(ORDER), any(), any(), any(), any(), any(), eq(WITHDRAWN), any(), any(),
                eq(new RunStamp(null, "WATCH")));
    }

    @Test
    @DisplayName("a 'continue?' question carrying a call a Watch only step sent: Continue withdraws it, and the "
            + "question is closed")
    void questionOfSentCallWithdrawn() {
        Map<String, Object> call = args("symbol", "F");
        UUID question = overBudget(call).holdId();
        service.noteWatchSent(hop(IntentMode.WATCH, CapabilityType.TOOL, QUOTE, call), null);

        HoldService.Claim claim = service.claimForRun(new HoldCheck(HoldCheck.Result.VALID,
                store.rows.get(question)), state, Instant.now());

        assertThat(claim).isEqualTo(HoldService.Claim.LOST);
        assertThat(store.rows.get(question).withdrawnForIntentOff()).isTrue();
        assertThat(state.budgetQuestionPending()).isFalse();
        assertThat(state.allowanceGrants()).as("nothing granted").isZero();
    }

    @Test
    @DisplayName("a call sent after the request's task lapsed is still kept, with the task it was sent for")
    void lapsedTaskStillKept() {
        Hop watch = hop(IntentMode.WATCH, CapabilityType.TOOL, ORDER, order());
        watch.setIntentReservation(null);
        watch.setLapsedTask(envelope);

        service.noteWatchSent(watch, null);

        assertThat(holdOrder(IntentMode.ON, order()).result()).isEqualTo(HoldOutcome.Result.ALREADY_HANDLED);
    }

    @Test
    @DisplayName("step 69: the values a Watch only step would have asked the person to add are kept, keyed as their "
            + "rows would be, so later Watch only steps count them as asked and waiting; On never counts them, and "
            + "nothing but a would-be new card keeps any")
    void valuesWouldHaveBeenAskedAreKept() {
        Hop watch = hop(IntentMode.WATCH, CapabilityType.TOOL, QUOTE, args("symbol", "GM"));
        watch.setIntentReservation(new IntentReservation(taskId, state, "loop-key", true, Map.of("GM", "GM", "F", "F"),
                false, false, QUOTE, envelope, 3));
        service.noteWatchAsked(watch, would("ADD_ASKED"));

        assertThat(state.watchAsked()).hasSize(2);
        AddAnswers inWatch = service.answersFor(taskId, state, true);
        assertThat(inWatch.asked("GM")).isTrue();
        assertThat(inWatch.asked("F")).isTrue();
        assertThat(inWatch.asked("TM")).isFalse();
        assertThat(inWatch.added("GM")).as("asked, never added").isFalse();
        assertThat(inWatch.askedCount()).isEqualTo(2);
        AddAnswers inOn = service.answersFor(taskId, state, false);
        assertThat(inOn.asked("GM")).as("On counts only its own cards").isFalse();
        assertThat(inOn.askedCount()).isZero();

        Hop other = hop(IntentMode.WATCH, CapabilityType.TOOL, QUOTE, args("symbol", "TM"));
        other.setIntentReservation(new IntentReservation(taskId, state, "loop-key", true, Map.of("TM", "TM"),
                false, false, QUOTE, envelope, 3));
        service.noteWatchAsked(other, would("ADD_WAITING"));
        service.noteWatchAsked(other, would("ADD_LIMIT"));
        service.noteWatchAsked(other, null);
        Hop on = hop(IntentMode.ON, CapabilityType.TOOL, QUOTE, args("symbol", "TM"));
        on.setIntentReservation(other.intentReservation());
        service.noteWatchAsked(on, would("ADD_ASKED"));
        assertThat(state.watchAsked()).as("only a Watch only step that would have made a card keeps values")
                .hasSize(2);
        assertThat(service.answersFor(taskId, state, true).askedCount()).isEqualTo(2);
    }

    private static com.ws.wsAgenticSecurityGateway.intent.model.WouldHave would(String hold) {
        return new com.ws.wsAgenticSecurityGateway.intent.model.WouldHave("REQUIRE_APPROVAL", IntentRules.ADD_OFFERED,
                null, 0, hold, "ADD_ASKED".equals(hold) || "ADD_WAITING".equals(hold) ? "ADD" : null);
    }

    @Test
    @DisplayName("a request keeps at most a set number of Watch only calls; past it, one warning, and the step goes on")
    void keptCallsCapped() {
        for (int i = 0; i < TaskState.MAX_WATCH_SENT; i++) {
            assertThat(state.noteWatchSent("call-" + i)).isTrue();
        }
        assertThat(state.noteWatchSent("call-0")).as("one already kept stays kept").isTrue();
        assertThat(state.noteWatchSent("one-too-many")).isFalse();
        assertThat(state.watchSent("one-too-many")).isFalse();

        service.noteWatchSent(hop(IntentMode.WATCH, CapabilityType.TOOL, ORDER, order()), null);
        service.noteWatchSent(hop(IntentMode.WATCH, CapabilityType.TOOL, ORDER, args("symbol", "GM")), null);

        assertThat(logs.list).filteredOn(e -> e.getLevel() == Level.WARN).singleElement()
                .satisfies(e -> assertThat(e.getFormattedMessage()).contains("Watch only")
                        .contains(String.valueOf(TaskState.MAX_WATCH_SENT)));
    }

    @Test
    @DisplayName("step 69: a request keeps at most a set number of values Watch only would have asked about; past it, "
            + "one warning, the step goes on, and the ones kept still count")
    void keptValuesCapped() {
        java.util.List<String> ids = new java.util.ArrayList<>();
        for (int i = 0; i < TaskState.MAX_WATCH_SENT; i++) {
            ids.add("value-" + i);
        }
        assertThat(state.noteWatchAsked(ids)).isTrue();
        assertThat(state.noteWatchAsked(List.of("value-0"))).as("one already kept stays kept").isTrue();
        assertThat(state.noteWatchAsked(List.of("one-too-many"))).isFalse();
        assertThat(state.watchAsked()).hasSize(TaskState.MAX_WATCH_SENT).doesNotContain("one-too-many");

        Hop watch = hop(IntentMode.WATCH, CapabilityType.TOOL, QUOTE, args("symbol", "GM"));
        watch.setIntentReservation(new IntentReservation(taskId, state, "loop-key", true, Map.of("GM", "GM", "F", "F"),
                false, false, QUOTE, envelope, 3));
        service.noteWatchAsked(watch, would("ADD_ASKED"));
        service.noteWatchAsked(watch, would("ADD_ASKED"));

        assertThat(state.watchAsked()).hasSize(TaskState.MAX_WATCH_SENT);
        assertThat(logs.list).filteredOn(e -> e.getLevel() == Level.WARN).singleElement()
                .satisfies(e -> assertThat(e.getFormattedMessage()).contains("Watch only")
                        .contains(String.valueOf(TaskState.MAX_WATCH_SENT)));
    }
}
