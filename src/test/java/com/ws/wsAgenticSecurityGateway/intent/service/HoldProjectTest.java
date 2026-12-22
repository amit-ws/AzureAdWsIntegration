package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.common.crypto.TestCrypto;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.setup.TestLabels;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCard;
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
import com.ws.wsAgenticSecurityGateway.intent.model.WouldHave;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestContext;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import com.ws.wsAgenticSecurityGateway.sts.model.Principal;
import com.ws.wsAgenticSecurityGateway.support.Steps;
import com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Consumer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * What On's hold would have made of a Watch only step's answer (engine plan M0b, step 7), worked out read-only. For
 * every outcome On's hold can reach, the projection gives the same result and card as On's own decision on the same
 * call in the same state, while it takes no card, expires nothing and records nothing.
 */
class HoldProjectTest {

    private static final String TENANT = "amitdev.local";
    private static final String SUB = "person-sub";
    private static final String IDP = "http://localhost:8180/realms/ws-gateway";
    private static final String S256 = CanonicalJson.s256("the task's canonical bytes");
    private static final String QUOTE = "alphavantage_GLOBAL_QUOTE";
    private static final String ORDER = "broker_place_order";

    private IntentProperties props;
    private FakeHoldStore store;
    private TaskStateRegistry registry;
    private GatewayAuditService audit;
    private HoldService service;
    private UUID taskId;
    private TaskState state;
    private TaskEnvelope envelope;

    @BeforeEach
    void setUp() {
        props = new IntentProperties();
        props.setMaxPendingHoldsPerTask(3);
        props.setMaxHoldsPerTask(5);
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

    private Hop hop(IntentMode mode, CapabilityType type, String name, Map<String, Object> args) {
        Hop h = new Hop(type, name, args, null, RequestContext.empty());
        h.resolve("server", name);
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

    private HoldRequest asked(Hop hop, Map<String, Object> facts, String... askedBy) {
        PolicyEvaluationRequest pdp = PolicyEvaluationRequest.builder().agentName("advisor").action("toolCall")
                .resourceName(hop.publicName()).customAttributes(facts).build();
        Set<String> asked = askedBy.length == 0 ? Set.of("ask-rule") : Set.of(askedBy);
        return new HoldRequest(hop, chain(), TENANT, "MCP", null, "session-1", "corr-1", "advisor", pdp,
                PolicyEvaluationResult.requireApproval(asked, 1L), 3, false, null);
    }

    private HoldRequest allowed(Hop hop) {
        PolicyEvaluationRequest pdp = PolicyEvaluationRequest.builder().agentName("advisor").action("toolCall")
                .resourceName(hop.publicName()).customAttributes(facts()).build();
        return new HoldRequest(hop, chain(), TENANT, "MCP", null, "session-1", "corr-2", "advisor", pdp,
                PolicyEvaluationResult.allow(Set.of("permit"), 1L), 4, false, null);
    }

    private static ActChain chain() {
        return new ActChain(List.of(Principal.human(SUB, "person", IDP, true),
                Principal.agent("id-advisor", "advisor", "KEYCLOAK", true)));
    }

    private static Map<String, Object> order(int quantity) {
        return args("symbol", "TSLA", "side", "BUY", "quantity", quantity);
    }

    /** On holds this order (a change in a research request) and returns its card's id. */
    private UUID onCard(int quantity) {
        HoldOutcome o = service.hold(asked(hop(IntentMode.ON, CapabilityType.TOOL, ORDER, order(quantity)),
                facts(IntentFacts.CHANGE_IN_READ_ONLY)));
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.HELD);
        return o.holdId();
    }

    /** The store's rows, as they are now (to check that a projection changed none). */
    private Map<UUID, StoredHold> snapshot() {
        return new LinkedHashMap<>(store.rows);
    }

    /**
     * Sets up a state, projects a Watch only step's answer read-only, then lets On decide the same call in the same
     * state: both must agree on the result and the card, and the projection must change nothing.
     */
    private void agrees(String what, Consumer<HoldProjectTest> setup, HoldRequestMaker maker,
                        HoldOutcome.Result expected, HoldCard expectedCard) {
        setUp();
        setup.accept(this);
        Map<UUID, StoredHold> before = snapshot();
        int createdBefore = store.created.size();
        boolean questionBefore = state.budgetQuestionPending();

        WouldHave.Projection p = service.project(maker.make(this, IntentMode.WATCH));

        assertThat(p.result()).as("%s: projected", what).isEqualTo(expected);
        assertThat(p.card()).as("%s: projected card", what).isEqualTo(expectedCard);
        assertThat(store.rows).as("%s: the projection changed no card", what).isEqualTo(before);
        assertThat(store.created).as("%s: and took none", what).hasSize(createdBefore);
        assertThat(state.budgetQuestionPending()).as("%s: nor the question's flag", what).isEqualTo(questionBefore);

        HoldOutcome real = service.hold(maker.make(this, IntentMode.ON));
        assertThat(real.result()).as("%s: On's own decision", what).isEqualTo(expected);
        if (real.result() == HoldOutcome.Result.HELD) {
            assertThat(store.created.get(store.created.size() - 1).card()).as("%s: On's card", what)
                    .isEqualTo(expectedCard);
        }
    }

    @FunctionalInterface
    private interface HoldRequestMaker {
        HoldRequest make(HoldProjectTest t, IntentMode mode);
    }

    private static HoldRequestMaker orderAsked(int quantity, String... trueFacts) {
        return (t, mode) -> t.asked(t.hop(mode, CapabilityType.TOOL, ORDER, order(quantity)), t.facts(trueFacts));
    }

    @Test
    @DisplayName("for every outcome On's hold reaches, the read-only projection gives On's result and card")
    void projectionMatchesOn() {
        agrees("a new held order", t -> { }, orderAsked(1, IntentFacts.CHANGE_IN_READ_ONLY),
                HoldOutcome.Result.HELD, HoldCard.CHANGE_IN_RESEARCH);
        agrees("an approval rule alone", t -> { }, orderAsked(1), HoldOutcome.Result.HELD, HoldCard.POLICY);
        agrees("the same order while its card waits", t -> t.onCard(1), orderAsked(1, IntentFacts.CHANGE_IN_READ_ONLY),
                HoldOutcome.Result.SAME, HoldCard.CHANGE_IN_RESEARCH);
        agrees("the same order after its card ran", t -> t.store.set(t.onCard(1), HoldStatus.DONE, null),
                orderAsked(1, IntentFacts.CHANGE_IN_READ_ONLY), HoldOutcome.Result.ALREADY_HANDLED,
                HoldCard.CHANGE_IN_RESEARCH);
        agrees("the same order after it was declined", t -> t.store.set(t.onCard(1), HoldStatus.REJECTED, null),
                orderAsked(1, IntentFacts.CHANGE_IN_READ_ONLY), HoldOutcome.Result.DECLINED,
                HoldCard.CHANGE_IN_RESEARCH);
        agrees("the same order after its card was withdrawn",
                t -> t.store.withdraw(t.onCard(1), StoredHold.WITHDRAWN_INTENT_OFF, Instant.now()),
                orderAsked(1, IntentFacts.CHANGE_IN_READ_ONLY), HoldOutcome.Result.CANCELLED,
                HoldCard.CHANGE_IN_RESEARCH);
        agrees("a stopped request", t -> t.state.markStopped(TaskStore.STOP_PERSON),
                orderAsked(1, IntentFacts.CHANGE_IN_READ_ONLY), HoldOutcome.Result.CANCELLED, null);
        agrees("a call a Watch only step already sent",
                t -> t.service.noteWatchSent(t.hop(IntentMode.WATCH, CapabilityType.TOOL, ORDER, order(1)), null),
                orderAsked(1, IntentFacts.CHANGE_IN_READ_ONLY), HoldOutcome.Result.ALREADY_HANDLED, null);
        agrees("a blocking fact", t -> { }, orderAsked(1, IntentFacts.OFF_TASK, IntentFacts.CHANGE_IN_READ_ONLY),
                HoldOutcome.Result.DENY_FACT, null);
        agrees("no valid task", t -> { }, (t, mode) -> {
            Hop h = t.hop(mode, CapabilityType.TOOL, ORDER, order(1));
            h.setIntentReservation(null);
            return t.asked(h, t.facts(IntentFacts.CHANGE_IN_READ_ONLY));
        }, HoldOutcome.Result.NO_TASK, null);
        // Build order step 87: work handed to another agent waits like a tool call; since build order step 88 a
        // prompt and a resource read do too.
        agrees("work handed to another agent", t -> { }, (t, mode) -> t.asked(t.hop(mode, CapabilityType.SKILL,
                "news.sentiment", args("input", "x")), t.facts()), HoldOutcome.Result.HELD, HoldCard.POLICY);
        agrees("a handover asked by the handover rule", t -> { }, (t, mode) -> t.asked(t.hop(mode,
                CapabilityType.SKILL, "refunds.refund", args("input", "refund order 1042")),
                t.facts(IntentFacts.HANDOVER_ASK), IntentRules.HANDOVER_ASK), HoldOutcome.Result.HELD,
                HoldCard.HANDOVER);
        agrees("a handover a Watch only step already sent", t -> t.service.noteWatchSent(t.hop(IntentMode.WATCH,
                CapabilityType.SKILL, "refunds.refund", args("input", "refund order 1042")), null),
                (t, mode) -> t.asked(t.hop(mode, CapabilityType.SKILL, "refunds.refund",
                        args("input", "refund order 1042")), t.facts(IntentFacts.HANDOVER_ASK),
                        IntentRules.HANDOVER_ASK), HoldOutcome.Result.ALREADY_HANDLED, null);
        agrees("a prompt", t -> { }, (t, mode) -> t.asked(t.hop(mode, CapabilityType.PROMPT, "brief",
                args("symbol", "x")), t.facts()), HoldOutcome.Result.HELD, HoldCard.POLICY);
        agrees("a prompt a Watch only step already fetched", t -> t.service.noteWatchSent(t.hop(IntentMode.WATCH,
                CapabilityType.PROMPT, "brief", args("symbol", "x")), null), (t, mode) -> t.asked(t.hop(mode,
                CapabilityType.PROMPT, "brief", args("symbol", "x")), t.facts()),
                HoldOutcome.Result.ALREADY_HANDLED, null);
        agrees("a step of no kind that waits", t -> { }, (t, mode) -> t.asked(t.hop(mode,
                CapabilityType.RESOURCE_TEMPLATE, "brief", args("symbol", "x")), t.facts()),
                HoldOutcome.Result.NOT_HOLDABLE, null);
        agrees("too large to hold", t -> { }, (t, mode) -> t.asked(t.hop(mode, CapabilityType.TOOL, ORDER,
                args("symbol", "x".repeat(70_000))), t.facts(IntentFacts.CHANGE_IN_READ_ONLY)),
                HoldOutcome.Result.TOO_LARGE, null);
        agrees("the waiting-card cap", t -> {
            t.onCard(1);
            t.onCard(2);
            t.onCard(3);
        }, orderAsked(4, IntentFacts.CHANGE_IN_READ_ONLY), HoldOutcome.Result.CAP_REACHED, null);
        agrees("the request's card limit", t -> {
            for (int q = 1; q <= 5; q++) {
                t.store.set(t.onCard(q), HoldStatus.DONE, null);
            }
        }, orderAsked(6, IntentFacts.CHANGE_IN_READ_ONLY), HoldOutcome.Result.HOLD_LIMIT, null);
    }

    @Test
    @DisplayName("the 'continue?' question: projected as asked, then as waiting once it is, like On")
    void questionProjected() {
        HoldRequestMaker overBudget = (t, mode) -> t.asked(t.hop(mode, CapabilityType.TOOL, QUOTE,
                args("symbol", "F")), t.facts(IntentFacts.BUDGET_REACHED), IntentRules.CALL_BUDGET);
        agrees("over the allowance", t -> { }, overBudget, HoldOutcome.Result.BUDGET_ASKED, HoldCard.BUDGET);

        HoldRequestMaker another = (t, mode) -> t.asked(t.hop(mode, CapabilityType.TOOL, QUOTE,
                args("symbol", "GM")), t.facts(IntentFacts.BUDGET_REACHED), IntentRules.CALL_BUDGET);
        agrees("another step while the question waits",
                t -> t.service.hold(overBudget.make(t, IntentMode.ON)), another,
                HoldOutcome.Result.BUDGET_WAITING, HoldCard.BUDGET);
    }

    @Test
    @DisplayName("a waiting card past its expiry is projected as expired, and stays as it is (On's check expires it)")
    void expiredNotExpired() {
        UUID card = onCard(1);
        store.set(card, HoldStatus.PENDING, Instant.now().minusSeconds(1));

        WouldHave.Projection p = service.project(orderAsked(1, IntentFacts.CHANGE_IN_READ_ONLY).make(this,
                IntentMode.WATCH));

        assertThat(p.result()).isEqualTo(HoldOutcome.Result.EXPIRED);
        assertThat(store.rows.get(card).status()).isEqualTo(HoldStatus.PENDING);
        assertThat(service.hold(orderAsked(1, IntentFacts.CHANGE_IN_READ_ONLY).make(this, IntentMode.ON)).result())
                .isEqualTo(HoldOutcome.Result.EXPIRED);
        assertThat(store.rows.get(card).status()).isEqualTo(HoldStatus.EXPIRED);
    }

    @Test
    @DisplayName("an allowed call: projected onto the person's earlier answers about it, read-only (R10)")
    void priorProjected() {
        Hop allowedOrder = hop(IntentMode.WATCH, CapabilityType.TOOL, ORDER, order(1));
        assertThat(service.projectPrior(allowed(allowedOrder))).as("no earlier answer: On goes ahead").isEmpty();

        UUID card = onCard(1);
        store.set(card, HoldStatus.DONE, null);
        Map<UUID, StoredHold> before = snapshot();
        Optional<WouldHave.Projection> ran = service.projectPrior(allowed(allowedOrder));
        assertThat(ran).get().satisfies(p -> {
            assertThat(p.result()).as("a repeat after the approved card ran").isEqualTo(
                    HoldOutcome.Result.ALREADY_HANDLED);
            assertThat(p.card()).isEqualTo(HoldCard.CHANGE_IN_RESEARCH);
        });
        assertThat(store.rows).isEqualTo(before);
        assertThat(service.priorHold(allowed(hop(IntentMode.ON, CapabilityType.TOOL, ORDER, order(1)))))
                .get().extracting(HoldOutcome::result).isEqualTo(HoldOutcome.Result.ALREADY_HANDLED);

        assertThat(service.projectPrior(allowed(hop(IntentMode.WATCH, CapabilityType.SKILL, "news.sentiment",
                args())))).as("only tool calls have earlier answers").isEmpty();
        state.markStopped(TaskStore.STOP_PERSON);
        assertThat(service.projectPrior(allowed(allowedOrder))).get().extracting(WouldHave.Projection::result)
                .isEqualTo(HoldOutcome.Result.CANCELLED);
        assertThat(service.projectPrior(null)).isEmpty();
    }

    @Test
    @DisplayName("projecting records nothing and changes no request state")
    void recordsNothing() {
        GatewayAuditService quiet = mock(GatewayAuditService.class);
        HoldService s = new HoldService(props, store, TestHoldKeys.of(TestCrypto.crypto(), TENANT),
                registry, mock(ToolLabelCatalog.class), quiet);
        s.setKinds(TestKinds.financeEverywhere());
        s.project(orderAsked(1, IntentFacts.CHANGE_IN_READ_ONLY).make(this, IntentMode.WATCH));
        s.projectPrior(allowed(hop(IntentMode.WATCH, CapabilityType.TOOL, ORDER, order(1))));
        verifyNoInteractions(quiet);
        assertThat(state.isStopped()).isFalse();
        assertThat(state.firstWatchWithdraw()).as("not used by a projection").isTrue();
    }

    @Test
    @DisplayName("a store that can't be read: the projection throws, for the caller to record a failed check")
    void storeDown() {
        onCard(1);
        store.failFind = new IllegalStateException("db down");
        assertThatThrownBy(() -> service.project(orderAsked(1, IntentFacts.CHANGE_IN_READ_ONLY).make(this,
                IntentMode.WATCH))).isInstanceOf(IllegalStateException.class);
    }
}
