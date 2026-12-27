package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.audit.service.RecordNotSavedException;
import com.ws.wsAgenticSecurityGateway.common.crypto.TestCrypto;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.wording.FinanceWording;
import com.ws.wsAgenticSecurityGateway.intent.wording.Wording;
import com.ws.wsAgenticSecurityGateway.intent.setup.TestLabels;
import com.ws.wsAgenticSecurityGateway.audit.service.RunStamp;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCard;
import com.ws.wsAgenticSecurityGateway.intent.kind.MessageScanner;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldKind;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldRequest;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentReservation;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import com.ws.wsAgenticSecurityGateway.intent.model.NewHold;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredTask;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskRef;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestContext;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import com.ws.wsAgenticSecurityGateway.sts.model.ApprovalClaim;
import com.ws.wsAgenticSecurityGateway.sts.model.Principal;
import com.ws.wsAgenticSecurityGateway.support.Steps;
import com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.RepeatedTest;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.slf4j.LoggerFactory;

import org.springframework.transaction.support.SimpleTransactionStatus;
import org.springframework.transaction.support.TransactionCallback;
import org.springframework.transaction.support.TransactionOperations;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Holding a step for the person's approval (intent-authZ MVP, piece 8): what an "ask a person" answer becomes, in
 * order, and the guarantees around it. A step is never run here; the same call gets the same hold, in any form and
 * from any agent; only the budget rule's own "ask" becomes the "continue?" question, and the database (not memory)
 * says whether one is waiting; a failure refuses the step; the person's words and argument values never appear.
 */
class HoldServiceTest {

    private static final String TENANT = "amitdev.local";
    private static final String SUB = "person-sub";
    private static final String IDP = "http://localhost:8180/realms/ws-gateway";
    private static final String S256 = CanonicalJson.s256("the task's canonical bytes");
    private static final String QUOTE = "alphavantage_GLOBAL_QUOTE";
    private static final String ORDER = "broker_place_order";
    private static final String SEND = "outbox_send_report";
    private static final String SEARCH = "github_search";
    private static final String REPLY = "helpdesk_reply_to_ticket";

    private IntentProperties props;
    private FakeHoldStore store;
    private TaskStateRegistry registry;
    private ToolLabelCatalog labels;
    private HoldKeys keys;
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
        labels = TestLabels.fake()
                .put("server", QUOTE, new ToolLabel(CapabilityType.TOOL, QUOTE,
                        ToolEffect.READ, "symbol", false, null, null, null, false, "n"))
                .put("server", ORDER, new ToolLabel(CapabilityType.TOOL, ORDER,
                        ToolEffect.WRITE, "symbol", false, "side", "quantity", null, false, "n"))
                .put("server", SEND, new ToolLabel(CapabilityType.TOOL, SEND,
                        ToolEffect.SEND, null, false, null, null, "to", false, "n"))
                .put("server", REPLY, new ToolLabel(CapabilityType.TOOL, REPLY,
                        ToolEffect.SEND, "ticket_id", false, null, null, null, false, "n").withInputs(Map.of(
                        "audience", com.ws.wsAgenticSecurityGateway.intent.model.LabelRole.AUDIENCE,
                        "body", com.ws.wsAgenticSecurityGateway.intent.model.LabelRole.PAYLOAD), Map.of()))
                .catalog();
        keys = TestHoldKeys.of(TestCrypto.crypto(), TENANT);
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
        Thread.interrupted(); // never leak an interrupt into the next test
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

    // ── Builders ───────────────────────────────────────────────────────────────────────────────────────────

    private Hop hop(CapabilityType type, String name, Map<String, Object> args) {
        Hop h = new Hop(type, name, args, type == CapabilityType.RESOURCE ? "file://x" : null, RequestContext.empty());
        h.resolve("server", name);
        h.setTraceId("trace-1");
        h.setTaskRef(new TaskRef(taskId, S256));
        h.setIntentReservation(new IntentReservation(taskId, state, "loop-key", true, Map.of(), false, false, name,
                envelope));
        h.setIntentWording(FinanceWording.get()); // the console's words, as the facts service sets them (step 52)
        return h;
    }

    private static Map<String, Object> args(Object... kv) {
        Map<String, Object> m = new HashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            m.put((String) kv[i], kv[i + 1]);
        }
        return m;
    }

    /** A valid task's facts, plus the given ones set true. */
    private Map<String, Object> facts(String... trueFacts) {
        Map<String, Object> f = new HashMap<>();
        f.put(IntentFacts.ON, true);
        f.put(IntentFacts.TASK_VALID, true);
        f.put(IntentFacts.TASK_ID, taskId.toString());
        f.put(IntentFacts.EFFECT, "READ");
        f.put(IntentFacts.REASON, "on task");
        for (String name : List.of(IntentFacts.WORDS_WRONG_PLACE, IntentFacts.SEND_NOT_ASKED, IntentFacts.OFF_TASK,
                IntentFacts.LOOP, IntentFacts.UNLABELLED, IntentFacts.CHANGE_IN_READ_ONLY,
                IntentFacts.CHANGE_NOT_CONFIRMED, IntentFacts.ANY_SEND, IntentFacts.BUDGET_REACHED,
                IntentFacts.OUTSIDE_CONTENT_READ, IntentFacts.FALLBACK, IntentFacts.LABEL_BROKEN,
                IntentFacts.HANDOVER, IntentFacts.UNLABELLED_VALUE)) {
            f.put(name, false);
        }
        for (String t : trueFacts) {
            f.put(t, true);
        }
        return f;
    }

    private HoldRequest request(Hop hop, Map<String, Object> facts, String... askedBy) {
        return request(hop, facts, chain("advisor"), false, askedBy);
    }

    private HoldRequest request(Hop hop, Map<String, Object> facts, ActChain chain, boolean ownCredentials,
                                String... askedBy) {
        PolicyEvaluationRequest pdp = PolicyEvaluationRequest.builder().agentName("advisor").action("toolCall")
                .resourceName(hop.publicName()).customAttributes(facts).build();
        Set<String> asked = askedBy.length == 0 ? Set.of("ask-rule") : Set.of(askedBy);
        return new HoldRequest(hop, chain, TENANT, "MCP", null, "session-1", "corr-1", "advisor", pdp,
                PolicyEvaluationResult.requireApproval(asked, 1L), 3, ownCredentials, null);
    }

    private HoldRequest allowed(Hop hop) {
        PolicyEvaluationRequest pdp = PolicyEvaluationRequest.builder().agentName("advisor").action("toolCall")
                .resourceName(hop.publicName()).customAttributes(facts()).build();
        return new HoldRequest(hop, chain("advisor"), TENANT, "MCP", null, "session-1", "corr-2", "advisor", pdp,
                PolicyEvaluationResult.allow(Set.of("permit"), 1L), 4, false, null);
    }

    private static ActChain chain(String actor) {
        return new ActChain(List.of(Principal.human(SUB, "person", IDP, true),
                Principal.agent("id-" + actor, actor, "KEYCLOAK", true)));
    }

    /** A tool call an administrator's approval rule asked for. */
    private HoldOutcome holdTool(String name, Map<String, Object> args, String... trueFacts) {
        return service.hold(request(hop(CapabilityType.TOOL, name, args), facts(trueFacts)));
    }

    /** A step over the allowance, asked for by the call-budget rule alone. */
    private HoldOutcome overBudget(CapabilityType type, String name, Map<String, Object> args) {
        return service.hold(request(hop(type, name, args), facts(IntentFacts.BUDGET_REACHED), IntentRules.CALL_BUDGET));
    }

    private NewHold lastCreated() {
        return store.created.get(store.created.size() - 1);
    }

    // ── Off, no task, blocking facts ──────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("a step in Off: today's reply, nothing stored, nothing recorded or logged")
    void intentOff() {
        Hop off = Steps.stamp(hop(CapabilityType.TOOL, QUOTE, args("symbol", "TSLA")), IntentMode.OFF);
        HoldOutcome o = service.hold(request(off, facts(IntentFacts.UNLABELLED)));
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.OFF);
        assertThat(o.waiting()).isTrue();
        assertThat(o.detail()).isNull();
        assertThat(service.priorHold(allowed(Steps.stamp(hop(CapabilityType.TOOL, QUOTE, args()), IntentMode.OFF))))
                .isEmpty();
        assertThat(store.created).isEmpty();
        verifyNoInteractions(audit);
        assertThat(logs.list).isEmpty();
    }

    @Test
    @DisplayName("no valid task to hold against: refused (-33003), nothing stored")
    void noTask() {
        List<HoldRequest> cases = new ArrayList<>();
        Hop noReservation = hop(CapabilityType.TOOL, QUOTE, args());
        noReservation.setIntentReservation(null);
        cases.add(request(noReservation, facts()));
        Map<String, Object> invalid = facts();
        invalid.put(IntentFacts.TASK_VALID, false);
        cases.add(request(hop(CapabilityType.TOOL, QUOTE, args()), invalid));
        Map<String, Object> otherTask = facts();
        otherTask.put(IntentFacts.TASK_ID, UUID.randomUUID().toString());
        cases.add(request(hop(CapabilityType.TOOL, QUOTE, args()), otherTask));
        Hop h = hop(CapabilityType.TOOL, QUOTE, args());
        cases.add(new HoldRequest(h, chain("advisor"), "other.tenant", "MCP", null, "s", "c", "a",
                request(h, facts()).pdpRequest(), PolicyEvaluationResult.requireApproval(Set.of("x"), 1L), 1, false,
                null));
        cases.add(new HoldRequest(h, chain("advisor"), TENANT, "MCP", null, "s", "c", "a",
                request(h, facts()).pdpRequest(), PolicyEvaluationResult.allow(Set.of("p"), 1L), 1, false, null));
        for (HoldRequest q : cases) {
            HoldOutcome o = service.hold(q);
            assertThat(o.result()).isEqualTo(HoldOutcome.Result.NO_TASK);
            assertThat(o.waiting()).isFalse();
        }
        assertThat(store.created).isEmpty();
    }

    @Test
    @DisplayName("a blocking fact (wrong place, send not asked, off task, loop, handover, unreviewed value): refused, "
            + "no approval can lift it")
    void denyFacts() {
        for (String f : List.of(IntentFacts.WORDS_WRONG_PLACE, IntentFacts.SEND_NOT_ASKED, IntentFacts.OFF_TASK,
                IntentFacts.LOOP, IntentFacts.HANDOVER, IntentFacts.UNLABELLED_VALUE)) {
            HoldOutcome o = holdTool(ORDER, args("symbol", "F"), f, IntentFacts.CHANGE_IN_READ_ONLY);
            assertThat(o.result()).as(f).isEqualTo(HoldOutcome.Result.DENY_FACT);
            assertThat(o.waiting()).isFalse();
        }
        assertThat(store.created).isEmpty();
    }

    // ── Holding a call ────────────────────────────────────────────────────────────────────────────────────

    /** What the latest audit record of this kind says. */
    @SuppressWarnings("unchecked")
    private Map<String, Object> lastRecord(AuditEventType type) {
        ArgumentCaptor<Map<String, Object>> payload = ArgumentCaptor.forClass(Map.class);
        verify(audit, org.mockito.Mockito.atLeastOnce()).auditIntentHold(eq(type), any(), any(), any(), any(), any(),
                any(), any(), any(), any(), any(), payload.capture(), any(), any(), any(), any());
        return payload.getValue();
    }

    @Test
    @DisplayName("build order step 113: the values a held tool call uses from earlier messages are kept with it, as its "
            + "own check found them, also when it goes past its allowance; a \"continue?\" question and work handed "
            + "to another agent keep none")
    void earlierValuesKept() {
        com.ws.wsAgenticSecurityGateway.intent.model.EarlierUse use =
                new com.ws.wsAgenticSecurityGateway.intent.model.EarlierUse(List.of(
                        new com.ws.wsAgenticSecurityGateway.intent.model.EarlierUse.Used(0, null)),
                        new com.ws.wsAgenticSecurityGateway.intent.model.EarlierUse.Pick(null, "company", 0,
                                List.of(0, 1)));
        Hop change = hop(CapabilityType.TOOL, ORDER, args("symbol", "TSLA", "side", "BUY", "quantity", 10));
        change.noteEarlierUse(use);
        assertThat(service.hold(request(change, facts(IntentFacts.CHANGE_NOT_CONFIRMED),
                IntentRules.CHANGE_NOT_CONFIRMED)).result()).isEqualTo(HoldOutcome.Result.HELD);
        assertThat(lastCreated().earlier()).isEqualTo(use);
        assertThat(lastRecord(AuditEventType.INTENT_HOLD_CREATED)).as("its record says which, by place only")
                .containsEntry("earlier", Map.of("places", List.of(0), "asks", true));
        assertThat(service.hold(request(change, facts(IntentFacts.CHANGE_NOT_CONFIRMED),
                IntentRules.CHANGE_NOT_CONFIRMED)).result()).isEqualTo(HoldOutcome.Result.SAME);
        assertThat(lastRecord(AuditEventType.INTENT_HOLD_REUSED))
                .containsEntry("earlier", Map.of("places", List.of(0), "asks", true));
        Hop restated = hop(CapabilityType.TOOL, ORDER, args("symbol", "TSLA", "side", "BUY", "quantity", 12));
        restated.noteEarlierUse(new com.ws.wsAgenticSecurityGateway.intent.model.EarlierUse(List.of(
                new com.ws.wsAgenticSecurityGateway.intent.model.EarlierUse.Used(2, null),
                new com.ws.wsAgenticSecurityGateway.intent.model.EarlierUse.Used(0, "ORD-1")), null));
        service.hold(request(restated, facts(IntentFacts.CHANGE_NOT_CONFIRMED), IntentRules.CHANGE_NOT_CONFIRMED));
        assertThat(lastRecord(AuditEventType.INTENT_HOLD_CREATED))
                .containsEntry("earlier", Map.of("places", List.of(2, 0), "asks", false));
        assertThat(lastRecord(AuditEventType.INTENT_HOLD_CREATED).toString()).doesNotContain("ORD-1");

        newTask();
        Hop over = hop(CapabilityType.TOOL, ORDER, args("symbol", "TSLA", "side", "BUY", "quantity", 11));
        over.noteEarlierUse(use);
        service.hold(request(over, facts(IntentFacts.CHANGE_NOT_CONFIRMED, IntentFacts.BUDGET_REACHED),
                IntentRules.CHANGE_NOT_CONFIRMED, IntentRules.CALL_BUDGET));
        assertThat(lastCreated().kind()).isEqualTo(HoldKind.CALL);
        assertThat(lastCreated().earlier()).isEqualTo(use);

        newTask();
        Hop question = hop(CapabilityType.TOOL, QUOTE, args("symbol", "TSLA"));
        question.noteEarlierUse(use);
        service.hold(request(question, facts(IntentFacts.BUDGET_REACHED), IntentRules.CALL_BUDGET));
        assertThat(lastCreated().kind()).isEqualTo(HoldKind.BUDGET);
        assertThat(lastCreated().earlier()).isNull();
        assertThat(lastRecord(AuditEventType.INTENT_HOLD_CREATED)).doesNotContainKey("earlier");

        newTask();
        Hop handed = hop(CapabilityType.SKILL, "advisor.analyze", args("input", "about TSLA"));
        handed.noteEarlierUse(use);
        service.hold(request(handed, facts(IntentFacts.HANDOVER_ASK), IntentRules.HANDOVER_ASK));
        assertThat(lastCreated().capabilityType()).isEqualTo("SKILL");
        assertThat(lastCreated().earlier()).isNull();
        assertThat(lastRecord(AuditEventType.INTENT_HOLD_CREATED)).doesNotContainKey("earlier");
        assertThat(hop(CapabilityType.TOOL, QUOTE, args()).earlierUse()).isNull();
    }

    @Test
    @DisplayName("the card is the first reason to ask: changed or unreviewed > order in research > order > send (to "
            + "someone the request didn't name first, build order step 91) > an approval rule")
    void cardPrecedence() {
        Map<String[], HoldCard> cases = new LinkedHashMap<>();
        // Build order step 41: an unreviewed tool that was reviewed once and changed since says so.
        cases.put(new String[]{IntentFacts.UNLABELLED, IntentFacts.TOOL_CHANGED, IntentFacts.CHANGE_IN_READ_ONLY},
                HoldCard.CHANGED_TOOL);
        cases.put(new String[]{IntentFacts.UNLABELLED, IntentFacts.CHANGE_IN_READ_ONLY}, HoldCard.UNLABELLED);
        cases.put(new String[]{IntentFacts.TOOL_CHANGED, IntentFacts.CHANGE_IN_READ_ONLY},
                HoldCard.CHANGE_IN_RESEARCH); // the fact alone is never a reason to ask
        cases.put(new String[]{IntentFacts.CHANGE_IN_READ_ONLY}, HoldCard.CHANGE_IN_RESEARCH);
        cases.put(new String[]{IntentFacts.CHANGE_NOT_CONFIRMED}, HoldCard.CHANGE_NOT_CONFIRMED);
        cases.put(new String[]{IntentFacts.ANY_SEND, IntentFacts.NEW_RECIPIENT}, HoldCard.NEW_RECIPIENT);
        cases.put(new String[]{IntentFacts.ANY_SEND}, HoldCard.SEND);
        cases.put(new String[]{}, HoldCard.POLICY);
        int i = 0;
        for (Map.Entry<String[], HoldCard> c : cases.entrySet()) {
            newTask();
            HoldOutcome o = holdTool(SEARCH, args("q", "x", "n", i++), c.getKey());
            assertThat(o.result()).isEqualTo(HoldOutcome.Result.HELD);
            assertThat(lastCreated().card()).isEqualTo(c.getValue());
            assertThat(lastCreated().kind()).isEqualTo(HoldKind.CALL);
            assertThat(lastCreated().asks()).last().isEqualTo("POLICY"); // the administrator's rule is always listed
        }
        assertThat(lastCreated().reason()).isEqualTo(HoldService.POLICY_REASON);
    }

    @Test
    @DisplayName("step 68: what the request only asked about, or asked for only on a condition, asks with its own card, "
            + "after an unreviewed tool's and before every other")
    void questionAndConditionCards() {
        record Case(String mood, List<String> asks, String... facts) {
        }
        List<Case> cases = List.of(
                new Case("CONDITION", List.of("CONDITION", "CHANGE_NOT_CONFIRMED", "POLICY"),
                        IntentFacts.QUESTION_OR_CONDITION, IntentFacts.CHANGE_NOT_CONFIRMED),
                new Case("QUESTION", List.of("QUESTION", "CHANGE_IN_RESEARCH", "POLICY"),
                        IntentFacts.QUESTION_OR_CONDITION, IntentFacts.CHANGE_IN_READ_ONLY),
                new Case("CONDITION", List.of("UNLABELLED", "CONDITION", "POLICY"), IntentFacts.UNLABELLED,
                        IntentFacts.QUESTION_OR_CONDITION),
                new Case(null, List.of("QUESTION", "SEND", "POLICY"), IntentFacts.QUESTION_OR_CONDITION,
                        IntentFacts.ANY_SEND));
        int i = 0;
        for (Case c : cases) {
            newTask();
            Map<String, Object> f = facts(c.facts());
            if (c.mood() != null) {
                f.put(IntentFacts.STEP_MOOD, c.mood());
            }
            HoldOutcome o = service.hold(request(hop(CapabilityType.TOOL, SEARCH, args("q", "x", "n", i++)), f));
            assertThat(o.result()).isEqualTo(HoldOutcome.Result.HELD);
            assertThat(lastCreated().card().name()).isEqualTo(c.asks().get(0));
            assertThat(lastCreated().asks()).containsExactlyElementsOf(c.asks());
        }
        assertThat(HoldCard.CONDITION.adminLabel()).isEqualTo("Asked for only on a condition");
        assertThat(HoldCard.QUESTION.adminLabel()).isEqualTo("Only asked about");
    }

    @Test
    @DisplayName("a held call: waiting (-33020), its reference in the reply; no rule id, reason or argument value")
    void heldReply() {
        HoldOutcome o = holdTool(ORDER, args("symbol", "TSLA", "side", "BUY", "quantity", 7777),
                IntentFacts.CHANGE_IN_READ_ONLY);
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.HELD);
        assertThat(o.waiting()).isTrue();
        assertThat(o.holdId()).isNotNull();
        assertThat(o.detail()).contains("ref " + o.holdId()).contains("Do not retry it")
                .doesNotContain("ask-rule").doesNotContain("7777").doesNotContain("research");
        NewHold held = store.created.get(0);
        assertThat(held.retypeArg()).isEqualTo("quantity");
        assertThat(held.argsJson()).isEqualTo("{\"quantity\":7777,\"side\":\"BUY\",\"symbol\":\"TSLA\"}");
        assertThat(held.askedBy()).containsExactly("ask-rule");
        assertThat(held.tenant()).isEqualTo(TENANT);
        assertThat(held.ownerSub()).isEqualTo(SUB);
        assertThat(held.actorKey()).isEqualTo(IntentFactsService.actorKey(chain("advisor")));
        assertThat(held.ownCredentials()).isFalse();
        assertThat(held.callMac()).hasSize(43);
        verify(audit).auditIntentHold(eq(AuditEventType.INTENT_HOLD_CREATED), eq(TENANT), eq("trace-1"), eq("corr-1"),
                eq("session-1"), eq("advisor"), eq(ORDER), eq("TOOL"), eq("server"), eq("MCP"), eq(-33020), any(),
                any(), any(), eq(3), eq(RunStamp.inState("ON")));
    }

    /** What the card of this order or send asks the person to type again, after outside content was read. */
    private String typedAgain(boolean said, String tool, Map<String, Object> args, String rule, String... alsoTrue) {
        newTask();
        Hop step = hop(CapabilityType.TOOL, tool, args);
        step.noteValueSaid(said);
        List<String> facts = new ArrayList<>(List.of(alsoTrue));
        facts.add(IntentFacts.OUTSIDE_CONTENT_READ);
        assertThat(service.hold(request(step, facts(facts.toArray(String[]::new)), rule)).result())
                .isEqualTo(HoldOutcome.Result.HELD);
        return lastCreated().retypeArg();
    }

    @Test
    @DisplayName("build order step 115: a card doesn't ask the person to type again what their request already says; it "
            + "does for a request that couldn't be read, a value that isn't theirs beside pasted text, and someone the "
            + "request didn't name")
    void nothingTypedTwice() {
        Map<String, Object> order = args("symbol", "TSLA", "side", "BUY", "quantity", 10);
        String change = IntentRules.CHANGE_NOT_CONFIRMED;
        assertThat(typedAgain(false, ORDER, order, change, IntentFacts.CHANGE_NOT_CONFIRMED)).isEqualTo("quantity");
        assertThat(typedAgain(true, ORDER, order, change, IntentFacts.CHANGE_NOT_CONFIRMED)).isNull();
        assertThat(typedAgain(true, ORDER, order, change, IntentFacts.CHANGE_NOT_CONFIRMED, IntentFacts.FALLBACK))
                .isEqualTo("quantity");
        assertThat(typedAgain(true, ORDER, order, change, IntentFacts.CHANGE_NOT_CONFIRMED, IntentFacts.PASTED_VALUE))
                .isEqualTo("quantity");
        Map<String, Object> send = args("to", "kim@example.com", "body", "b");
        assertThat(typedAgain(false, SEND, send, IntentRules.ANY_SEND, IntentFacts.ANY_SEND)).isEqualTo("to");
        assertThat(typedAgain(true, SEND, send, IntentRules.ANY_SEND, IntentFacts.ANY_SEND)).isNull();
        assertThat(typedAgain(true, SEND, send, IntentRules.ANY_SEND, IntentFacts.ANY_SEND, IntentFacts.NEW_RECIPIENT))
                .isEqualTo("to");
    }

    @Test
    @DisplayName("build order step 115: a reply to a group the request didn't name waits on the card for someone it "
            + "didn't name, with nothing to type: its tool picks who that is, and the card says which group")
    void unnamedGroupTypesNothing() {
        assertThat(typedAgain(false, REPLY, args("ticket_id", "T-10482", "audience", "CCS", "body", "Hi"),
                IntentRules.ANY_SEND, IntentFacts.ANY_SEND, IntentFacts.NEW_RECIPIENT)).isNull();
        assertThat(lastCreated().card()).isEqualTo(HoldCard.NEW_RECIPIENT);
    }

    @Test
    @DisplayName("build order step 91: a step on the agent's own sign-in to the service is refused with the plain "
            + "reason, never held as a card that can't run; Watch says the same; a step without it is held")
    void ownCredentialsRefused() {
        HoldRequest own = request(hop(CapabilityType.TOOL, QUOTE, args("symbol", "TSLA")), facts(), chain("advisor"),
                true);
        HoldOutcome o = service.hold(own);
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.OWN_CREDENTIALS);
        assertThat(o.waiting()).isFalse();
        assertThat(o.holdId()).isNull();
        assertThat(o.detail()).isEqualTo("This step needs a person's approval, but it uses the assistant's own sign-in "
                + "to the service, which an approved step can't use, so it was not run.");
        assertThat(store.created).isEmpty();
        assertThat(service.project(own).result()).isEqualTo(HoldOutcome.Result.OWN_CREDENTIALS);
        assertThat(holdTool(QUOTE, args("symbol", "TSLA")).result()).isEqualTo(HoldOutcome.Result.HELD);
        assertThat(store.created.get(0).ownCredentials()).isFalse();
    }

    @Test
    @DisplayName("build order step 91: over the allowance, a step on the agent's own sign-in gets a 'continue?' card "
            + "that keeps no call, since it couldn't run from there; the agent tries it again once the person answers")
    void ownCredentialsQuestionKeepsNoCall() {
        HoldOutcome o = service.hold(request(hop(CapabilityType.TOOL, QUOTE, args("symbol", "TSLA")),
                facts(IntentFacts.BUDGET_REACHED), chain("advisor"), true, IntentRules.CALL_BUDGET));
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.BUDGET_ASKED);
        assertThat(store.created).hasSize(1);
        assertThat(store.created.get(0).hasCall()).isFalse();

        newTask();
        Hop gm = hop(CapabilityType.TOOL, QUOTE, args("symbol", "GM"));
        gm.setIntentReservation(new IntentReservation(taskId, state, "loop-key", true, Map.of(key("GM"), "GM"), false,
                false, QUOTE, envelope, 3));
        HoldOutcome add = service.hold(request(gm, facts(IntentFacts.ADD_OFFERED), chain("advisor"), true,
                IntentRules.ADD_OFFERED));
        assertThat(add.result()).as("an add-a-company question keeps no call either")
                .isEqualTo(HoldOutcome.Result.ADD_ASKED);
        assertThat(lastCreated().hasCall()).isFalse();
    }

    @Test
    @DisplayName("the same call again, from any agent: the same hold, no new card; other arguments: a new hold")
    void sameCallSameHold() {
        HoldOutcome first = holdTool(QUOTE, args("symbol", "TSLA"));
        HoldOutcome again = holdTool(QUOTE, args("symbol", "TSLA"));
        HoldOutcome otherAgent = service.hold(request(hop(CapabilityType.TOOL, QUOTE, args("symbol", "TSLA")), facts(),
                chain("market-data"), false));
        assertThat(again.result()).isEqualTo(HoldOutcome.Result.SAME);
        assertThat(otherAgent.result()).isEqualTo(HoldOutcome.Result.SAME);
        assertThat(again.holdId()).isEqualTo(first.holdId()).isEqualTo(otherAgent.holdId());
        assertThat(again.waiting()).isTrue();
        assertThat(store.created).hasSize(1);
        verify(audit, org.mockito.Mockito.times(2)).auditIntentHold(eq(AuditEventType.INTENT_HOLD_REUSED), any(),
                any(), any(), any(), any(), any(), any(), any(), any(), eq(-33020), any(), any(), any(), any(),
                eq(RunStamp.inState("ON")));
        assertThat(holdTool(QUOTE, args("symbol", "F")).holdId()).isNotEqualTo(first.holdId());
    }

    @Test
    @DisplayName("look-alike forms of one call are one call: labelled values as the facts compare them, numbers by value")
    void lookAlikesAreOneCall() {
        UUID order = holdTool(ORDER, args("symbol", "tsla", "side", "buy", "quantity", 10.0),
                IntentFacts.CHANGE_IN_READ_ONLY).holdId();
        for (Map<String, Object> form : List.of(args("symbol", " TSLA ", "side", "BUY", "quantity", 10),
                args("symbol", "TSLA", "side", "Buy", "quantity", "10"))) {
            HoldOutcome o = holdTool(ORDER, form, IntentFacts.CHANGE_IN_READ_ONLY);
            assertThat(o.result()).as(form.toString()).isEqualTo(HoldOutcome.Result.SAME);
            assertThat(o.holdId()).isEqualTo(order);
        }
        assertThat(holdTool(ORDER, args("symbol", "TSLA", "side", "BUY", "quantity", 11),
                IntentFacts.CHANGE_IN_READ_ONLY).holdId()).isNotEqualTo(order);
        assertThat(store.created.get(0).argsJson()).contains("\"tsla\"").contains("10.0"); // what runs: the exact form

        UUID search = holdTool(SEARCH, args("q", "Apple", "n", 10)).holdId();
        assertThat(holdTool(SEARCH, args("q", "Apple", "n", 10.0)).holdId()).isEqualTo(search);
        assertThat(holdTool(SEARCH, args("q", "apple", "n", 10)).holdId()).as("unlabelled text is exact")
                .isNotEqualTo(search);
    }

    @Test
    @DisplayName("the same call after it was handled, declined, stopped or expired: never asked again (-33003)")
    void finishedHoldsNotAskedAgain() {
        Map<HoldStatus, HoldOutcome.Result> cases = Map.of(
                HoldStatus.DONE, HoldOutcome.Result.ALREADY_HANDLED,
                HoldStatus.EXECUTING, HoldOutcome.Result.ALREADY_HANDLED,
                HoldStatus.FAILED, HoldOutcome.Result.ALREADY_HANDLED,
                HoldStatus.OUTCOME_UNKNOWN, HoldOutcome.Result.ALREADY_HANDLED,
                HoldStatus.REJECTED, HoldOutcome.Result.DECLINED,
                HoldStatus.CANCELLED, HoldOutcome.Result.CANCELLED,
                HoldStatus.EXPIRED, HoldOutcome.Result.EXPIRED);
        cases.forEach((status, expected) -> {
            newTask();
            HoldOutcome first = holdTool(QUOTE, args("symbol", "TSLA"));
            store.set(first.holdId(), status, null);
            HoldOutcome again = holdTool(QUOTE, args("symbol", "TSLA"));
            assertThat(again.result()).as(status.name()).isEqualTo(expected);
            assertThat(again.holdId()).isEqualTo(first.holdId());
            assertThat(again.waiting()).isFalse();
            assertThat(again.detail()).contains("ref " + first.holdId());
        });
    }

    @Test
    @DisplayName("Build order step 113: the same call after the person meant another value isn't asked again, and the "
            + "assistant is told they will name the one they mean; never which")
    void meantAnother() {
        HoldOutcome first = holdTool(QUOTE, args("symbol", "TSLA"));
        store.close(first.holdId(), HoldStatus.REJECTED, StoredHold.pickedOther(1));
        HoldOutcome again = holdTool(QUOTE, args("symbol", "TSLA"));
        assertThat(again.result()).isEqualTo(HoldOutcome.Result.DECLINED);
        assertThat(again.detail()).isEqualTo("The person said this isn't the one they meant (ref " + first.holdId()
                + "). It was not run and won't be. If they still want it, they will send their request again and name "
                + "the one they mean.");
        store.close(first.holdId(), HoldStatus.REJECTED, "declined by the person");
        assertThat(holdTool(QUOTE, args("symbol", "TSLA")).detail()).startsWith("The person declined this action");
    }

    // ── Finishing the answer (build order step 71) ─────────────────────────────────────────────────────────

    /** A kept-results store whose one result, for {@code hold}, can be handed over once. */
    private com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore keptOnce(UUID hold,
            com.ws.wsAgenticSecurityGateway.intent.result.KeptAnswer answer) {
        com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore r =
                mock(com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore.class);
        java.util.concurrent.atomic.AtomicBoolean served = new java.util.concurrent.atomic.AtomicBoolean();
        when(r.serveOnce(eq(hold), eq(taskId), eq(TENANT), any(), any())).thenAnswer(i -> served.compareAndSet(false,
                true) ? Optional.of(new com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore.Served(hold,
                "DONE", answer)) : Optional.empty());
        return r;
    }

    private Hop finishing(String name, Map<String, Object> args) {
        Hop h = hop(CapabilityType.TOOL, name, args);
        h.markFinishes(taskId);
        h.setRun(UUID.randomUUID(), com.ws.wsAgenticSecurityGateway.intent.run.RunOrigin.CARRIED);
        return h;
    }

    @Test
    @DisplayName("finishing the answer: the approved call asked again by the agent that asked for it gets its kept "
            + "result, once; nothing is held or sent, and the step is recorded as served")
    void finishingGetsKeptResultOnce() {
        HoldOutcome first = holdTool(ORDER, args("symbol", "TSLA", "side", "BUY", "quantity", 10),
                IntentFacts.CHANGE_IN_READ_ONLY);
        store.set(first.holdId(), HoldStatus.DONE, null);
        com.ws.wsAgenticSecurityGateway.intent.result.KeptAnswer kept =
                new com.ws.wsAgenticSecurityGateway.intent.result.KeptAnswer(
                        List.of(new io.modelcontextprotocol.spec.McpSchema.TextContent("Order placed")), false, null);
        service.setResultStore(keptOnce(first.holdId(), kept));
        int created = store.created.size();

        Hop again = finishing(ORDER, args("symbol", "TSLA", "side", "BUY", "quantity", 10));
        HoldOutcome o = service.hold(request(again, facts(IntentFacts.CHANGE_IN_READ_ONLY)));
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.SERVED);
        assertThat(o.served()).isTrue();
        assertThat(o.waiting()).isFalse();
        assertThat(o.holdId()).isEqualTo(first.holdId());
        assertThat(again.keptAnswer()).isSameAs(kept);
        assertThat(store.created).as("no new card").hasSize(created);
        verify(audit).auditIntentHold(eq(AuditEventType.INTENT_HOLD_SERVED), eq(TENANT), any(), any(), any(), any(),
                eq(ORDER), any(), any(), any(), eq(null), any(), any(), any(), any(), any());

        Hop third = finishing(ORDER, args("symbol", "TSLA", "side", "BUY", "quantity", 10));
        HoldOutcome o3 = service.hold(request(third, facts(IntentFacts.CHANGE_IN_READ_ONLY)));
        assertThat(o3.result()).as("only once").isEqualTo(HoldOutcome.Result.ALREADY_HANDLED);
        assertThat(third.keptAnswer()).isNull();
    }

    @Test
    @DisplayName("step 106: finishing the answer, a reply the agent wrote again in other words is the reply that ran: "
            + "its kept answer, once, as a held or an allowed step; another ticket or group is a new card, and "
            + "outside a finishing turn the reworded reply is a new card as before")
    void finishingRewordedReplyServed() {
        HoldOutcome first = holdTool(REPLY, args("ticket_id", "T-10482", "audience", "REQUESTER", "body",
                "Hi Dana, we refunded the duplicate charge."), IntentFacts.CHANGE_IN_READ_ONLY);
        store.set(first.holdId(), HoldStatus.DONE, null);
        com.ws.wsAgenticSecurityGateway.intent.result.KeptAnswer kept =
                new com.ws.wsAgenticSecurityGateway.intent.result.KeptAnswer(
                        List.of(new io.modelcontextprotocol.spec.McpSchema.TextContent("Reply posted")), false, null);
        service.setResultStore(keptOnce(first.holdId(), kept));
        int created = store.created.size();

        Hop reworded = finishing(REPLY, args("ticket_id", "T-10482", "audience", "REQUESTER", "body",
                "Hello Dana, your refund for the second charge is on its way."));
        HoldOutcome o = service.hold(request(reworded, facts(IntentFacts.CHANGE_IN_READ_ONLY)));
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.SERVED);
        assertThat(o.holdId()).isEqualTo(first.holdId());
        assertThat(reworded.keptAnswer()).isSameAs(kept);
        assertThat(store.created).as("no new card").hasSize(created);
        assertThat(service.priorHold(allowed(finishing(REPLY, args("ticket_id", "T-10482", "audience", "REQUESTER",
                "body", "A third wording"))))).map(HoldOutcome::result)
                .as("allowed, asked again: only once").contains(HoldOutcome.Result.ALREADY_HANDLED);

        assertThat(service.hold(request(finishing(REPLY, args("ticket_id", "T-10483", "audience", "REQUESTER",
                "body", "Hi")), facts(IntentFacts.CHANGE_IN_READ_ONLY))).result()).as("another ticket")
                .isEqualTo(HoldOutcome.Result.HELD);
        assertThat(service.hold(request(finishing(REPLY, args("ticket_id", "T-10482", "audience", "ALL",
                "body", "Hi")), facts(IntentFacts.CHANGE_IN_READ_ONLY))).result()).as("another group")
                .isEqualTo(HoldOutcome.Result.HELD);
        assertThat(holdTool(REPLY, args("ticket_id", "T-10482", "audience", "REQUESTER", "body", "Other words"),
                IntentFacts.CHANGE_IN_READ_ONLY).result()).as("not finishing").isEqualTo(HoldOutcome.Result.HELD);
    }

    @Test
    @DisplayName("finishing the answer, a reply that still waits keeps its card when the agent writes it again in "
            + "other words, and one the person said no to stays declined, as a held or an allowed step; one nobody "
            + "answered in time or that was withdrawn may be asked again")
    void finishingRewordedReplyNotAskedTwice() {
        HoldOutcome first = holdTool(REPLY, args("ticket_id", "T-10482", "audience", "REQUESTER", "body",
                "Hi Dana, we refunded the duplicate charge."), IntentFacts.CHANGE_IN_READ_ONLY);
        int created = store.created.size();
        java.util.function.Supplier<HoldOutcome> again = () -> service.hold(request(finishing(REPLY,
                args("ticket_id", "T-10482", "audience", "REQUESTER", "body", "Hello Dana, your refund is coming.")),
                facts(IntentFacts.CHANGE_IN_READ_ONLY)));
        java.util.function.Supplier<Optional<HoldOutcome>> allowedAgain = () -> service.priorHold(allowed(
                finishing(REPLY, args("ticket_id", "T-10482", "audience", "REQUESTER", "body", "A third wording"))));

        assertThat(again.get()).as("it still waits").satisfies(o -> {
            assertThat(o.result()).isEqualTo(HoldOutcome.Result.SAME);
            assertThat(o.holdId()).isEqualTo(first.holdId());
            assertThat(o.detail()).contains("Held for the person's approval");
        });
        assertThat(allowedAgain.get()).map(HoldOutcome::result).contains(HoldOutcome.Result.SAME);
        assertThat(service.hold(request(finishing(REPLY, args("ticket_id", "T-10483", "audience", "REQUESTER",
                "body", "Hi")), facts(IntentFacts.CHANGE_IN_READ_ONLY))).result()).as("another ticket")
                .isEqualTo(HoldOutcome.Result.HELD);

        store.close(first.holdId(), HoldStatus.REJECTED, "declined by the person");
        assertThat(again.get()).as("they said no").satisfies(o -> {
            assertThat(o.result()).isEqualTo(HoldOutcome.Result.DECLINED);
            assertThat(o.holdId()).isEqualTo(first.holdId());
            assertThat(o.detail()).contains("The person declined this action");
        });
        assertThat(allowedAgain.get()).map(HoldOutcome::result).contains(HoldOutcome.Result.DECLINED);
        assertThat(store.created).as("only the other ticket's card is new").hasSize(created + 1);

        for (HoldStatus over : List.of(HoldStatus.EXPIRED, HoldStatus.CANCELLED)) {
            store.set(first.holdId(), over, null);
            assertThat(allowedAgain.get()).as(over + ": as if it was never asked").isEmpty();
        }
        store.set(first.holdId(), HoldStatus.PENDING, Instant.now().minusSeconds(1));
        assertThat(again.get().result()).as("overdue, not yet swept").isEqualTo(HoldOutcome.Result.HELD);
        assertThat(store.created).hasSize(created + 2);
    }

    @Test
    @DisplayName("finishing the answer when one reply on a ticket ran and another on it still waits: a reworded call "
            + "is the first's while its answer is still to be handed over, then the waiting one's")
    void finishingRewordedReplyRanThenWaits() {
        HoldOutcome sent = holdTool(REPLY, args("ticket_id", "T-10482", "audience", "REQUESTER", "body",
                "Hi Dana, we refunded the duplicate charge."), IntentFacts.CHANGE_IN_READ_ONLY);
        store.set(sent.holdId(), HoldStatus.DONE, null);
        HoldOutcome waits = holdTool(REPLY, args("ticket_id", "T-10482", "audience", "REQUESTER", "body",
                "Is there anything else we can do?"), IntentFacts.CHANGE_IN_READ_ONLY);
        assertThat(waits.result()).isEqualTo(HoldOutcome.Result.HELD);
        service.setResultStore(keptOnce(sent.holdId(),
                new com.ws.wsAgenticSecurityGateway.intent.result.KeptAnswer(
                        List.of(new io.modelcontextprotocol.spec.McpSchema.TextContent("Reply posted")), false, null)));
        java.util.function.Supplier<HoldOutcome> again = () -> service.hold(request(finishing(REPLY,
                args("ticket_id", "T-10482", "audience", "REQUESTER", "body", "Anything else, Dana?")),
                facts(IntentFacts.CHANGE_IN_READ_ONLY)));
        assertThat(again.get()).extracting(HoldOutcome::result, HoldOutcome::holdId)
                .containsExactly(HoldOutcome.Result.SERVED, sent.holdId());
        assertThat(again.get()).extracting(HoldOutcome::result, HoldOutcome::holdId)
                .containsExactly(HoldOutcome.Result.SAME, waits.holdId());

        store.close(waits.holdId(), HoldStatus.REJECTED, "declined by the person");
        assertThat(again.get()).as("nothing waits any more: the one that ran is already handled")
                .extracting(HoldOutcome::result, HoldOutcome::holdId)
                .containsExactly(HoldOutcome.Result.ALREADY_HANDLED, sent.holdId());
        HoldOutcome last = holdTool(REPLY, args("ticket_id", "T-10482", "audience", "REQUESTER", "body",
                "We close this ticket on Friday."), IntentFacts.CHANGE_IN_READ_ONLY);
        assertThat(again.get()).as("one that waits comes before one they said no to")
                .extracting(HoldOutcome::result, HoldOutcome::holdId)
                .containsExactly(HoldOutcome.Result.SAME, last.holdId());
    }

    /** A kept-results store whose results, by hold, can each be handed over once. */
    private com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore keptEach(
            Map<UUID, com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore.Served> kept) {
        com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore r =
                mock(com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore.class);
        Set<UUID> served = java.util.concurrent.ConcurrentHashMap.newKeySet();
        when(r.serveOnce(any(), eq(taskId), eq(TENANT), any(), any())).thenAnswer(i -> {
            UUID id = i.getArgument(0);
            return kept.containsKey(id) && served.add(id) ? Optional.of(kept.get(id)) : Optional.empty();
        });
        return r;
    }

    /** Work handed to {@code agent} in a turn that finishes the request. */
    private Hop finishingWork(String agent) {
        Hop h = hop(CapabilityType.SKILL, agent + ".help", args("input", "Refund PAY-90312 and reply on T-10482"));
        h.resolve(agent, "help");
        h.markFinishes(taskId);
        h.setRun(UUID.randomUUID(), com.ws.wsAgenticSecurityGateway.intent.run.RunOrigin.CARRIED);
        return h;
    }

    private static com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore.Served ended(UUID hold,
            String outcome, String text, boolean toolError) {
        return new com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore.Served(hold, outcome,
                new com.ws.wsAgenticSecurityGateway.intent.result.KeptAnswer(
                        List.of(new io.modelcontextprotocol.spec.McpSchema.TextContent(text)), toolError, null));
    }

    @Test
    @DisplayName("step 106: finishing the answer, the agent work is handed to is told with it each step it asked for "
            + "that ran on the person's approval, in order, with its values and kept answer, once; another agent, a "
            + "tool call, a turn that doesn't finish the request and a card that didn't run are told nothing")
    void finishNoteTellsTheAskingAgent() {
        String asker = IntentFactsService.actorKey(chain("advisor"));
        HoldOutcome order = holdTool(ORDER, args("symbol", "TSLA", "side", "BUY", "quantity", 10),
                IntentFacts.CHANGE_IN_READ_ONLY);
        HoldOutcome reply = holdTool(REPLY, args("ticket_id", "T-10482", "audience", "REQUESTER", "body", "Hi"),
                IntentFacts.CHANGE_IN_READ_ONLY);
        HoldOutcome waiting = holdTool(ORDER, args("symbol", "MSFT", "side", "BUY", "quantity", 5),
                IntentFacts.CHANGE_IN_READ_ONLY);
        store.set(order.holdId(), HoldStatus.DONE, null);
        store.set(reply.holdId(), HoldStatus.FAILED, null);
        service.setResultStore(keptEach(Map.of(
                order.holdId(), ended(order.holdId(), "DONE", "Order placed", false),
                reply.holdId(), ended(reply.holdId(), "FAILED", "Ticket T-10482 is closed", true),
                waiting.holdId(), ended(waiting.holdId(), "DONE", "MSFT order placed", false))));

        assertThat(service.finishNote(finishingWork("news"), TENANT, Instant.now())).as("another agent").isNull();
        Hop tool = finishing(ORDER, args("symbol", "TSLA", "side", "BUY", "quantity", 10));
        tool.resolve(asker, ORDER);
        assertThat(service.finishNote(tool, TENANT, Instant.now())).as("a tool call isn't work handed over")
                .isNull();
        Hop notFinishing = hop(CapabilityType.SKILL, asker + ".help", args("input", "Buy 10 TSLA"));
        notFinishing.resolve(asker, "help");
        assertThat(service.finishNote(notFinishing, TENANT, Instant.now())).as("not finishing").isNull();

        String note = service.finishNote(finishingWork(asker), TENANT, Instant.now());
        assertThat(note).startsWith(HoldService.FINISH_NOTE_HEAD + "\n1. ");
        assertThat(note).contains(ORDER + " with {\"quantity\":10,\"side\":\"BUY\",\"symbol\":\"TSLA\"}: it ran. "
                + "Its answer: Order placed");
        assertThat(note).contains(REPLY + " with {\"audience\":\"REQUESTER\",\"body\":\"Hi\",\"ticket_id\":"
                + "\"T-10482\"}: it ran, and it reported a failure. Its answer: Ticket T-10482 is closed");
        assertThat(note.indexOf(ORDER)).as("in the order asked").isLessThan(note.indexOf(REPLY));
        assertThat(note).as("a card that didn't run").doesNotContain("MSFT");
        assertThat(service.finishNote(finishingWork(asker), TENANT, Instant.now())).as("told once").isNull();
        assertThat(service.hold(request(finishing(ORDER, args("symbol", "TSLA", "side", "BUY", "quantity", 10)),
                facts(IntentFacts.CHANGE_IN_READ_ONLY))).result()).as("asked again after being told")
                .isEqualTo(HoldOutcome.Result.ALREADY_HANDLED);
    }

    @Test
    @DisplayName("step 106: a told step's answer reads as the agent would have read it, and nothing is told when "
            + "the kept results can't be read")
    void finishNoteAnswers() {
        assertThat(HoldService.toldLine(2, "billing_create_refund", Map.of("payment_id", "PAY-90312"),
                ended(UUID.randomUUID(), "DONE", "  Refund RF-1: USD 84.00 of PAY-90312  ", false)))
                .isEqualTo("2. billing_create_refund with {\"payment_id\":\"PAY-90312\"}: it ran. Its answer: Refund RF-1: "
                        + "USD 84.00 of PAY-90312");
        assertThat(HoldService.toldLine(1, "news.sentiment", null, ended(UUID.randomUUID(), "DONE", " ", false)))
                .isEqualTo("1. news.sentiment: it ran. It answered nothing.");
        assertThat(HoldService.answerText(null)).isEmpty();

        String asker = IntentFactsService.actorKey(chain("advisor"));
        HoldOutcome order = holdTool(ORDER, args("symbol", "TSLA", "side", "BUY", "quantity", 10),
                IntentFacts.CHANGE_IN_READ_ONLY);
        store.set(order.holdId(), HoldStatus.DONE, null);
        com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore broken =
                mock(com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore.class);
        when(broken.serveOnce(any(), any(), any(), any(), any())).thenThrow(new IllegalStateException("db down"));
        service.setResultStore(broken);
        assertThat(service.finishNote(finishingWork(asker), TENANT, Instant.now())).isNull();
    }

    private Hop finishingHandover(String message) {
        Hop h = hop(CapabilityType.SKILL, "billing.refund", args("input", message));
        h.markFinishes(taskId);
        h.setRun(UUID.randomUUID(), com.ws.wsAgenticSecurityGateway.intent.run.RunOrigin.CARRIED);
        return h;
    }

    @Test
    @DisplayName("Build order step 89: work the person approved handing over, handed over again while they finish the "
            + "answer, gets the other agent's kept reply once; nothing is held or sent again")
    void finishingHandoverServed() {
        String message = "Refund EUR 1,500.00 for order 1042";
        StoredHold card = heldHandover(message);
        store.set(card.id(), HoldStatus.DONE, null);
        com.fasterxml.jackson.databind.node.ObjectNode reply = new com.fasterxml.jackson.databind.ObjectMapper()
                .createObjectNode().put("kind", "message").put("messageId", "m-1");
        com.ws.wsAgenticSecurityGateway.intent.result.KeptAnswer kept =
                com.ws.wsAgenticSecurityGateway.intent.result.KeptAnswer.ofSkill(reply);
        service.setResultStore(keptOnce(card.id(), kept));
        int created = store.created.size();

        Hop again = finishingHandover(message);
        HoldOutcome o = service.hold(request(again, facts(IntentFacts.HANDOVER_ASK), IntentRules.HANDOVER_ASK));
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.SERVED);
        assertThat(o.holdId()).isEqualTo(card.id());
        assertThat(again.keptAnswer()).isSameAs(kept);
        assertThat(store.created).as("no new card").hasSize(created);

        Hop third = finishingHandover(message);
        HoldOutcome o3 = service.hold(request(third, facts(IntentFacts.HANDOVER_ASK), IntentRules.HANDOVER_ASK));
        assertThat(o3.result()).as("only once").isEqualTo(HoldOutcome.Result.ALREADY_HANDLED);
        assertThat(third.keptAnswer()).isNull();
    }

    @Test
    @DisplayName("Build order step 88: an approved prompt asked again while the person finishes the answer gets its "
            + "kept answer, once; an answer kept as another kind of step's is never handed over")
    void finishingPromptServed() {
        HoldOutcome first = service.hold(request(hop(CapabilityType.PROMPT, "crew_brief", args("flight", "BA117")),
                facts(IntentFacts.UNLABELLED), IntentRules.UNLABELLED));
        assertThat(first.result()).isEqualTo(HoldOutcome.Result.HELD);
        store.set(first.holdId(), HoldStatus.DONE, null);
        com.ws.wsAgenticSecurityGateway.intent.result.KeptAnswer kept =
                com.ws.wsAgenticSecurityGateway.intent.result.KeptAnswer.ofPrompt(
                        new io.modelcontextprotocol.spec.McpSchema.GetPromptResult("Brief", List.of()));
        service.setResultStore(keptOnce(first.holdId(), kept));
        Hop again = hop(CapabilityType.PROMPT, "crew_brief", args("flight", "BA117"));
        again.markFinishes(taskId);
        again.setRun(UUID.randomUUID(), com.ws.wsAgenticSecurityGateway.intent.run.RunOrigin.CARRIED);
        HoldOutcome o = service.hold(request(again, facts(IntentFacts.UNLABELLED), IntentRules.UNLABELLED));
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.SERVED);
        assertThat(again.keptAnswer()).isSameAs(kept);

        newTask();
        HoldOutcome other = service.hold(request(hop(CapabilityType.PROMPT, "crew_brief", args("flight", "BA118")),
                facts(IntentFacts.UNLABELLED), IntentRules.UNLABELLED));
        store.set(other.holdId(), HoldStatus.DONE, null);
        service.setResultStore(keptOnce(other.holdId(), new com.ws.wsAgenticSecurityGateway.intent.result.KeptAnswer(
                List.of(), false, null)));
        Hop wrongKind = hop(CapabilityType.PROMPT, "crew_brief", args("flight", "BA118"));
        wrongKind.markFinishes(taskId);
        wrongKind.setRun(UUID.randomUUID(), com.ws.wsAgenticSecurityGateway.intent.run.RunOrigin.CARRIED);
        HoldOutcome refused = service.hold(request(wrongKind, facts(IntentFacts.UNLABELLED), IntentRules.UNLABELLED));
        assertThat(refused.result()).isEqualTo(HoldOutcome.Result.ALREADY_HANDLED);
        assertThat(wrongKind.keptAnswer()).isNull();
    }

    @Test
    @DisplayName("finishing the answer: an allowed call the person approved earlier is served the same way")
    void finishingAllowedCallServed() {
        HoldOutcome first = holdTool(QUOTE, args("symbol", "TSLA"));
        store.set(first.holdId(), HoldStatus.DONE, null);
        com.ws.wsAgenticSecurityGateway.intent.result.KeptAnswer kept =
                new com.ws.wsAgenticSecurityGateway.intent.result.KeptAnswer(
                        List.of(new io.modelcontextprotocol.spec.McpSchema.TextContent("Quote: 250")), false, null);
        service.setResultStore(keptOnce(first.holdId(), kept));
        Hop again = finishing(QUOTE, args("symbol", "TSLA"));
        Optional<HoldOutcome> prior = service.priorHold(allowed(again));
        assertThat(prior).isPresent();
        assertThat(prior.get().result()).isEqualTo(HoldOutcome.Result.SERVED);
        assertThat(again.keptAnswer()).isSameAs(kept);
    }

    @Test
    @DisplayName("finishing the answer: the kept result goes only to the agent that asked for the call; another agent "
            + "is refused as already handled")
    void keptResultOnlyForSameAgent() {
        HoldOutcome first = holdTool(ORDER, args("symbol", "TSLA", "side", "BUY", "quantity", 10),
                IntentFacts.CHANGE_IN_READ_ONLY);
        store.set(first.holdId(), HoldStatus.DONE, null);
        com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore r = keptOnce(first.holdId(),
                new com.ws.wsAgenticSecurityGateway.intent.result.KeptAnswer(List.of(), false, null));
        service.setResultStore(r);
        Hop other = finishing(ORDER, args("symbol", "TSLA", "side", "BUY", "quantity", 10));
        HoldOutcome o = service.hold(request(other, facts(IntentFacts.CHANGE_IN_READ_ONLY), chain("fundamentals"),
                false));
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.ALREADY_HANDLED);
        assertThat(other.keptAnswer()).isNull();
        verify(r, never()).serveOnce(any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("outside a turn that finishes the request, a handled call stays handled: no result is handed over")
    void notFinishingStaysHandled() {
        HoldOutcome first = holdTool(ORDER, args("symbol", "TSLA", "side", "BUY", "quantity", 10),
                IntentFacts.CHANGE_IN_READ_ONLY);
        store.set(first.holdId(), HoldStatus.DONE, null);
        com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore r = keptOnce(first.holdId(),
                new com.ws.wsAgenticSecurityGateway.intent.result.KeptAnswer(List.of(), false, null));
        service.setResultStore(r);
        HoldOutcome o = holdTool(ORDER, args("symbol", "TSLA", "side", "BUY", "quantity", 10),
                IntentFacts.CHANGE_IN_READ_ONLY);
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.ALREADY_HANDLED);

        Hop otherRequest = finishing(ORDER, args("symbol", "TSLA", "side", "BUY", "quantity", 10));
        otherRequest.markFinishes(UUID.randomUUID()); // finishing another request
        assertThat(service.hold(request(otherRequest, facts(IntentFacts.CHANGE_IN_READ_ONLY))).result())
                .isEqualTo(HoldOutcome.Result.ALREADY_HANDLED);
        verify(r, never()).serveOnce(any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("finishing the answer: a call that may or may not have run, or is still running, is never served")
    void onlyRanOrFailedServed() {
        for (HoldStatus status : List.of(HoldStatus.EXECUTING, HoldStatus.OUTCOME_UNKNOWN)) {
            newTask();
            HoldOutcome first = holdTool(ORDER, args("symbol", "TSLA", "side", "BUY", "quantity", 10),
                    IntentFacts.CHANGE_IN_READ_ONLY);
            store.set(first.holdId(), status, null);
            com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore r = keptOnce(first.holdId(),
                    new com.ws.wsAgenticSecurityGateway.intent.result.KeptAnswer(List.of(), false, null));
            service.setResultStore(r);
            HoldOutcome o = service.hold(request(finishing(ORDER, args("symbol", "TSLA", "side", "BUY", "quantity",
                    10)), facts(IntentFacts.CHANGE_IN_READ_ONLY)));
            assertThat(o.result()).as(status.name()).isEqualTo(HoldOutcome.Result.ALREADY_HANDLED);
            verify(r, never()).serveOnce(any(), any(), any(), any(), any());
        }
    }

    @Test
    @DisplayName("finishing the answer: a hold whose sealed record doesn't verify is never served")
    void unverifiedHoldNotServed() {
        HoldOutcome first = holdTool(ORDER, args("symbol", "TSLA", "side", "BUY", "quantity", 10),
                IntentFacts.CHANGE_IN_READ_ONLY);
        store.set(first.holdId(), HoldStatus.DONE, null);
        store.edited.add(first.holdId());
        com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore r = keptOnce(first.holdId(),
                new com.ws.wsAgenticSecurityGateway.intent.result.KeptAnswer(List.of(), false, null));
        service.setResultStore(r);
        HoldOutcome o = service.hold(request(finishing(ORDER, args("symbol", "TSLA", "side", "BUY", "quantity", 10)),
                facts(IntentFacts.CHANGE_IN_READ_ONLY)));
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.ALREADY_HANDLED);
        verify(r, never()).serveOnce(any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("the same call while its hold is past its expiry: expired now, and refused")
    void pendingPastExpiry() {
        HoldOutcome first = holdTool(QUOTE, args("symbol", "TSLA"));
        store.set(first.holdId(), HoldStatus.PENDING, Instant.now().minusSeconds(1));
        HoldOutcome again = holdTool(QUOTE, args("symbol", "TSLA"));
        assertThat(again.result()).isEqualTo(HoldOutcome.Result.EXPIRED);
        assertThat(store.rows.get(first.holdId()).status()).isEqualTo(HoldStatus.EXPIRED);
        verify(audit).auditIntentHold(eq(AuditEventType.INTENT_HOLD_EXPIRED), any(), any(), any(), any(), any(),
                any(), any(), any(), any(), any(), any(), any(), any(), any(), eq(RunStamp.NONE));
    }

    @Test
    @DisplayName("M0b step 10: a held step's record carries the step's run, so the run's report shows the hold")
    void heldRecordCarriesTheRun() {
        UUID run = UUID.randomUUID();
        Hop h = hop(CapabilityType.TOOL, ORDER, args("symbol", "TSLA", "side", "BUY", "quantity", 5));
        h.setRun(run, com.ws.wsAgenticSecurityGateway.intent.run.RunOrigin.CONSOLE);
        HoldOutcome o = service.hold(request(h, facts(IntentFacts.CHANGE_IN_READ_ONLY)));
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.HELD);
        verify(audit).auditIntentHold(eq(AuditEventType.INTENT_HOLD_CREATED), eq(TENANT), any(), any(), any(), any(),
                eq(ORDER), any(), any(), any(), eq(-33020), any(), any(), any(), any(), eq(new RunStamp(run, "ON")));
    }

    @Test
    @DisplayName("M0b step 10: an expired card's record carries its request's run (no state: it isn't a step)")
    void expiredRecordCarriesTheRun() {
        UUID run = UUID.randomUUID();
        com.ws.wsAgenticSecurityGateway.intent.run.RunStore runs =
                mock(com.ws.wsAgenticSecurityGateway.intent.run.RunStore.class);
        when(runs.runIdForTask(TENANT, taskId)).thenReturn(java.util.Optional.of(run));
        service.setRunStore(runs);
        HoldOutcome first = holdTool(QUOTE, args("symbol", "TSLA"));
        store.set(first.holdId(), HoldStatus.PENDING, Instant.now().minusSeconds(1));
        assertThat(holdTool(QUOTE, args("symbol", "TSLA")).result()).isEqualTo(HoldOutcome.Result.EXPIRED);
        verify(audit).auditIntentHold(eq(AuditEventType.INTENT_HOLD_EXPIRED), any(), any(), any(), any(), any(),
                any(), any(), any(), any(), any(), any(), any(), any(), any(), eq(new RunStamp(run, null)));
    }

    @Test
    @DisplayName("at most 3 held calls wait per request; holds past their expiry don't count; the 4th live one is refused")
    void cap() {
        List<UUID> ids = new ArrayList<>();
        for (int i = 0; i < 3; i++) {
            HoldOutcome o = holdTool(SEARCH, args("q", "C" + i));
            assertThat(o.result()).isEqualTo(HoldOutcome.Result.HELD);
            ids.add(o.holdId());
        }
        HoldOutcome fourth = holdTool(SEARCH, args("q", "C3"));
        assertThat(fourth.result()).isEqualTo(HoldOutcome.Result.CAP_REACHED);
        assertThat(fourth.waiting()).isFalse();

        store.set(ids.get(0), HoldStatus.PENDING, Instant.now().minusSeconds(1)); // overdue, not yet swept
        assertThat(holdTool(SEARCH, args("q", "C3")).result()).isEqualTo(HoldOutcome.Result.HELD);
    }

    @Test
    @DisplayName("a limit on held calls per request in all (declined ones keep their place); 'continue?' is exempt")
    void lifetimeLimit() {
        props.setMaxHoldsPerTask(5);
        for (int i = 0; i < 5; i++) {
            HoldOutcome o = holdTool(SEARCH, args("q", "L" + i));
            assertThat(o.result()).isEqualTo(HoldOutcome.Result.HELD);
            store.set(o.holdId(), HoldStatus.REJECTED, null);
        }
        HoldOutcome sixth = holdTool(SEARCH, args("q", "L5"));
        assertThat(sixth.result()).isEqualTo(HoldOutcome.Result.HOLD_LIMIT);
        assertThat(sixth.waiting()).isFalse();
        assertThat(overBudget(CapabilityType.SKILL, "news.sentiment", args("input", "x")).result())
                .as("the budget never ends a request on its own").isEqualTo(HoldOutcome.Result.BUDGET_ASKED);
        assertThat(state.budgetQuestionPending()).isTrue();
    }

    @Test
    @DisplayName("arguments over 64 KiB (UTF-8 bytes of the canonical JSON) are refused before anything is stored")
    void tooLarge() {
        // {"symbol":"<value>"} has 13 bytes around the value.
        assertThat(holdTool(SEARCH, args("symbol", "x".repeat(65_523))).result()).isEqualTo(HoldOutcome.Result.HELD);
        newTask();
        assertThat(holdTool(SEARCH, args("symbol", "x".repeat(65_524))).result())
                .isEqualTo(HoldOutcome.Result.TOO_LARGE);
        assertThat(holdTool(SEARCH, args("symbol", "é".repeat(32_762))).result()).as("bytes, not characters")
                .isEqualTo(HoldOutcome.Result.TOO_LARGE);
        assertThat(store.created).hasSize(1);
    }

    @Test
    @DisplayName("Build order step 88: a prompt and a resource read that ask wait for the person like a tool call: the "
            + "prompt's inputs and the read's exact address are held, the same step again is the same hold, and its "
            + "identity is its own kind's, never a tool call's")
    void promptsAndReadsWait() {
        HoldOutcome prompt = service.hold(request(hop(CapabilityType.PROMPT, "crew_brief", args("flight", "BA117")),
                facts(IntentFacts.UNLABELLED), IntentRules.UNLABELLED));
        assertThat(prompt.result()).isEqualTo(HoldOutcome.Result.HELD);
        assertThat(prompt.waiting()).isTrue();
        assertThat(prompt.detail()).contains(prompt.holdId().toString());
        NewHold heldPrompt = lastCreated();
        assertThat(heldPrompt.capabilityType()).isEqualTo("PROMPT");
        assertThat(heldPrompt.card()).isEqualTo(HoldCard.UNLABELLED);
        assertThat(heldPrompt.argsJson()).isEqualTo("{\"flight\":\"BA117\"}");
        assertThat(heldPrompt.ownCredentials()).isFalse();

        HoldOutcome samePrompt = service.hold(request(hop(CapabilityType.PROMPT, "crew_brief", args("flight",
                "BA117")), facts(IntentFacts.UNLABELLED), IntentRules.UNLABELLED));
        assertThat(samePrompt.result()).as("the same prompt again").isEqualTo(HoldOutcome.Result.SAME);
        assertThat(samePrompt.holdId()).isEqualTo(prompt.holdId());
        HoldOutcome otherFlight = service.hold(request(hop(CapabilityType.PROMPT, "crew_brief", args("flight",
                "BA118")), facts(IntentFacts.UNLABELLED), IntentRules.UNLABELLED));
        assertThat(otherFlight.holdId()).as("other inputs, another hold").isNotEqualTo(prompt.holdId());

        Hop board = new Hop(CapabilityType.RESOURCE, "flight_status", null, "flights://BA117/status",
                RequestContext.empty());
        Hop otherBoard = new Hop(CapabilityType.RESOURCE, "flight_status", null, "flights://BA118/status",
                RequestContext.empty());
        for (Hop each : List.of(board, otherBoard)) {
            each.resolve("server", "flights://{flight}/status");
            each.setTraceId("trace-1");
            each.setTaskRef(new TaskRef(taskId, S256));
            each.setIntentReservation(new IntentReservation(taskId, state, "loop-key", true, Map.of(), false, false,
                    "flight_status", envelope));
        }
        HoldOutcome read = service.hold(request(board, facts(IntentFacts.UNLABELLED), IntentRules.UNLABELLED));
        assertThat(read.result()).isEqualTo(HoldOutcome.Result.HELD);
        NewHold heldRead = lastCreated();
        assertThat(heldRead.capabilityType()).isEqualTo("RESOURCE");
        assertThat(heldRead.argsJson()).as("the exact address read").isEqualTo(
                "{\"uri\":\"flights://BA117/status\"}");
        HoldOutcome otherRead = service.hold(request(otherBoard, facts(IntentFacts.UNLABELLED),
                IntentRules.UNLABELLED));
        assertThat(otherRead.holdId()).as("another address, another hold").isNotEqualTo(read.holdId());

        HoldOutcome tool = holdTool("crew_brief", args("flight", "BA117"));
        assertThat(tool.holdId()).as("a tool call with the same name and values is another call")
                .isNotEqualTo(prompt.holdId());
        assertThat(service.hold(request(hop(CapabilityType.RESOURCE_TEMPLATE, "x", args()), facts(), "ask-rule"))
                .result()).as("a step of no kind that waits is still refused").isEqualTo(
                HoldOutcome.Result.NOT_HOLDABLE);
    }

    @Test
    @DisplayName("Build order step 88: a prompt or read the person approved and that ran is served its kept answer "
            + "only when the agent that asked finishes the answer, and only as a step of the same kind")
    void keptAnswersByKind() {
        assertThat(HoldService.keepsAnswer(CapabilityType.TOOL)).isTrue();
        assertThat(HoldService.keepsAnswer(CapabilityType.PROMPT)).isTrue();
        assertThat(HoldService.keepsAnswer(CapabilityType.RESOURCE)).isTrue();
        assertThat(HoldService.keepsAnswer(CapabilityType.SKILL)).as("a handover's answer is the person's").isFalse();
        assertThat(HoldService.holdable(CapabilityType.RESOURCE_TEMPLATE)).isFalse();
    }

    @Test
    @DisplayName("Build order step 88: work handed to another agent that stopped partway waits for the person on its "
            + "own card, keeping what the other agent said and its task's ids beside the handover's inputs; the same "
            + "handover again gets that hold; nothing is held outside On or for a request that isn't valid")
    void stoppedPartwayWaits() {
        com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityResult.Interruption stopped =
                new com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityResult.Interruption("task-7",
                        "ctx-3", "Which fiscal year do you mean?", false);
        Hop h = hop(CapabilityType.SKILL, "fundamentals.report", args("input", "Annual report for AAPL"));
        Optional<HoldOutcome> o = service.holdInterrupted(allowed(h), stopped);
        assertThat(o).isPresent();
        assertThat(o.get().result()).isEqualTo(HoldOutcome.Result.HELD);
        assertThat(o.get().waiting()).isTrue();
        NewHold held = lastCreated();
        assertThat(held.card()).isEqualTo(HoldCard.PEER_INTERRUPTED);
        assertThat(held.asks()).containsExactly("PEER_INTERRUPTED");
        assertThat(held.askedBy()).as("no rule asked; the run may not be asked anything new").isEmpty();
        assertThat(held.reason()).isEqualTo(HoldService.PEER_NEEDS_INPUT);
        assertThat(held.retypes()).isEmpty();
        Map<String, Object> kept = readJson(held.argsJson());
        assertThat(kept.get("input")).isEqualTo("Annual report for AAPL");
        assertThat(HoldService.peerTurnOf(kept)).isEqualTo(stopped);
        assertThat(HoldService.withoutPeerTurn(kept)).containsOnlyKeys("input");

        Hop again = hop(CapabilityType.SKILL, "fundamentals.report", args("input", "Annual report for AAPL"));
        Optional<HoldOutcome> prior = service.priorHold(allowed(again));
        assertThat(prior).as("the same handover again waits on the same hold").isPresent();
        assertThat(prior.get().holdId()).isEqualTo(o.get().holdId());
        assertThat(prior.get().waiting()).isTrue();

        com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityResult.Interruption signIn =
                new com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityResult.Interruption("task-8", null,
                        "x".repeat(5000), true);
        Hop other = hop(CapabilityType.SKILL, "fundamentals.report", args("input", "Annual report for MSFT"));
        assertThat(service.holdInterrupted(allowed(other), signIn)).isPresent();
        NewHold second = lastCreated();
        assertThat(second.reason()).isEqualTo(HoldService.PEER_NEEDS_SIGN_IN);
        com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityResult.Interruption read =
                HoldService.peerTurnOf(readJson(second.argsJson()));
        assertThat(read.contextId()).isNull();
        assertThat(read.said()).hasSize(HoldService.MAX_PEER_SAID).endsWith("\u2026");

        int made = store.created.size();
        Hop tool = hop(CapabilityType.TOOL, "fundamentals.report", args("input", "x"));
        assertThat(service.holdInterrupted(allowed(tool), stopped)).as("only a handover stops partway").isEmpty();
        Hop noTask = hop(CapabilityType.SKILL, "fundamentals.report", args("input", "Report for IBM"));
        noTask.setTaskRef(null);
        assertThat(service.holdInterrupted(allowed(noTask), stopped)).as("no valid request").isEmpty();
        assertThat(service.holdInterrupted(allowed(hop(CapabilityType.SKILL, "fundamentals.report",
                args("input", "Report for IBM"))), new com.ws.wsAgenticSecurityGateway.orchestration.model
                .CapabilityResult.Interruption(null, null, "?", false))).as("no task to continue").isEmpty();
        assertThat(service.holdInterrupted(null, stopped)).isEmpty();
        assertThat(store.created).hasSize(made);
    }

    @Test
    @DisplayName("Build order step 98: a read's answer that waits for the person is kept as held on its own card, the "
            + "card naming what it read; the same read again waits on that hold without a new one; an answer that "
            + "can't be kept takes its card away and reaches no one; nothing is held for a handover, a failed call, "
            + "or with no store to keep it")
    void answerHeld() {
        com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore r =
                mock(com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore.class);
        when(r.keep(any(), any(), any(), any(), any(), any(), any(), anyBoolean(), any(), any())).thenReturn(true);
        service.setResultStore(r);
        Map<String, Object> structured = Map.of("holding", Map.of("symbol", "GM", "shares", 40));
        com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityResult answer =
                new com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityResult(false, "GM: 40 shares", 1,
                        "text", List.of(), "GM: 40 shares", false, structured);
        Hop h = hop(CapabilityType.TOOL, QUOTE, args("symbol", "GM"));
        Optional<HoldOutcome> o = service.holdAnswer(allowed(h), answer, List.of("GM"));
        assertThat(o).isPresent();
        assertThat(o.get().result()).isEqualTo(HoldOutcome.Result.HELD);
        assertThat(o.get().waiting()).isTrue();
        assertThat(o.get().detail()).contains(o.get().holdId().toString()).contains("Do not retry");
        NewHold held = lastCreated();
        assertThat(held.card()).isEqualTo(HoldCard.ANSWER_HELD);
        assertThat(held.asks()).containsExactly("ANSWER_HELD");
        assertThat(held.retypes()).isEmpty();
        assertThat(held.reason()).contains("GM").contains("earlier answer");
        verify(r).keep(eq(o.get().holdId()), eq(taskId), eq(TENANT), eq(
                com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore.HELD), any(), eq("TOOL"), any(),
                eq(false), eq(structured), any());

        Optional<HoldOutcome> prior = service.priorHold(allowed(hop(CapabilityType.TOOL, QUOTE, args("symbol", "GM"))));
        assertThat(prior).as("the same read waits on the same hold").isPresent();
        assertThat(prior.get().holdId()).isEqualTo(o.get().holdId());
        assertThat(prior.get().waiting()).isTrue();

        when(r.keep(any(), any(), any(), any(), any(), any(), any(), anyBoolean(), any(), any())).thenReturn(false);
        Hop f = hop(CapabilityType.TOOL, QUOTE, args("symbol", "F"));
        assertThat(service.holdAnswer(allowed(f), answer, List.of("F"))).as("couldn't be kept").isEmpty();
        assertThat(store.rows.values()).filteredOn(x -> x.card() == HoldCard.ANSWER_HELD)
                .extracting(com.ws.wsAgenticSecurityGateway.intent.model.StoredHold::status)
                .containsExactlyInAnyOrder(HoldStatus.PENDING, HoldStatus.CANCELLED);

        int made = store.created.size();
        assertThat(service.holdAnswer(allowed(hop(CapabilityType.SKILL, "fundamentals.report",
                args("input", "x"))), answer, List.of())).isEmpty();
        assertThat(service.holdAnswer(allowed(hop(CapabilityType.TOOL, QUOTE, args("symbol", "TM"))),
                com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityResult.error("down"), List.of()))
                .isEmpty();
        assertThat(service.holdAnswer(null, answer, List.of())).isEmpty();
        service.setResultStore(null);
        assertThat(service.holdAnswer(allowed(hop(CapabilityType.TOOL, QUOTE, args("symbol", "HMC"))), answer,
                List.of())).isEmpty();
        assertThat(store.created).hasSize(made);
    }

    private static Map<String, Object> readJson(String json) {
        try {
            return new com.fasterxml.jackson.databind.ObjectMapper().readValue(json,
                    new com.fasterxml.jackson.core.type.TypeReference<Map<String, Object>>() { });
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    // ── Build order step 89: steps an approved run caused ──────────────────────────────────────────────────

    /** A handover the person was asked about, with the values its message carries that the request lacks. */
    private StoredHold heldHandover(String message, MessageScanner.Retype... typed) {
        Hop h = hop(CapabilityType.SKILL, "billing.refund", args("input", message));
        h.noteRetypes(List.of(typed));
        HoldOutcome o = service.hold(request(h, facts(IntentFacts.HANDOVER_ASK), IntentRules.HANDOVER_ASK));
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.HELD);
        return store.rows.get(o.holdId());
    }

    private ApprovalClaim.Value approvalOf(StoredHold card) {
        return new ApprovalClaim.Value(card.id(), card.callMac(), Instant.now().plusSeconds(120).getEpochSecond());
    }

    @Test
    @DisplayName("Build order step 89: a step an approved run caused never raises a card of its own: approved work "
            + "can't ask the person again, so it's refused in plain words and nothing is held")
    void approvedRunAsksNothing() {
        StoredHold card = heldHandover("Refund EUR 1,500.00 to pay@evil.example");
        int before = store.created.size();
        for (String ask : List.of(IntentFacts.CHANGE_NOT_CONFIRMED, IntentFacts.ADD_OFFERED,
                IntentFacts.UNCOVERED_INPUT)) {
            Hop h = hop(CapabilityType.TOOL, ORDER, args("symbol", "AAPL", "side", "BUY", "quantity", 1));
            h.setCarriedApproval(approvalOf(card));
            HoldOutcome o = service.hold(request(h, facts(ask)));
            assertThat(o.result()).as(ask).isEqualTo(HoldOutcome.Result.APPROVED_RUN_NO_ASK);
            assertThat(o.waiting()).isFalse();
            assertThat(o.holdId()).as("names the card the person approved").isEqualTo(card.id());
            assertThat(o.detail()).isEqualTo(HoldService.APPROVED_RUN_NO_ASK);
        }
        assertThat(store.created).hasSize(before);

        // a blocking fact is still the blocking fact's refusal
        Hop blocked = hop(CapabilityType.TOOL, ORDER, args("symbol", "AAPL"));
        blocked.setCarriedApproval(approvalOf(card));
        assertThat(service.hold(request(blocked, facts(IntentFacts.OFF_TASK))).result())
                .isEqualTo(HoldOutcome.Result.DENY_FACT);
        // the approved run itself, not carried, is unaffected
        Hop own = hop(CapabilityType.TOOL, ORDER, args("symbol", "AAPL", "side", "BUY", "quantity", 2));
        own.setApproval(approvalOf(card));
        assertThat(service.hold(request(own, facts(IntentFacts.CHANGE_NOT_CONFIRMED))).result())
                .isEqualTo(HoldOutcome.Result.HELD);
    }

    @Test
    @DisplayName("Build order step 89: a second change under one approved card is recorded as refused, naming the "
            + "card, so the run's report says why it wasn't sent; nothing else is recorded this way, and it never throws")
    @SuppressWarnings("unchecked")
    void approvedChangeMadeRecorded() {
        StoredHold card = heldHandover("Refund EUR 1,500.00 to pay@evil.example");
        Hop h = hop(CapabilityType.TOOL, ORDER, args("symbol", "AAPL", "side", "SELL", "quantity", 3));
        HoldRequest q = new HoldRequest(h, null, TENANT, "MCP", null, "session-1", "corr-1", "advisor", null, null, 3,
                false, null);
        HoldOutcome made = new HoldOutcome(HoldOutcome.Result.APPROVED_CHANGE_MADE, card.id(), false, "made once");
        service.recordApprovedChangeMade(q, made);
        ArgumentCaptor<Map<String, Object>> payload = ArgumentCaptor.forClass(Map.class);
        verify(audit).auditIntentHold(eq(AuditEventType.INTENT_HOLD_REFUSED), eq(TENANT), any(), eq("corr-1"),
                eq("session-1"), eq("advisor"), eq(ORDER), eq("TOOL"), any(), eq("MCP"),
                eq(com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode.PDP_DENIED.getCode()), payload.capture(),
                eq("made once"), any(), eq(3), any());
        assertThat(payload.getValue()).containsEntry("holdId", card.id().toString())
                .containsEntry("outcome", "APPROVED_CHANGE_MADE");

        service.recordApprovedChangeMade(q, new HoldOutcome(HoldOutcome.Result.APPROVED_RUN_NO_ASK, card.id(), false,
                "other"));
        service.recordApprovedChangeMade(null, made);
        service.recordApprovedChangeMade(q, null);
        verify(audit, times(1)).auditIntentHold(eq(AuditEventType.INTENT_HOLD_REFUSED), any(), any(), any(), any(),
                any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any());

        doThrow(new IllegalStateException("records down")).when(audit).auditIntentHold(any(), any(), any(), any(),
                any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any());
        service.recordApprovedChangeMade(q, made); // never throws
    }

    @Test
    @DisplayName("Build order step 89: the card a step's token names counts only when it checks out: the same request "
            + "and tenant, work handed to another agent, the exact call approved on it, and its run claimed")
    void approvedCardChecks() {
        StoredHold card = heldHandover("Refund EUR 1,500.00 to pay@evil.example",
                new MessageScanner.Retype("AMOUNT:EUR", "EUR:150000", "an amount of money"),
                new MessageScanner.Retype("EMAIL", "pay@evil.example", "an email address"));
        ApprovalClaim.Value approval = approvalOf(card);
        assertThat(service.approvedCard(approval, taskId, TENANT)).as("not claimed: still waiting").isEmpty();

        for (HoldStatus claimed : List.of(HoldStatus.EXECUTING, HoldStatus.DONE, HoldStatus.FAILED,
                HoldStatus.OUTCOME_UNKNOWN)) {
            store.set(card.id(), claimed, null);
            assertThat(service.approvedCard(approval, taskId, TENANT)).as(claimed.name()).isPresent();
        }
        for (HoldStatus never : List.of(HoldStatus.REJECTED, HoldStatus.EXPIRED, HoldStatus.CANCELLED)) {
            store.set(card.id(), never, null);
            assertThat(service.approvedCard(approval, taskId, TENANT)).as(never.name()).isEmpty();
        }
        store.set(card.id(), HoldStatus.EXECUTING, null);
        assertThat(service.approvedCard(approval, UUID.randomUUID(), TENANT)).as("another request").isEmpty();
        assertThat(service.approvedCard(approval, taskId, "other.tenant")).as("another tenant").isEmpty();
        assertThat(service.approvedCard(new ApprovalClaim.Value(card.id(), "A".repeat(43), approval.until()), taskId,
                TENANT)).as("another call").isEmpty();
        assertThat(service.approvedCard(new ApprovalClaim.Value(UUID.randomUUID(), card.callMac(), approval.until()),
                taskId, TENANT)).as("no such card").isEmpty();
        assertThat(service.approvedCard(null, taskId, TENANT)).isEmpty();

        HoldOutcome tool = holdTool(ORDER, args("symbol", "AAPL", "side", "BUY", "quantity", 1),
                IntentFacts.CHANGE_NOT_CONFIRMED);
        store.set(tool.holdId(), HoldStatus.EXECUTING, null);
        StoredHold toolCard = store.rows.get(tool.holdId());
        assertThat(service.approvedCard(approvalOf(toolCard), taskId, TENANT)).as("a tool call hands nothing over")
                .isEmpty();

        store.edited.add(card.id());
        assertThat(service.approvedCard(approval, taskId, TENANT)).as("changed outside the gateway").isEmpty();
        store.edited.remove(card.id());
        store.failVerify = new IllegalStateException("db down");
        assertThat(service.approvedCard(approval, taskId, TENANT)).as("never throws").isEmpty();
        store.failVerify = null;
    }

    @Test
    @DisplayName("Build order step 89: a value counts as typed on the card only by its kind and exact value; the card's "
            + "one change is made once, and only once its run is claimed")
    void typedOnCardAndOneChange() {
        StoredHold card = heldHandover("Refund EUR 1,500.00 to pay@evil.example",
                new MessageScanner.Retype("AMOUNT:EUR", "EUR:150000", "an amount of money"),
                new MessageScanner.Retype("EMAIL", "pay@evil.example", "an email address"));
        assertThat(service.useApprovedChange(card.id(), Instant.now())).as("not claimed yet").isFalse();
        store.set(card.id(), HoldStatus.EXECUTING, null);
        HoldService.ApprovedCard approved = service.approvedCard(approvalOf(card), taskId, TENANT).orElseThrow();
        assertThat(approved.id()).isEqualTo(card.id());
        assertThat(approved.hasTypedValues()).isTrue();
        assertThat(service.typedOnCard(approved, "EMAIL", "pay@evil.example")).isTrue();
        assertThat(service.typedOnCard(approved, "AMOUNT:EUR", "EUR:150000")).isTrue();
        assertThat(service.typedOnCard(approved, "AMOUNT:EUR", "EUR:150001")).as("another amount").isFalse();
        assertThat(service.typedOnCard(approved, "AMOUNT:USD", "EUR:150000")).as("another kind").isFalse();
        assertThat(service.typedOnCard(approved, "EMAIL", "EUR:150000")).as("a value of another box").isFalse();
        assertThat(service.typedOnCard(approved, null, "pay@evil.example")).isFalse();
        assertThat(service.typedOnCard(null, "EMAIL", "pay@evil.example")).isFalse();

        assertThat(service.useApprovedChange(card.id(), Instant.now())).isTrue();
        assertThat(service.useApprovedChange(card.id(), Instant.now())).as("only once").isFalse();
        assertThat(service.useApprovedChange(null, Instant.now())).isFalse();

        StoredHold plain = heldHandover("Refund the AAPL order");
        store.set(plain.id(), HoldStatus.DONE, null);
        assertThat(service.approvedCard(approvalOf(plain), taskId, TENANT).orElseThrow().hasTypedValues()).isFalse();
        store.failChangeMade = new IllegalStateException("db down");
        assertThat(service.useApprovedChange(plain.id(), Instant.now())).as("can't be recorded: not made").isFalse();
    }

    @Test
    @DisplayName("Build order step 87: work handed to another agent waits for the person: its exact message is held, "
            + "with the values to type again and the asking agent's own identity; the same handover again is the "
            + "same hold, and its identity is a handover's, never a tool call's")
    void handoverHeld() {
        RequestContext asked = new RequestContext(null, null, key -> com.ws.wsAgenticSecurityGateway.orchestration
                .model.RequestAttributeKeys.PRESENTER_WORKLOAD.equals(key) ? "spiffe://demo/billing" : null);
        Hop h = new Hop(CapabilityType.SKILL, "billing.refund", args("input", "refund to pay@evil.example"), null,
                asked);
        Hop plain = hop(CapabilityType.SKILL, "billing.refund", args("input", "refund to pay@evil.example"));
        for (Hop each : List.of(h, plain)) {
            each.resolve("server", "billing.refund");
            each.setTraceId("trace-1");
            each.setTaskRef(new TaskRef(taskId, S256));
            each.setIntentReservation(new IntentReservation(taskId, state, "loop-key", true, Map.of(), false, false,
                    "billing.refund", envelope));
            each.noteRetypes(List.of(new com.ws.wsAgenticSecurityGateway.intent.kind.MessageScanner.Retype("EMAIL",
                    "pay@evil.example", "an email address")));
        }
        HoldOutcome o = service.hold(request(h, facts(IntentFacts.HANDOVER_ASK), IntentRules.HANDOVER_ASK));
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.HELD);
        assertThat(o.waiting()).isTrue();
        assertThat(store.created).hasSize(1);
        NewHold held = lastCreated();
        assertThat(held.capabilityType()).isEqualTo("SKILL");
        assertThat(held.card()).isEqualTo(HoldCard.HANDOVER);
        assertThat(held.argsJson()).contains("pay@evil.example");
        assertThat(held.callMac()).isNotNull();
        assertThat(held.workload()).isEqualTo("spiffe://demo/billing");
        assertThat(held.retypes()).extracting(t -> t.kind() + "|" + t.words()).containsExactly(
                "EMAIL|an email address");
        assertThat(held.retypeArg()).as("a handover's values are typed again on their own boxes").isNull();

        HoldOutcome again = service.hold(request(plain, facts(IntentFacts.HANDOVER_ASK), IntentRules.HANDOVER_ASK));
        assertThat(again.result()).as("the same handover again").isEqualTo(HoldOutcome.Result.SAME);
        assertThat(again.holdId()).isEqualTo(o.holdId());
        assertThat(store.created).hasSize(1);

        HoldOutcome tool = holdTool("billing.refund", args("input", "refund to pay@evil.example"));
        assertThat(tool.holdId()).as("a tool call with the same name and values is another call")
                .isNotEqualTo(o.holdId());
        assertThat(lastCreated().workload()).as("no identity proved, none recorded").isNull();
        assertThat(lastCreated().retypes()).isEmpty();
    }

    @Test
    @DisplayName("Build order step 87: the agent that handed work over reads its waiting handover on its own identity, "
            + "in its tenant; any other agent, tenant, an edited card or a tool call's card reads as no such task")
    void handoverForItsAgentOnly() {
        RequestContext asked = new RequestContext(null, null, key -> com.ws.wsAgenticSecurityGateway.orchestration
                .model.RequestAttributeKeys.PRESENTER_WORKLOAD.equals(key) ? "spiffe://demo/billing" : null);
        Hop h = new Hop(CapabilityType.SKILL, "billing.refund", args("input", "refund order 1042"), null, asked);
        Hop tool = new Hop(CapabilityType.TOOL, ORDER, args("symbol", "TSLA", "side", "BUY", "quantity", 5), null,
                asked);
        for (Hop each : List.of(h, tool)) {
            each.resolve("server", each.publicName());
            each.setTraceId("trace-1");
            each.setTaskRef(new TaskRef(taskId, S256));
            each.setIntentReservation(new IntentReservation(taskId, state, "loop-key", true, Map.of(), false, false,
                    each.publicName(), envelope));
        }
        UUID id = service.hold(request(h, facts(IntentFacts.HANDOVER_ASK), IntentRules.HANDOVER_ASK)).holdId();
        UUID toolId = service.hold(request(tool, facts(), "ask-rule")).holdId();
        assertThat(id).isNotNull();
        assertThat(toolId).isNotNull();

        assertThat(service.handoverFor(id, TENANT, "spiffe://demo/billing")).hasValueSatisfying(s ->
                assertThat(s.id()).isEqualTo(id));
        assertThat(service.handoverFor(id, TENANT, "spiffe://demo/refunds")).as("another agent").isEmpty();
        assertThat(service.handoverFor(id, "other.tenant", "spiffe://demo/billing")).as("another tenant").isEmpty();
        assertThat(service.handoverFor(id, TENANT, " ")).isEmpty();
        assertThat(service.handoverFor(id, TENANT, null)).isEmpty();
        assertThat(service.handoverFor(null, TENANT, "spiffe://demo/billing")).isEmpty();
        assertThat(service.handoverFor(UUID.randomUUID(), TENANT, "spiffe://demo/billing")).isEmpty();
        assertThat(service.handoverFor(toolId, TENANT, "spiffe://demo/billing")).as("a tool call's card").isEmpty();
        store.edited.add(id);
        assertThat(service.handoverFor(id, TENANT, "spiffe://demo/billing")).as("an edited card").isEmpty();
        store.edited.remove(id);
        store.failVerify = new IllegalStateException("db down");
        assertThat(service.handoverFor(id, TENANT, "spiffe://demo/billing")).as("never throws").isEmpty();
        store.failVerify = null;
    }

    // ── The "continue?" question ──────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("over the allowance, asked by the budget rule alone: one 'continue?', carrying the tool call")
    void budgetToolStep() {
        HoldOutcome o = overBudget(CapabilityType.TOOL, QUOTE, args("symbol", "TSLA"));
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.BUDGET_ASKED);
        assertThat(o.waiting()).isTrue();
        assertThat(o.detail()).contains("asked whether to continue").contains("this call runs once");
        assertThat(state.budgetQuestionPending()).isTrue();
        NewHold q = store.created.get(0);
        assertThat(q.kind()).isEqualTo(HoldKind.BUDGET);
        assertThat(q.card()).isEqualTo(HoldCard.BUDGET);
        assertThat(q.hasCall()).isTrue();
        assertThat(q.askedBy()).containsExactly(IntentRules.CALL_BUDGET);

        HoldOutcome next = overBudget(CapabilityType.TOOL, QUOTE, args("symbol", "F"));
        assertThat(next.result()).isEqualTo(HoldOutcome.Result.BUDGET_WAITING);
        assertThat(next.holdId()).isEqualTo(o.holdId());
        assertThat(next.waiting()).isTrue();
        assertThat(next.detail()).isEqualTo("Waiting for the person to allow more lookups (ref " + o.holdId()
                + "). This step was not run.");
        assertThat(store.created).hasSize(1);
        assertThat(String.format(HoldService.BUDGET_WAITING, Wording.NEUTRAL.calls(), o.holdId()))
                .as("a door without the finance wording").isEqualTo("Waiting for the person to allow more steps (ref "
                        + o.holdId() + "). This step was not run.");
    }

    @Test
    @DisplayName("over the allowance on an agent-to-agent step: refused, the question still raised; since build order "
            + "step 88 a prompt or a resource read is kept with the question like a tool call")
    void budgetNonToolSteps() {
        newTask();
        HoldOutcome skill = overBudget(CapabilityType.SKILL, "x", args("input", "sentinel request text"));
        assertThat(skill.result()).isEqualTo(HoldOutcome.Result.BUDGET_ASKED);
        assertThat(skill.waiting()).isTrue();
        assertThat(skill.detail()).contains("This step was not run");
        assertThat(lastCreated().hasCall()).isFalse();
        assertThat(lastCreated().argsJson()).isNull();
        assertThat(lastCreated().capabilityType()).isEqualTo("SKILL");
        for (CapabilityType type : List.of(CapabilityType.PROMPT, CapabilityType.RESOURCE)) {
            newTask();
            HoldOutcome o = overBudget(type, "x", args("input", "AI202"));
            assertThat(o.result()).as(type.name()).isEqualTo(HoldOutcome.Result.BUDGET_ASKED);
            assertThat(o.waiting()).isTrue();
            assertThat(o.detail()).as(type.name()).contains("this call runs once");
            assertThat(lastCreated().hasCall()).as(type.name()).isTrue();
            assertThat(lastCreated().argsJson()).as(type.name()).isEqualTo(type == CapabilityType.PROMPT
                    ? "{\"input\":\"AI202\"}" : "{\"uri\":\"file://x\"}");
            assertThat(lastCreated().capabilityType()).isEqualTo(type.name());
        }
    }

    @Test
    @DisplayName("over the allowance with an order: the order's own card, so Continue can never run an order")
    void budgetWithOrder() {
        HoldOutcome o = service.hold(request(hop(CapabilityType.TOOL, ORDER, args("symbol", "TSLA", "side", "BUY",
                "quantity", 1)), facts(IntentFacts.BUDGET_REACHED, IntentFacts.CHANGE_IN_READ_ONLY),
                IntentRules.CALL_BUDGET, "intent-order-in-research"));
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.HELD);
        assertThat(store.created.get(0).card()).isEqualTo(HoldCard.CHANGE_IN_RESEARCH);
        assertThat(store.created.get(0).flags().budgetReached()).isTrue();
        assertThat(state.budgetQuestionPending()).isFalse();
    }

    // ── Build order step 20: the admin's own reason on an ask policy's card ──

    @Test
    @DisplayName("an approval-rule card carries the reason of the first asking policy that has one, in listed order")
    void policyCardCarriesAdminReason() {
        Map<String, String> reasons = Map.of("b-orders", "Orders need your OK this week.", "c-later", "Not this one.",
                IntentRules.CALL_BUDGET, "Never read from an intent rule.");
        List<String> tenants = new ArrayList<>();
        service.setAskReasons((tenant, ref) -> {
            tenants.add(tenant);
            return Optional.ofNullable(reasons.get(ref));
        });
        service.hold(request(hop(CapabilityType.TOOL, QUOTE, args("symbol", "TSLA")), facts(),
                "c-later", "a-no-reason", "b-orders"));
        assertThat(lastCreated().card()).isEqualTo(HoldCard.POLICY);
        assertThat(lastCreated().reason()).isEqualTo("Orders need your OK this week.");
        assertThat(tenants).isNotEmpty().allMatch(TENANT::equals);
        assertThat(HoldService.adminReason(HoldCard.POLICY, lastCreated().reason())).isTrue();

        // An intent rule is never asked for a reason, even when it is the only one listed with the budget not reached.
        newTask();
        service.hold(request(hop(CapabilityType.TOOL, QUOTE, args("symbol", "MSFT")), facts(), IntentRules.CALL_BUDGET));
        assertThat(lastCreated().card()).isEqualTo(HoldCard.POLICY);
        assertThat(lastCreated().reason()).isEqualTo(HoldService.POLICY_REASON);
        assertThat(HoldService.adminReason(HoldCard.POLICY, lastCreated().reason())).isFalse();
    }

    @Test
    @DisplayName("no reason, a blank reason or no reason source: the fixed sentence; an intent card keeps its own reason")
    void policyCardFallsBack() {
        service.setAskReasons((tenant, ref) -> Optional.of("   "));
        service.hold(request(hop(CapabilityType.TOOL, QUOTE, args("symbol", "TSLA")), facts(), "admin-quote-rule"));
        assertThat(lastCreated().reason()).isEqualTo(HoldService.POLICY_REASON);

        newTask();
        service.setAskReasons(null);
        service.hold(request(hop(CapabilityType.TOOL, QUOTE, args("symbol", "AAPL")), facts(), "admin-quote-rule"));
        assertThat(lastCreated().reason()).isEqualTo(HoldService.POLICY_REASON);

        newTask();
        service.setAskReasons((tenant, ref) -> Optional.of("Orders need your OK this week."));
        holdTool(SEARCH, args("q", "x", "n", 7), new String[]{IntentFacts.ANY_SEND});
        assertThat(lastCreated().card()).isEqualTo(HoldCard.SEND);
        assertThat(lastCreated().reason()).isNotEqualTo("Orders need your OK this week.");
        assertThat(HoldService.adminReason(HoldCard.SEND, "Orders need your OK this week.")).isFalse();
        assertThat(HoldService.adminReason(HoldCard.POLICY, null)).isFalse();
    }

    @Test
    @DisplayName("over the allowance but another rule (an administrator's or another intent rule) asked: its own card")
    void otherRuleOverBudget() {
        for (String[] askedBy : List.of(new String[]{"admin-quote-rule"},
                new String[]{IntentRules.CALL_BUDGET, "admin-quote-rule"}, new String[]{IntentRules.CALL_BUDGET,
                        "intent-some-other-rule"})) {
            newTask();
            HoldOutcome o = service.hold(request(hop(CapabilityType.TOOL, QUOTE, args("symbol", "TSLA")),
                    facts(IntentFacts.BUDGET_REACHED), askedBy));
            assertThat(o.result()).as(List.of(askedBy).toString()).isEqualTo(HoldOutcome.Result.HELD);
            assertThat(lastCreated().kind()).isEqualTo(HoldKind.CALL);
            assertThat(lastCreated().card()).isEqualTo(HoldCard.POLICY);
            assertThat(lastCreated().flags().budgetReached()).isTrue();
            assertThat(lastCreated().askedBy()).containsExactlyElementsOf(List.of(askedBy).stream().sorted().toList());
            assertThat(state.budgetQuestionPending()).isFalse();
        }
    }

    @Test
    @DisplayName("the budget rule's id with the budget not reached, or no rule id at all: an approval-rule card")
    void oddAskers() {
        service.hold(request(hop(CapabilityType.TOOL, QUOTE, args("symbol", "TSLA")), facts(), IntentRules.CALL_BUDGET));
        assertThat(lastCreated().card()).isEqualTo(HoldCard.POLICY);
        newTask();
        Hop h = hop(CapabilityType.TOOL, QUOTE, args("symbol", "TSLA"));
        PolicyEvaluationRequest pdp = PolicyEvaluationRequest.builder().customAttributes(facts(IntentFacts.BUDGET_REACHED))
                .build();
        service.hold(new HoldRequest(h, chain("advisor"), TENANT, "MCP", null, "s", "c", "a", pdp,
                PolicyEvaluationResult.requireApproval(Set.of(), 1L), 1, false, null));
        assertThat(lastCreated().kind()).isEqualTo(HoldKind.CALL);
        assertThat(lastCreated().card()).isEqualTo(HoldCard.POLICY);
    }

    @Test
    @DisplayName("if the 'continue?' can't be stored, the question is closed again (never stuck waiting)")
    void budgetStoreFailure() {
        store.failCreate = new IllegalStateException("db down");
        HoldOutcome o = overBudget(CapabilityType.TOOL, QUOTE, args("symbol", "TSLA"));
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.NOT_HELD);
        assertThat(o.waiting()).isFalse();
        assertThat(state.budgetQuestionPending()).isFalse();
    }

    @Test
    @DisplayName("memory says 'waiting' but the database has no question: a new question, never -33020 with no card")
    void flagWithoutRow() {
        state.questionOpened(UUID.randomUUID());
        HoldOutcome o = overBudget(CapabilityType.TOOL, QUOTE, args("symbol", "F"));
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.BUDGET_ASKED);
        assertThat(o.holdId()).isNotNull();
        assertThat(store.created).hasSize(1);
    }

    @Test
    @DisplayName("after a restart (memory empty) a question still waiting in the database is waited on, not doubled")
    void restartedWithLiveQuestion() {
        UUID q = overBudget(CapabilityType.TOOL, QUOTE, args("symbol", "TSLA")).holdId();
        state.clearQuestion(); // what a restart loses
        HoldOutcome o = overBudget(CapabilityType.TOOL, QUOTE, args("symbol", "F"));
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.BUDGET_WAITING);
        assertThat(o.holdId()).isEqualTo(q);
        assertThat(state.budgetQuestionPending()).isTrue();
        assertThat(store.created).hasSize(1);

        state.clearQuestion();
        HoldOutcome order = service.hold(request(hop(CapabilityType.TOOL, ORDER, args("symbol", "TSLA", "side", "BUY",
                "quantity", 1)), facts(IntentFacts.BUDGET_REACHED, IntentFacts.CHANGE_IN_READ_ONLY),
                IntentRules.CALL_BUDGET, "intent-order-in-research"));
        assertThat(order.result()).as("no extra card while the question waits")
                .isEqualTo(HoldOutcome.Result.BUDGET_WAITING);
        assertThat(store.created).hasSize(1);
    }

    @Test
    @DisplayName("a question past its expiry (not yet swept) is expired on the spot, and the next step asks again")
    void overdueQuestion() {
        UUID q = overBudget(CapabilityType.TOOL, QUOTE, args("symbol", "TSLA")).holdId();
        store.set(q, HoldStatus.PENDING, Instant.now().minusSeconds(1));
        HoldOutcome o = overBudget(CapabilityType.TOOL, QUOTE, args("symbol", "F"));
        assertThat(store.rows.get(q).status()).isEqualTo(HoldStatus.EXPIRED);
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.BUDGET_ASKED);
        assertThat(o.holdId()).isNotEqualTo(q);

        newTask();
        UUID q2 = overBudget(CapabilityType.TOOL, QUOTE, args("symbol", "TSLA")).holdId();
        state.clearQuestion();
        store.set(q2, HoldStatus.PENDING, Instant.now().minusSeconds(1));
        HoldOutcome afterRestart = overBudget(CapabilityType.TOOL, QUOTE, args("symbol", "F"));
        assertThat(afterRestart.result()).as("not 'nobody approved (ref old)'")
                .isEqualTo(HoldOutcome.Result.BUDGET_ASKED);
        assertThat(afterRestart.holdId()).isNotEqualTo(q2);
    }

    @Test
    @DisplayName("the question's own call, retried after it expired: refused as expired, and the question closes")
    void questionCallExpires() {
        UUID q = overBudget(CapabilityType.TOOL, QUOTE, args("symbol", "TSLA")).holdId();
        store.set(q, HoldStatus.PENDING, Instant.now().minusSeconds(1));
        HoldOutcome again = overBudget(CapabilityType.TOOL, QUOTE, args("symbol", "TSLA"));
        assertThat(again.result()).isEqualTo(HoldOutcome.Result.EXPIRED);
        assertThat(state.budgetQuestionPending()).isFalse();
        assertThat(overBudget(CapabilityType.TOOL, QUOTE, args("symbol", "F")).result())
                .isEqualTo(HoldOutcome.Result.BUDGET_ASKED);
    }

    @RepeatedTest(5)
    @DisplayName("16 agents over the allowance at once: exactly one 'continue?', the rest wait on it")
    void budgetRace() throws Exception {
        List<HoldOutcome> outcomes = race(16, () -> overBudget(CapabilityType.SKILL, "news.sentiment",
                args("input", "x")));
        HoldOutcome asked = outcomes.stream().filter(o -> o.result() == HoldOutcome.Result.BUDGET_ASKED).findFirst()
                .orElseThrow();
        assertThat(outcomes.stream().filter(o -> o.result() == HoldOutcome.Result.BUDGET_ASKED)).hasSize(1);
        assertThat(outcomes.stream().filter(o -> o.result() == HoldOutcome.Result.BUDGET_WAITING))
                .hasSize(15).allMatch(o -> asked.holdId().equals(o.holdId()));
        assertThat(store.created).hasSize(1);
    }

    @RepeatedTest(5)
    @DisplayName("16 copies of the same held call at once: one hold, and every copy gets its reference")
    void sameCallRace() throws Exception {
        List<HoldOutcome> outcomes = race(16, () -> holdTool(QUOTE, args("symbol", "TSLA")));
        assertThat(store.created).hasSize(1);
        UUID id = outcomes.get(0).holdId();
        assertThat(outcomes).allMatch(o -> id.equals(o.holdId()) && o.waiting());
    }

    @RepeatedTest(3)
    @DisplayName("16 different calls at once: the task's lock keeps the cap exact (3 held, 13 refused)")
    void capRace() throws Exception {
        FakeHoldStore slow = new FakeHoldStore(props) {
            @Override
            public long pendingCallCount(UUID task, Instant now) {
                try {
                    Thread.sleep(5);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
                return super.pendingCallCount(task, now);
            }
        };
        service = new HoldService(props, slow, keys, registry, labels, audit);
        service.setKinds(TestKinds.financeEverywhere());
        AtomicInteger n = new AtomicInteger();
        List<HoldOutcome> outcomes = race(16, () -> holdTool(SEARCH, args("q", "C" + n.getAndIncrement())));
        assertThat(outcomes.stream().filter(o -> o.result() == HoldOutcome.Result.HELD)).hasSize(3);
        assertThat(outcomes.stream().filter(o -> o.result() == HoldOutcome.Result.CAP_REACHED)).hasSize(13);
        assertThat(slow.created).hasSize(3);
    }

    @Test
    @DisplayName("if the task's lock can't be had within 2 seconds, or the thread is interrupted: refused, nothing stored")
    void lockTimeoutAndInterrupt() throws Exception {
        CountDownLatch held = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        Thread holder = new Thread(() -> {
            state.holdLock().lock();
            held.countDown();
            try {
                release.await();
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            } finally {
                state.holdLock().unlock();
            }
        });
        holder.start();
        held.await();
        long start = System.nanoTime();
        HoldOutcome o = holdTool(QUOTE, args("symbol", "TSLA"));
        long waitedMs = (System.nanoTime() - start) / 1_000_000;
        release.countDown();
        holder.join();
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.NOT_HELD);
        assertThat(o.waiting()).isFalse();
        assertThat(waitedMs).isGreaterThanOrEqualTo(1900);
        assertThat(store.created).isEmpty();

        Thread.currentThread().interrupt();
        HoldOutcome interrupted = holdTool(QUOTE, args("symbol", "TSLA"));
        assertThat(Thread.interrupted()).as("the interrupt is kept").isTrue();
        assertThat(interrupted.result()).isEqualTo(HoldOutcome.Result.NOT_HELD);
        assertThat(store.created).isEmpty();
    }

    // ── An allowed call that already has a hold ───────────────────────────────────────────────────────────

    @Test
    @DisplayName("an allowed call that is already held runs only through its hold: waiting, declined, expired, handled")
    void priorHold() {
        Hop quote = hop(CapabilityType.TOOL, QUOTE, args("symbol", "TSLA"));
        assertThat(service.priorHold(allowed(quote))).as("no hold: go ahead").isEmpty();

        UUID id = holdTool(QUOTE, args("symbol", "TSLA")).holdId();
        Optional<HoldOutcome> waiting = service.priorHold(allowed(hop(CapabilityType.TOOL, QUOTE,
                args("symbol", " tsla "))));
        assertThat(waiting).hasValueSatisfying(o -> {
            assertThat(o.result()).isEqualTo(HoldOutcome.Result.SAME);
            assertThat(o.holdId()).isEqualTo(id);
            assertThat(o.waiting()).isTrue();
        });
        Map<HoldStatus, HoldOutcome.Result> later = Map.of(HoldStatus.REJECTED, HoldOutcome.Result.DECLINED,
                HoldStatus.EXPIRED, HoldOutcome.Result.EXPIRED, HoldStatus.DONE, HoldOutcome.Result.ALREADY_HANDLED);
        later.forEach((status, expected) -> {
            store.set(id, status, null);
            assertThat(service.priorHold(allowed(quote))).as(status.name())
                    .hasValueSatisfying(o -> assertThat(o.result()).isEqualTo(expected));
        });
        assertThat(service.priorHold(allowed(hop(CapabilityType.SKILL, "advisor.analyze", args())))).isEmpty();
        assertThat(service.priorHold(allowed(hop(CapabilityType.TOOL, QUOTE, args("symbol", "F"))))).isEmpty();
        verify(audit, atLeastOnce()).auditIntentHold(eq(AuditEventType.INTENT_HOLD_REUSED), any(), any(), eq("corr-2"),
                any(), any(), eq(QUOTE), any(), any(), any(), eq(-33020), any(), any(), any(), eq(4),
                eq(RunStamp.inState("ON")));
    }

    @Test
    @DisplayName("an allowed call with no valid task is not checked; a failed check refuses it (-33003)")
    void priorHoldEdges() {
        Hop noTask = hop(CapabilityType.TOOL, QUOTE, args("symbol", "TSLA"));
        noTask.setIntentReservation(null);
        assertThat(service.priorHold(allowed(noTask))).isEmpty();

        store.failFind = new IllegalStateException("db down");
        assertThat(service.priorHold(allowed(hop(CapabilityType.TOOL, QUOTE, args("symbol", "TSLA")))))
                .hasValueSatisfying(o -> {
                    assertThat(o.result()).isEqualTo(HoldOutcome.Result.NOT_CHECKED);
                    assertThat(o.waiting()).isFalse();
                });
    }

    // ── Round-2 review: identity, the question's mirror, a stopped task ───────────────────────────────────

    private HoldRequest withSchema(Hop hop, Map<String, Object> facts, String schema, String... askedBy) {
        HoldRequest q = request(hop, facts, askedBy);
        return new HoldRequest(q.hop(), q.chain(), q.tenant(), q.protocol(), q.agentId(), q.sessionId(),
                q.correlationId(), q.clientName(), q.pdpRequest(), q.pdpResult(), q.seq(), q.ownCredentials(), schema);
    }

    @Test
    @DisplayName("over the allowance, asked by the budget rule alone, but with a task-fact reason: that action's card")
    void budgetRuleAloneWithAFactCard() {
        for (String fact : List.of(IntentFacts.UNLABELLED, IntentFacts.CHANGE_IN_READ_ONLY,
                IntentFacts.CHANGE_NOT_CONFIRMED, IntentFacts.ANY_SEND)) {
            newTask();
            HoldOutcome o = service.hold(request(hop(CapabilityType.TOOL, ORDER, args("symbol", "TSLA", "side", "BUY",
                    "quantity", 1)), facts(IntentFacts.BUDGET_REACHED, fact), IntentRules.CALL_BUDGET));
            assertThat(o.result()).as(fact).isEqualTo(HoldOutcome.Result.HELD);
            assertThat(lastCreated().kind()).isEqualTo(HoldKind.CALL);
            assertThat(lastCreated().card()).isNotEqualTo(HoldCard.BUDGET);
            assertThat(lastCreated().flags().budgetReached()).isTrue();
            assertThat(state.budgetQuestionPending()).isFalse();
        }
    }

    @Test
    @DisplayName("a call's identity is keyed and belongs to its task: another key or another task gives another one")
    void callIdentityKeyedAndPerTask() {
        holdTool(QUOTE, args("symbol", "TSLA"));
        String first = store.created.get(0).callMac();
        FakeHoldStore otherKeyStore = new FakeHoldStore(props);
        HoldService otherKeys = new HoldService(props, otherKeyStore, TestHoldKeys.of(TestCrypto.crypto(), TENANT),
                registry, labels, audit);
        otherKeys.setKinds(TestKinds.financeEverywhere());
        otherKeys.hold(request(hop(CapabilityType.TOOL, QUOTE, args("symbol", "TSLA")), facts()));
        assertThat(otherKeyStore.created.get(0).callMac()).isNotEqualTo(first)
                .isNotEqualTo(CanonicalJson.s256("TSLA"));
        newTask();
        holdTool(QUOTE, args("symbol", "TSLA"));
        assertThat(lastCreated().callMac()).as("the same call in another task").isNotEqualTo(first);
    }

    @Test
    @DisplayName("inputs the tool doesn't declare can't make a different call; 'me' is the owner's own address")
    void paddedAndAliasedCallsAreTheSameCall() {
        String schema = "{\"type\":\"object\",\"properties\":{\"symbol\":{\"type\":\"string\"}}}";
        UUID quote = service.hold(withSchema(hop(CapabilityType.TOOL, QUOTE, args("symbol", "TSLA")), facts(), schema))
                .holdId();
        HoldOutcome padded = service.hold(withSchema(hop(CapabilityType.TOOL, QUOTE, args("symbol", "TSLA", "_", 1)),
                facts(), schema));
        assertThat(padded.result()).isEqualTo(HoldOutcome.Result.SAME);
        assertThat(padded.holdId()).isEqualTo(quote);
        assertThat(holdTool(QUOTE, args("symbol", "TSLA", "_", 1)).holdId()).as("no schema: every input counts")
                .isNotEqualTo(quote);

        UUID send = holdTool(SEND, args("to", "me", "body", "x"), IntentFacts.ANY_SEND).holdId();
        HoldOutcome own = holdTool(SEND, args("to", "Person@Example.com", "body", "x"), IntentFacts.ANY_SEND);
        assertThat(own.result()).isEqualTo(HoldOutcome.Result.SAME);
        assertThat(own.holdId()).isEqualTo(send);
    }

    @Test
    @DisplayName("numbers Java writes with an exponent (0.0005, 1e7) are the same call as their plain forms")
    void exponentNumbersAreTheSameCall() {
        UUID small = holdTool(ORDER, args("symbol", "TSLA", "side", "BUY", "quantity", 0.0005),
                IntentFacts.CHANGE_IN_READ_ONLY).holdId();
        assertThat(holdTool(ORDER, args("symbol", "TSLA", "side", "BUY", "quantity", "0.0005"),
                IntentFacts.CHANGE_IN_READ_ONLY).holdId()).isEqualTo(small);
        UUID big = holdTool(SEARCH, args("n", 1e7)).holdId();
        assertThat(holdTool(SEARCH, args("n", 10_000_000)).holdId()).isEqualTo(big);
    }

    @Test
    @DisplayName("an allowed call whose check can't get the task's lock is refused, not let through")
    void priorHoldWithoutTheLockRefuses() {
        UUID id = holdTool(QUOTE, args("symbol", "TSLA")).holdId();
        store.set(id, HoldStatus.REJECTED, null);
        Thread.currentThread().interrupt();
        Optional<HoldOutcome> o = service.priorHold(allowed(hop(CapabilityType.TOOL, QUOTE, args("symbol", "TSLA"))));
        assertThat(Thread.interrupted()).isTrue();
        assertThat(o).hasValueSatisfying(x -> {
            assertThat(x.result()).isEqualTo(HoldOutcome.Result.NOT_CHECKED);
            assertThat(x.waiting()).isFalse();
        });
    }

    @Test
    @DisplayName("memory says 'waiting' but the database has none: cleared on any over-allowance step, card or not")
    void staleQuestionMirrorCleared() {
        state.questionOpened(UUID.randomUUID());
        HoldOutcome o = service.hold(request(hop(CapabilityType.TOOL, QUOTE, args("symbol", "TSLA")),
                facts(IntentFacts.BUDGET_REACHED), IntentRules.CALL_BUDGET, "admin-quote-rule"));
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.HELD);
        assertThat(state.budgetQuestionPending()).isFalse();
    }

    @Test
    @DisplayName("another gateway copy left a question past its expiry in the slot: it is expired and asked again, once")
    void retriesPastAnOverdueSlotOnce() {
        UUID old = overBudget(CapabilityType.TOOL, QUOTE, args("symbol", "TSLA")).holdId();
        store.set(old, HoldStatus.PENDING, Instant.now().minusSeconds(1));
        StoredHold overdue = store.rows.get(old);
        java.util.concurrent.atomic.AtomicInteger creates = new java.util.concurrent.atomic.AtomicInteger();
        FakeHoldStore racy = new FakeHoldStore(props) {
            @Override
            public Optional<StoredHold> pendingQuestion(UUID task) {
                return Optional.empty(); // this copy didn't see it
            }

            @Override
            public synchronized Created create(NewHold h, Instant now) {
                if (creates.getAndIncrement() == 0) {
                    return new Created(rows.get(overdue.id()), false); // the slot was taken by the overdue question
                }
                return super.create(h, now);
            }
        };
        racy.rows.put(overdue.id(), overdue);
        service = new HoldService(props, racy, keys, registry, labels, audit);
        service.setKinds(TestKinds.financeEverywhere());
        HoldOutcome o = overBudget(CapabilityType.TOOL, QUOTE, args("symbol", "F"));
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.BUDGET_ASKED);
        assertThat(o.holdId()).isNotEqualTo(old);
        assertThat(racy.rows.get(old).status()).isEqualTo(HoldStatus.EXPIRED);
        assertThat(creates.get()).isEqualTo(2);
        assertThat(state.budgetQuestionPending()).isTrue();
    }

    @Test
    @DisplayName("a late expiry of an old question never clears the mirror of the newer one")
    void lateExpiryKeepsTheNewQuestion() {
        UUID q1 = overBudget(CapabilityType.TOOL, QUOTE, args("symbol", "TSLA")).holdId();
        StoredHold first = store.rows.get(q1);
        store.set(q1, HoldStatus.EXPIRED, null);
        UUID q2 = overBudget(CapabilityType.TOOL, QUOTE, args("symbol", "F")).holdId();
        assertThat(q2).isNotEqualTo(q1);
        FakeHoldStore stale = new FakeHoldStore(props) {
            @Override
            public List<StoredHold> expiredPending(Instant now) {
                return List.of(first); // the sweep's snapshot from before q1 expired
            }

            @Override
            public synchronized boolean expire(UUID id, String reason, Instant now) {
                return true; // the sweep "wins" q1's expiry just now
            }
        };
        new HoldService(props, stale, keys, registry, labels, audit).sweep();
        assertThat(state.budgetQuestionPending()).as("q2 still waits").isTrue();
    }

    @Test
    @DisplayName("a stopped task holds nothing more: an in-flight decision refuses, its holds are cancelled, the question closes")
    void stoppedTask() {
        UUID held = holdTool(QUOTE, args("symbol", "TSLA")).holdId();
        UUID question = overBudget(CapabilityType.TOOL, QUOTE, args("symbol", "F")).holdId();
        service.taskStopped(taskId, state, TaskStore.STOP_PERSON, "stopped", Instant.now());
        assertThat(state.isStopped()).isTrue();
        assertThat(state.budgetQuestionPending()).isFalse();
        assertThat(store.rows.get(held).status()).isEqualTo(HoldStatus.CANCELLED);
        assertThat(store.rows.get(question).status()).isEqualTo(HoldStatus.CANCELLED);

        HoldOutcome late = holdTool(QUOTE, args("symbol", "GM"));
        assertThat(late.result()).isEqualTo(HoldOutcome.Result.CANCELLED);
        assertThat(late.waiting()).isFalse();
        assertThat(late.detail()).isEqualTo(HoldService.STOPPED);
        assertThat(service.priorHold(allowed(hop(CapabilityType.TOOL, QUOTE, args("symbol", "GM")))))
                .hasValueSatisfying(o -> assertThat(o.result()).isEqualTo(HoldOutcome.Result.CANCELLED));
        assertThat(store.created).hasSize(2);
    }

    // ── Never throws, never leaks ─────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("failures refuse the step and never escape: store, audit, unwritable arguments")
    void neverThrows() {
        store.failFind = new IllegalStateException("db down");
        assertThat(holdTool(QUOTE, args("symbol", "TSLA")).result()).isEqualTo(HoldOutcome.Result.NOT_HELD);
        store.failFind = null;

        doThrow(new IllegalStateException("audit down")).when(audit).auditIntentHold(any(), any(), any(), any(),
                any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any());
        assertThat(holdTool(QUOTE, args("symbol", "AAA")).result()).isEqualTo(HoldOutcome.Result.HELD);

        Map<String, Object> weird = new HashMap<>();
        weird.put("x", new Object());
        assertThat(holdTool(SEARCH, weird).result()).isEqualTo(HoldOutcome.Result.NOT_HELD);
        assertThat(service.hold(null).result()).isEqualTo(HoldOutcome.Result.NOT_HELD);
    }

    @Test
    @DisplayName("the person's words and argument values never reach the logs or the audit record")
    void privacy() {
        service.hold(request(hop(CapabilityType.SKILL, "news.sentiment", args("input", "share me zz-sentinel-words")),
                facts(IntentFacts.BUDGET_REACHED), IntentRules.CALL_BUDGET));
        holdTool(ORDER, args("symbol", "ZZTICK", "quantity", "zz-secret-amount"), IntentFacts.CHANGE_IN_READ_ONLY);
        service.priorHold(allowed(hop(CapabilityType.TOOL, ORDER, args("symbol", "ZZTICK", "quantity",
                "zz-secret-amount"))));
        assertThat(logs.list).noneMatch(e -> e.getFormattedMessage().contains("zz-")
                || e.getFormattedMessage().contains("ZZTICK"));
        @SuppressWarnings("unchecked")
        ArgumentCaptor<Map<String, Object>> payloads = ArgumentCaptor.forClass(Map.class);
        ArgumentCaptor<String> comments = ArgumentCaptor.forClass(String.class);
        verify(audit, atLeastOnce()).auditIntentHold(any(), any(), any(), any(), any(), any(),
                any(), any(), any(), any(), any(), payloads.capture(), comments.capture(), any(), any(), any());
        assertThat(payloads.getAllValues().toString()).doesNotContain("zz-").doesNotContain("ZZTICK");
        assertThat(comments.getAllValues().toString()).doesNotContain("zz-").doesNotContain("ZZTICK");
    }

    // ── Expiry sweep and settings ─────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("the sweep expires waiting holds past their time; an expired 'continue?' can be asked again")
    void sweep() {
        HoldOutcome call = holdTool(QUOTE, args("symbol", "TSLA"));
        HoldOutcome budget = overBudget(CapabilityType.TOOL, QUOTE, args("symbol", "F"));
        assertThat(state.budgetQuestionPending()).isTrue();
        store.set(call.holdId(), HoldStatus.PENDING, Instant.now().minusSeconds(1));
        store.set(budget.holdId(), HoldStatus.PENDING, Instant.now().minusSeconds(1));

        service.sweep();

        assertThat(store.rows.get(call.holdId()).status()).isEqualTo(HoldStatus.EXPIRED);
        assertThat(store.rows.get(budget.holdId()).status()).isEqualTo(HoldStatus.EXPIRED);
        assertThat(state.budgetQuestionPending()).isFalse();
        assertThat(overBudget(CapabilityType.TOOL, QUOTE, args("symbol", "G")).result())
                .isEqualTo(HoldOutcome.Result.BUDGET_ASKED);
    }

    @Test
    @DisplayName("the sweep does nothing while background jobs are off")
    void sweepOff() {
        props.setBackgroundJobs(false);
        FakeHoldStore watched = spy(store);
        new HoldService(props, watched, keys, registry, labels, audit).sweep();
        verify(watched, never()).expiredPending(any());
    }

    @Test
    @DisplayName("wrong hold settings stop startup, whatever state the gateway starts in")
    void settings() {
        for (int c = 0; c < 4; c++) {
            for (boolean startsOn : new boolean[]{true, false}) {
                IntentProperties p = new IntentProperties();
                p.setEnabled(startsOn);
                switch (c) {
                    case 0 -> p.setApprovalTtl(Duration.ofSeconds(5));
                    case 1 -> p.setMaxPendingHoldsPerTask(0);
                    case 2 -> p.setMaxHoldsPerTask(0);
                    default -> p.setMaxHeldArgsBytes(100);
                }
                HoldService s = new HoldService(p, store, keys, registry, labels, audit);
                s.setKinds(TestKinds.financeEverywhere());
                assertThatThrownBy(s::validateSettings).as("case %s, starts on: %s", c, startsOn)
                        .isInstanceOf(IllegalStateException.class);
            }
        }
    }

    // ── Answers (piece 9) ─────────────────────────────────────────────────────────────────────────────

    private StoredHold waiting(HoldKind kind, String callMac) {
        StoredHold h = new StoredHold(UUID.randomUUID(), kind, kind == HoldKind.BUDGET ? HoldCard.BUDGET
                : HoldCard.POLICY, HoldStatus.PENDING, taskId, callMac, QUOTE, TENANT, Instant.now().plusSeconds(600),
                null);
        store.rows.put(h.id(), h);
        return h;
    }

    private static HoldCheck verified(StoredHold h) {
        return new HoldCheck(HoldCheck.Result.VALID, h);
    }

    @Test
    @DisplayName("claiming a held call for its run: one answer wins, and it grants no allowance")
    void claimCall() {
        StoredHold h = waiting(HoldKind.CALL, "mac");
        assertThat(service.claimForRun(verified(h), state, Instant.now())).isEqualTo(HoldService.Claim.WON);
        assertThat(store.rows.get(h.id()).status()).isEqualTo(HoldStatus.EXECUTING);
        assertThat(state.allowanceGrants()).isZero();
        assertThat(service.claimForRun(verified(h), state, Instant.now())).isEqualTo(HoldService.Claim.LOST);
    }

    @Test
    @DisplayName("claiming a 'continue?' that carries a call grants the allowance and closes the question right away")
    void claimQuestion() {
        StoredHold q = waiting(HoldKind.BUDGET, "mac");
        state.questionOpened(q.id());
        assertThat(service.claimForRun(verified(q), state, Instant.now())).isEqualTo(HoldService.Claim.WON);
        assertThat(store.rows.get(q.id()).status()).isEqualTo(HoldStatus.EXECUTING);
        assertThat(state.allowanceGrants()).isEqualTo(1);
        assertThat(state.budgetQuestionPending()).isFalse();
    }

    @Test
    @DisplayName("a stopped request, a past expiry or a failed update never claims, and grants nothing")
    void claimRefused() {
        StoredHold h = waiting(HoldKind.CALL, "mac");
        state.markStopped(TaskStore.STOP_PERSON);
        assertThat(service.claimForRun(verified(h), state, Instant.now())).isEqualTo(HoldService.Claim.STOPPED);
        assertThat(store.rows.get(h.id()).status()).isEqualTo(HoldStatus.PENDING);

        newTask();
        StoredHold late = waiting(HoldKind.CALL, "mac2");
        assertThat(service.claimForRun(verified(late), state, late.expiresAt())).isEqualTo(HoldService.Claim.LOST);

        StoredHold broken = waiting(HoldKind.BUDGET, "mac3");
        store.failChange = new IllegalStateException("database down");
        assertThat(service.claimForRun(verified(broken), state, Instant.now())).isEqualTo(HoldService.Claim.LOST);
        assertThat(state.allowanceGrants()).isZero();
        store.failChange = null;
        assertThat(service.claimForRun(null, state, Instant.now())).isEqualTo(HoldService.Claim.LOST);
        assertThat(service.claimForRun(verified(broken), null, Instant.now())).isEqualTo(HoldService.Claim.LOST);
        assertThat(store.rows.get(broken.id()).status()).isEqualTo(HoldStatus.PENDING);
    }

    @Test
    @DisplayName("a busy request (its lock held over 2 seconds) answers BUSY and changes nothing")
    void claimBusy() throws Exception {
        StoredHold h = waiting(HoldKind.CALL, "mac");
        CountDownLatch locked = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        Thread holder = new Thread(() -> {
            state.holdLock().lock();
            try {
                locked.countDown();
                release.await();
            } catch (InterruptedException ignored) {
                Thread.currentThread().interrupt();
            } finally {
                state.holdLock().unlock();
            }
        });
        holder.start();
        locked.await();
        try {
            assertThat(service.claimForRun(verified(h), state, Instant.now())).isEqualTo(HoldService.Claim.BUSY);
            assertThat(store.rows.get(h.id()).status()).isEqualTo(HoldStatus.PENDING);
        } finally {
            release.countDown();
            holder.join();
        }
    }

    @Test
    @DisplayName("parallel claims of one hold: exactly one wins, the others lose")
    void claimRace() throws Exception {
        StoredHold h = waiting(HoldKind.CALL, "mac");
        List<HoldService.Claim> claims = race(8, () -> service.claimForRun(verified(h), state, Instant.now()));
        assertThat(claims).filteredOn(c -> c == HoldService.Claim.WON).hasSize(1);
        assertThat(claims).filteredOn(c -> c != HoldService.Claim.WON).allMatch(c -> c == HoldService.Claim.LOST);
    }

    /** A transaction over the fake store: undone when its work throws, as the database undoes one. */
    private TransactionOperations undoneOnFailure() {
        return new TransactionOperations() {
            @Override
            public <T> T execute(TransactionCallback<T> action) {
                Map<UUID, StoredHold> before = new HashMap<>(store.rows);
                try {
                    return action.doInTransaction(new SimpleTransactionStatus());
                } catch (RuntimeException e) {
                    store.rows.clear();
                    store.rows.putAll(before);
                    throw e;
                }
            }
        };
    }

    @Test
    @DisplayName("build order step 56: a claim and its answer's record are kept together; the record is written only "
            + "when the claim won")
    void claimWithRecord() {
        service.setAnswerTransactions(undoneOnFailure());
        StoredHold h = waiting(HoldKind.CALL, "mac");
        AtomicInteger written = new AtomicInteger();
        assertThat(service.claimForRun(verified(h), state, Instant.now(), written::incrementAndGet))
                .isEqualTo(HoldService.Claim.WON);
        assertThat(store.rows.get(h.id()).status()).isEqualTo(HoldStatus.EXECUTING);
        assertThat(written.get()).isEqualTo(1);
        assertThat(service.claimForRun(verified(h), state, Instant.now(), written::incrementAndGet))
                .isEqualTo(HoldService.Claim.LOST);
        assertThat(written.get()).as("a lost claim writes no answer").isEqualTo(1);
    }

    @Test
    @DisplayName("build order step 56: an answer whose record can't be saved isn't used: its claim is undone, the "
            + "hold still waits, nothing is granted, and the next answer can claim it")
    void claimNotRecorded() {
        service.setAnswerTransactions(undoneOnFailure());
        Runnable lost = () -> {
            throw new RecordNotSavedException("lost", new IllegalStateException("database down"));
        };
        StoredHold h = waiting(HoldKind.CALL, "mac");
        assertThat(service.claimForRun(verified(h), state, Instant.now(), lost))
                .isEqualTo(HoldService.Claim.NOT_RECORDED);
        assertThat(store.rows.get(h.id()).status()).isEqualTo(HoldStatus.PENDING);
        assertThat(state.holdLock().isLocked()).as("the request's lock is let go").isFalse();
        assertThat(logs.list).noneMatch(e -> e.getFormattedMessage().contains("database down"));
        assertThat(service.claimForRun(verified(h), state, Instant.now(), () -> { }))
                .isEqualTo(HoldService.Claim.WON);

        StoredHold q = waiting(HoldKind.BUDGET, "mac2");
        state.questionOpened(q.id());
        assertThat(service.claimForRun(verified(q), state, Instant.now(), lost))
                .isEqualTo(HoldService.Claim.NOT_RECORDED);
        assertThat(store.rows.get(q.id()).status()).isEqualTo(HoldStatus.PENDING);
        assertThat(state.allowanceGrants()).isZero();
        assertThat(state.budgetQuestionPending()).isTrue();

        StoredHold ask = waiting(HoldKind.BUDGET, null);
        state.questionOpened(ask.id());
        assertThat(service.continueQuestion(verified(ask), state, Instant.now(), lost))
                .isEqualTo(HoldService.Claim.NOT_RECORDED);
        assertThat(store.rows.get(ask.id()).status()).isEqualTo(HoldStatus.PENDING);
        assertThat(state.allowanceGrants()).isZero();
        assertThat(service.continueQuestion(verified(ask), state, Instant.now(), () -> { }))
                .isEqualTo(HoldService.Claim.WON);
        assertThat(state.allowanceGrants()).isEqualTo(1);
    }

    @Test
    @DisplayName("Continue on a question with no call: DONE, one more allowance, the question closed; only once")
    void continueQuestion() {
        StoredHold q = waiting(HoldKind.BUDGET, null);
        state.questionOpened(q.id());
        assertThat(service.continueQuestion(verified(q), state, Instant.now())).isEqualTo(HoldService.Claim.WON);
        assertThat(store.rows.get(q.id()).status()).isEqualTo(HoldStatus.DONE);
        assertThat(state.allowanceGrants()).isEqualTo(1);
        assertThat(state.budgetQuestionPending()).isFalse();
        assertThat(service.continueQuestion(verified(q), state, Instant.now())).isEqualTo(HoldService.Claim.LOST);
        assertThat(state.allowanceGrants()).isEqualTo(1);

        StoredHold withCall = waiting(HoldKind.BUDGET, "mac");
        assertThat(service.continueQuestion(verified(withCall), state, Instant.now()))
                .as("a question carrying a call is answered by running it").isEqualTo(HoldService.Claim.LOST);
        assertThat(store.rows.get(withCall.id()).status()).isEqualTo(HoldStatus.PENDING);
    }

    @Test
    @DisplayName("an approved run is blocked by an invalid or different task, or a fact no approval can lift")
    void approvedRunBlock() {
        IntentReservation r = new IntentReservation(taskId, state, "k", true, Map.of(), false, false, QUOTE, envelope);
        assertThat(HoldService.approvedRunBlock(facts(), taskId, r)).isNull();
        assertThat(HoldService.approvedRunBlock(null, taskId, r)).isEqualTo("TASK");
        assertThat(HoldService.approvedRunBlock(facts(), taskId, null)).isEqualTo("TASK");
        assertThat(HoldService.approvedRunBlock(facts(), UUID.randomUUID(), r)).isEqualTo("TASK");
        Map<String, Object> invalid = facts();
        invalid.put(IntentFacts.TASK_VALID, false);
        assertThat(HoldService.approvedRunBlock(invalid, taskId, r)).isEqualTo("TASK");
        Map<String, Object> otherTask = facts();
        otherTask.put(IntentFacts.TASK_ID, UUID.randomUUID().toString());
        assertThat(HoldService.approvedRunBlock(otherTask, taskId, r)).isEqualTo("TASK");
        assertThat(HoldService.approvedRunBlock(facts(IntentFacts.WORDS_WRONG_PLACE), taskId, r))
                .isEqualTo("WORDS_WRONG_PLACE");
        assertThat(HoldService.approvedRunBlock(facts(IntentFacts.SEND_NOT_ASKED), taskId, r))
                .isEqualTo("SEND_NOT_ASKED");
        assertThat(HoldService.approvedRunBlock(facts(IntentFacts.OFF_TASK), taskId, r)).isEqualTo("OFF_TASK");
        assertThat(HoldService.approvedRunBlock(facts(IntentFacts.LOOP), taskId, r)).isEqualTo("LOOP");
        assertThat(HoldService.approvedRunBlock(facts(IntentFacts.HANDOVER), taskId, r)).isEqualTo("HANDOVER");
        assertThat(HoldService.approvedRunBlock(facts(IntentFacts.UNLABELLED_VALUE, IntentFacts.UNLABELLED), taskId, r))
                .isEqualTo("UNLABELLED_VALUE");
        assertThat(HoldService.approvedRunBlock(facts(IntentFacts.UNLABELLED, IntentFacts.CHANGE_NOT_CONFIRMED,
                IntentFacts.ANY_SEND, IntentFacts.BUDGET_REACHED), taskId, r))
                .as("reasons to ask are for the rules, not blocks").isNull();
    }

    @Test
    @DisplayName("a re-check may ask only what the person answered for this hold, or the call budget again")
    void asksWithin() {
        assertThat(HoldService.asksWithin(List.of("admin-quotes"), Set.of("admin-quotes"))).isTrue();
        assertThat(HoldService.asksWithin(List.of("admin-quotes"), Set.of("admin-quotes", IntentRules.CALL_BUDGET)))
                .isTrue();
        assertThat(HoldService.asksWithin(List.of(), Set.of(IntentRules.CALL_BUDGET))).isTrue();
        assertThat(HoldService.asksWithin(List.of("admin-quotes"), Set.of("admin-orders"))).isFalse();
        assertThat(HoldService.asksWithin(List.of("admin-quotes"), Set.of("admin-quotes", "admin-orders"))).isFalse();
        assertThat(HoldService.asksWithin(List.of("admin-quotes"), Set.of())).isFalse();
        assertThat(HoldService.asksWithin(List.of("admin-quotes"), null)).isFalse();
        assertThat(HoldService.asksWithin(null, Set.of("admin-quotes"))).isFalse();
    }

    @Test
    @DisplayName("a sign-in age outside 30s to 15m stops startup; a good start marks the runs the last stop interrupted, "
            + "and never fails on it")
    void loginAgeAndInterruptedRuns() {
        for (Duration bad : Arrays.asList(Duration.ofSeconds(10), Duration.ofMinutes(16), null)) {
            IntentProperties p = new IntentProperties();
            p.setApprovalLoginMaxAge(bad);
            HoldService s = new HoldService(p, store, keys, registry, labels, audit);
            s.setKinds(TestKinds.financeEverywhere());
            assertThatThrownBy(s::validateSettings).as(String.valueOf(bad)).isInstanceOf(IllegalStateException.class);
        }
        assertThat(store.restartMarks).isZero();

        StoredHold running = waiting(HoldKind.CALL, "mac");
        store.set(running.id(), HoldStatus.EXECUTING, null);
        service.validateSettings();
        assertThat(store.restartMarks).isEqualTo(1);
        assertThat(store.rows.get(running.id()).status()).isEqualTo(HoldStatus.OUTCOME_UNKNOWN);

        store.failChange = new IllegalStateException("database down");
        service.validateSettings();
        assertThat(store.restartMarks).isEqualTo(2);
        store.failChange = null;

        props.setEnabled(false);
        service.validateSettings();
        assertThat(store.restartMarks).as("starting in Off still marks them: they were approved in On")
                .isEqualTo(3);

        props.setBackgroundJobs(false);
        service.validateSettings();
        assertThat(store.restartMarks).as("background jobs off: nothing touched").isEqualTo(3);
    }

    private static <T> List<T> race(int threads, Callable<T> job) throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<T>> futures = new ArrayList<>();
        for (int i = 0; i < threads; i++) {
            futures.add(pool.submit(() -> {
                start.await();
                return job.call();
            }));
        }
        start.countDown();
        List<T> out = new ArrayList<>();
        for (Future<T> f : futures) {
            out.add(f.get());
        }
        pool.shutdown();
        return out;
    }

    // ── Withdrawn: the request ran a step with checks off (M0b step 6) ────────────────────────────────────

    @Test
    @DisplayName("M0b: the request ran a step with checks off: its waiting cards and question are withdrawn and each "
            + "recorded under the run; answered ones stay; a second call withdraws nothing more")
    @SuppressWarnings("unchecked")
    void withdrawnForRun() {
        UUID held = holdTool(QUOTE, args("symbol", "TSLA")).holdId();
        UUID question = overBudget(CapabilityType.TOOL, QUOTE, args("symbol", "F")).holdId();
        UUID answered = holdTool(QUOTE, args("symbol", "GM")).holdId();
        store.set(answered, HoldStatus.DONE, null);
        UUID run = UUID.randomUUID();

        int n = service.withdrawForRun(taskId, run, TENANT, StoredHold.WITHDRAWN_INTENT_OFF, Instant.now(), "OFF");

        assertThat(n).isEqualTo(2);
        assertThat(state.isStopped()).isTrue();
        assertThat(state.budgetQuestionPending()).isFalse();
        assertThat(store.rows.get(held).status()).isEqualTo(HoldStatus.CANCELLED);
        assertThat(store.rows.get(held).withdrawnForIntentOff()).isTrue();
        assertThat(store.rows.get(question).withdrawnForIntentOff()).isTrue();
        assertThat(store.rows.get(answered).status()).isEqualTo(HoldStatus.DONE);
        org.mockito.ArgumentCaptor<Map<String, Object>> payload = org.mockito.ArgumentCaptor.forClass(Map.class);
        verify(audit, times(2)).auditIntentHold(eq(AuditEventType.INTENT_HOLD_WITHDRAWN), eq(TENANT), any(), any(),
                any(), any(), any(), any(), any(), any(), any(), payload.capture(),
                eq("Withdrawn: the request ran a step while task checks were off"), any(), any(),
                eq(new RunStamp(run, "OFF")));
        assertThat(payload.getAllValues()).extracting(m -> m.get("outcome")).containsOnly("WITHDRAWN");
        assertThat(payload.getAllValues()).extracting(m -> m.get("holdId"))
                .containsExactlyInAnyOrder(held.toString(), question.toString());

        assertThat(service.withdrawForRun(taskId, run, TENANT, StoredHold.WITHDRAWN_INTENT_OFF, Instant.now(), "OFF"))
                .isZero();
        assertThat(service.withdrawForRun(null, run, TENANT, StoredHold.WITHDRAWN_INTENT_OFF, Instant.now(), "OFF"))
                .isZero();
    }

    @Test
    @DisplayName("M0b: a card withdrawn by another gateway: the same call again is refused and says why, with its ref")
    void withdrawnCardSaysWhy() {
        UUID held = holdTool(QUOTE, args("symbol", "TSLA")).holdId();
        assertThat(store.withdraw(held, StoredHold.WITHDRAWN_INTENT_OFF, Instant.now())).isTrue();

        HoldOutcome again = holdTool(QUOTE, args("symbol", "TSLA"));

        assertThat(again.result()).isEqualTo(HoldOutcome.Result.CANCELLED);
        assertThat(again.detail()).isEqualTo(String.format(HoldService.WITHDRAWN_OFF, held))
                .contains("task checks were switched off").doesNotContain("intent-");
    }

    // ── Build order step 13: an admin withdraws one card ──────────────────────────────────────────────────

    @Test
    @DisplayName("step 13: an admin withdraws one waiting card: kept as withdrawn by an administrator, recorded with "
            + "their name and reason under its trace; the request goes on, and the agent asking again is told why")
    @SuppressWarnings("unchecked")
    void adminWithdrawsOneCard() {
        UUID held = holdTool(QUOTE, args("symbol", "TSLA")).holdId();
        UUID other = holdTool(QUOTE, args("symbol", "GM")).holdId();

        HoldService.AdminWithdrawal w = service.withdrawForAdmin(TENANT, held, "admin.one", "Wrong account",
                Instant.now());

        assertThat(w).isEqualTo(HoldService.AdminWithdrawal.WITHDRAWN);
        assertThat(store.rows.get(held).status()).isEqualTo(HoldStatus.CANCELLED);
        assertThat(store.rows.get(held).statusReason()).isEqualTo(StoredHold.WITHDRAWN_BY_ADMIN);
        assertThat(store.rows.get(other).status()).as("only that card").isEqualTo(HoldStatus.PENDING);
        assertThat(state.isStopped()).as("the request goes on").isFalse();
        org.mockito.ArgumentCaptor<Map<String, Object>> payload = org.mockito.ArgumentCaptor.forClass(Map.class);
        verify(audit).auditIntentHold(eq(AuditEventType.INTENT_HOLD_WITHDRAWN), eq(TENANT), any(), any(), any(), any(),
                eq(QUOTE), any(), any(), any(), any(), payload.capture(),
                eq("Withdrawn by an administrator (admin.one)"), any(), any(), any());
        assertThat(payload.getValue()).containsEntry("holdId", held.toString()).containsEntry("outcome", "WITHDRAWN")
                .containsEntry("by", "admin.one").containsEntry("reason", "Wrong account");

        HoldOutcome again = holdTool(QUOTE, args("symbol", "TSLA"));
        assertThat(again.result()).isEqualTo(HoldOutcome.Result.CANCELLED);
        assertThat(again.detail()).isEqualTo(String.format(
                "An administrator withdrew this action (ref %s). It was not run and won't be.", held));
    }

    @Test
    @DisplayName("step 13: an admin's withdrawal of the budget question closes it, so the request can ask again")
    void adminWithdrawsTheQuestion() {
        UUID question = overBudget(CapabilityType.TOOL, QUOTE, args("symbol", "F")).holdId();
        assertThat(state.budgetQuestionPending()).isTrue();

        assertThat(service.withdrawForAdmin(TENANT, question, "admin.one", "Not now", Instant.now()))
                .isEqualTo(HoldService.AdminWithdrawal.WITHDRAWN);

        assertThat(state.budgetQuestionPending()).isFalse();
        assertThat(state.isStopped()).isFalse();
    }

    @Test
    @DisplayName("step 13: an admin withdraws only a waiting card of their own tenant: others are not found, answered "
            + "or withdrawn ones are not waiting, changed ones are refused, and a failing store says so")
    void adminWithdrawalRefusals() {
        UUID held = holdTool(QUOTE, args("symbol", "TSLA")).holdId();
        Instant now = Instant.now();

        assertThat(service.withdrawForAdmin("other.tenant", held, "a", "r", now))
                .isEqualTo(HoldService.AdminWithdrawal.NOT_FOUND);
        assertThat(service.withdrawForAdmin(null, held, "a", "r", now)).isEqualTo(HoldService.AdminWithdrawal.NOT_FOUND);
        assertThat(service.withdrawForAdmin(TENANT, UUID.randomUUID(), "a", "r", now))
                .isEqualTo(HoldService.AdminWithdrawal.NOT_FOUND);
        assertThat(service.withdrawForAdmin(TENANT, null, "a", "r", now))
                .isEqualTo(HoldService.AdminWithdrawal.NOT_FOUND);
        assertThat(store.rows.get(held).status()).isEqualTo(HoldStatus.PENDING);

        store.edited.add(held);
        assertThat(service.withdrawForAdmin(TENANT, held, "a", "r", now)).isEqualTo(HoldService.AdminWithdrawal.CHANGED);
        store.editedCarriesRow = true; // refused for being changed, not only for having no row
        assertThat(service.withdrawForAdmin(TENANT, held, "a", "r", now)).isEqualTo(HoldService.AdminWithdrawal.CHANGED);
        store.editedCarriesRow = false;
        store.edited.clear();

        store.failVerify = new IllegalStateException("db down");
        assertThat(service.withdrawForAdmin(TENANT, held, "a", "r", now)).isEqualTo(HoldService.AdminWithdrawal.FAILED);
        store.failVerify = null;
        store.failChange = new IllegalStateException("db down");
        assertThat(service.withdrawForAdmin(TENANT, held, "a", "r", now)).isEqualTo(HoldService.AdminWithdrawal.FAILED);
        store.failChange = null;
        assertThat(store.rows.get(held).status()).isEqualTo(HoldStatus.PENDING);

        assertThat(service.withdrawForAdmin(TENANT, held, "a", "r", now))
                .isEqualTo(HoldService.AdminWithdrawal.WITHDRAWN);
        assertThat(service.withdrawForAdmin(TENANT, held, "a", "r", now))
                .as("a second withdrawal finds nothing waiting").isEqualTo(HoldService.AdminWithdrawal.NOT_WAITING);

        UUID answered = holdTool(QUOTE, args("symbol", "GM")).holdId();
        store.set(answered, HoldStatus.DONE, null);
        assertThat(service.withdrawForAdmin(TENANT, answered, "a", "r", now))
                .isEqualTo(HoldService.AdminWithdrawal.NOT_WAITING);
        UUID late = holdTool(QUOTE, args("symbol", "F")).holdId();
        store.set(late, HoldStatus.PENDING, now.minusSeconds(1));
        assertThat(service.withdrawForAdmin(TENANT, late, "a", "r", now))
                .as("past its expiry").isEqualTo(HoldService.AdminWithdrawal.NOT_WAITING);
        verify(audit, times(1)).auditIntentHold(eq(AuditEventType.INTENT_HOLD_WITHDRAWN), any(), any(), any(), any(),
                any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("step 13: a card's request, for ending it from the card: only an intact card of the admin's tenant")
    void taskOfCard() {
        UUID held = holdTool(QUOTE, args("symbol", "TSLA")).holdId();
        assertThat(service.taskOfCard(TENANT, held)).contains(taskId);
        assertThat(service.taskOfCard("other.tenant", held)).isEmpty();
        assertThat(service.taskOfCard(TENANT, UUID.randomUUID())).isEmpty();
        assertThat(service.taskOfCard(null, held)).isEmpty();
        assertThat(service.taskOfCard(TENANT, null)).isEmpty();
        store.edited.add(held);
        assertThat(service.taskOfCard(TENANT, held)).isEmpty();
        store.editedCarriesRow = true; // refused for being changed, not only for having no row
        assertThat(service.taskOfCard(TENANT, held)).isEmpty();
    }

    @Test
    @DisplayName("M0b: withdrawing never throws: a store that fails leaves the task stopped, so nothing it held can run")
    void withdrawNeverThrows() {
        holdTool(QUOTE, args("symbol", "TSLA"));
        store.failFind = new IllegalStateException("db down");
        assertThat(service.withdrawForRun(taskId, UUID.randomUUID(), TENANT, StoredHold.WITHDRAWN_INTENT_OFF,
                Instant.now(), "OFF")).isZero();
        assertThat(state.isStopped()).isTrue();
    }

    @org.junit.jupiter.params.ParameterizedTest
    @org.junit.jupiter.params.provider.ValueSource(strings = {StoredHold.WITHDRAWN_INTENT_OFF, "repeat-limit:5", "refusal-limit:50", "person", "repeat-limit",
            "the person stopped this request", "the request was stopped: a step repeated too often",
            "the request was stopped: too many steps were refused", "loop", "stopped", "", "repeat-limit:x",
            "repeat-limit:0", "person:3", "checks-off"})
    @DisplayName("M0b + step 23: an agent asking again for a cancelled card's call gets the text picked by its reason: "
            + "only intent-off reads withdrawn, a limit is named with its number")
    void cancelledTextByCode(String reason) {
        UUID held = holdTool(QUOTE, args("symbol", "TSLA")).holdId();
        StoredHold r = store.rows.get(held);
        store.rows.put(held, new StoredHold(r.id(), r.kind(), r.card(), HoldStatus.CANCELLED, r.taskId(), r.callMac(),
                r.publicName(), r.tenant(), r.expiresAt(), r.envelope(), reason));

        HoldOutcome again = holdTool(QUOTE, args("symbol", "TSLA"));

        assertThat(again.result()).isEqualTo(HoldOutcome.Result.CANCELLED);
        String text = switch (reason) {
            case StoredHold.WITHDRAWN_INTENT_OFF -> HoldService.WITHDRAWN_OFF;
            case "repeat-limit:5" -> "This request was stopped (ref %s) because the same call was tried more than 5 "
                    + "times. This action was not run and won't be.";
            case "refusal-limit:50" -> "This request was stopped (ref %s) because 50 of its steps were refused. This "
                    + "action was not run and won't be.";
            case "person", "the person stopped this request" ->
                    "The person stopped this request (ref %s). This action was not run and won't be.";
            case "repeat-limit", "the request was stopped: a step repeated too often" -> "This request was stopped "
                    + "(ref %s) because the same call was tried too many times. This action was not run and won't be.";
            case "the request was stopped: too many steps were refused" -> "This request was stopped (ref %s) because "
                    + "too many of its steps were refused. This action was not run and won't be.";
            default -> HoldService.CANCELLED;
        };
        assertThat(again.detail()).isEqualTo(String.format(text, held));
    }

    // ── Values to add (build order step 69) ───────────────────────────────────────────────────────────────

    private static String key(String value) {
        return TestKinds.finance().key(com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds.TARGET, value);
    }

    /** A step reading values its request doesn't name, as the facts found them, asked about by the given rules. */
    private HoldOutcome addStep(HoldService on, CapabilityType type, String name, Map<String, Object> args,
                                List<String> values, Map<String, Object> facts, String... askedBy) {
        Hop h = hop(type, name, args);
        Map<String, String> toAdd = new LinkedHashMap<>();
        for (String v : values) {
            toAdd.put(key(v), v);
        }
        h.setIntentReservation(new IntentReservation(taskId, state, "loop-key", true, toAdd, false, false, name,
                envelope, 3));
        return on.hold(request(h, facts, askedBy.length == 0 ? new String[]{IntentRules.ADD_OFFERED} : askedBy));
    }

    private HoldOutcome addStep(String name, Map<String, Object> args, String... values) {
        return addStep(service, CapabilityType.TOOL, name, args, List.of(values), facts(IntentFacts.ADD_OFFERED));
    }

    private StoredHold addRow(String value) {
        String id = keys.addId(taskId, key(value));
        return store.rows.values().stream().filter(r -> r.taskId().equals(taskId) && r.kind() == HoldKind.ADD
                && id.equals(r.envelope().add().key())).findFirst().orElseThrow();
    }

    @Test
    @DisplayName("step 69: a read of a value the request doesn't name waits on an Add card that keeps its call, once; "
            + "the same value asked again waits on the same card; the step's reply names no value")
    void addAsked() {
        HoldOutcome o = addStep(QUOTE, args("symbol", "GM"), "GM");
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.ADD_ASKED);
        assertThat(o.waiting()).isTrue();
        assertThat(o.detail()).isEqualTo(String.format(HoldService.ADD_ASKED_TOOL, o.holdId())).doesNotContain("GM");
        assertThat(o.adds()).containsExactly(new HoldOutcome.AddItem(o.holdId(), "GM", true));
        NewHold made = lastCreated();
        String id = keys.addId(taskId, key("GM"));
        assertThat(made.kind()).isEqualTo(HoldKind.ADD);
        assertThat(made.card()).isEqualTo(HoldCard.ADD);
        assertThat(made.asks()).containsExactly("ADD");
        assertThat(made.callMac()).as("no call identity: an allowed step is never refused as handled").isNull();
        assertThat(made.addKey()).isEqualTo(id);
        assertThat(made.addValueJson()).contains("\"shown\":\"GM\"");
        assertThat(made.argsJson()).as("the waiting call").isNotNull();
        assertThat(made.addNeeds()).containsExactly(id);
        assertThat(made.reason()).isEqualTo(HoldService.ADD_REASON);

        for (Map<String, Object> again : List.of(args("symbol", "GM"), args("symbol", "GM", "interval", "daily"))) {
            HoldOutcome w = addStep(QUOTE, again, "GM");
            assertThat(w.result()).isEqualTo(HoldOutcome.Result.ADD_WAITING);
            assertThat(w.holdId()).isEqualTo(o.holdId());
            assertThat(w.waiting()).isTrue();
            assertThat(w.detail()).isEqualTo(String.format(HoldService.ADD_WAITING, o.holdId()));
            assertThat(w.adds()).containsExactly(new HoldOutcome.AddItem(o.holdId(), "GM", false));
        }
        assertThat(store.created).hasSize(1);
    }

    @Test
    @DisplayName("step 69: a list with unnamed values asks about each on one card; the first new one keeps the call, "
            + "needing all of them; a later step asks only about its new ones")
    void addOneCardForAList() {
        HoldOutcome o = addStep(QUOTE, args("symbols", "GM,F"), "GM", "F");
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.ADD_ASKED);
        assertThat(store.created).hasSize(2);
        List<String> ids = java.util.stream.Stream.of(keys.addId(taskId, key("GM")), keys.addId(taskId, key("F")))
                .sorted().toList();
        NewHold first = store.created.get(0);
        NewHold second = store.created.get(1);
        // In the order of the values' keys, whatever their identities: the same in every copy and every run.
        assertThat(key("F")).isLessThan(key("GM"));
        assertThat(first.addKey()).as("F before GM").isEqualTo(keys.addId(taskId, key("F")));
        assertThat(second.addKey()).isEqualTo(keys.addId(taskId, key("GM")));
        assertThat(first.argsJson()).isNotNull();
        assertThat(first.addNeeds()).as("the identities, sorted, as the hold seals them").isEqualTo(ids);
        assertThat(second.argsJson()).as("one call, kept once").isNull();
        assertThat(second.addNeeds()).isEmpty();
        assertThat(o.adds()).extracting(HoldOutcome.AddItem::value).containsExactly("F", "GM");
        assertThat(o.adds()).allMatch(HoldOutcome.AddItem::asked);

        HoldOutcome later = addStep(QUOTE, args("symbols", "F,TM"), "F", "TM");
        assertThat(later.result()).isEqualTo(HoldOutcome.Result.ADD_ASKED);
        assertThat(store.created).hasSize(3);
        NewHold tm = lastCreated();
        assertThat(tm.addKey()).isEqualTo(keys.addId(taskId, key("TM")));
        assertThat(tm.addNeeds()).isEqualTo(java.util.stream.Stream.of(keys.addId(taskId, key("F")), tm.addKey())
                .sorted().toList());
        assertThat(later.adds()).extracting(HoldOutcome.AddItem::value, HoldOutcome.AddItem::asked)
                .containsExactlyInAnyOrder(org.assertj.core.groups.Tuple.tuple("F", false),
                        org.assertj.core.groups.Tuple.tuple("TM", true));
    }

    @Test
    @DisplayName("step 69: a request asks to add at most its limit of values, all asks counted whatever became of "
            + "them; one already asked about isn't limited")
    void addLimit() {
        addStep(QUOTE, args("symbols", "GM,F"), "GM", "F");
        store.set(addRow("F").id(), HoldStatus.REJECTED, null);
        addStep(QUOTE, args("symbol", "TM"), "TM");
        HoldOutcome over = addStep(QUOTE, args("symbol", "HMC"), "HMC");
        assertThat(over.result()).isEqualTo(HoldOutcome.Result.ADD_LIMIT);
        assertThat(over.waiting()).isFalse();
        assertThat(over.detail()).isEqualTo(HoldService.ADD_LIMIT).doesNotContain("HMC");
        assertThat(addStep(QUOTE, args("symbols", "GM,HMC"), "GM", "HMC").result()).as("all or nothing")
                .isEqualTo(HoldOutcome.Result.ADD_LIMIT);
        assertThat(addStep(QUOTE, args("symbol", "GM", "n", 2), "GM").result())
                .isEqualTo(HoldOutcome.Result.ADD_WAITING);
        assertThat(store.created).hasSize(3);
    }

    @Test
    @DisplayName("step 69: a value the person declined, that wasn't added in time, or whose request was stopped refuses "
            + "the step with no new card; one recorded as added without its sealed answer counts as neither")
    void addEnded() {
        addStep(QUOTE, args("symbols", "GM,F,TM"), "GM", "F", "TM");
        StoredHold gm = addRow("GM");
        StoredHold f = addRow("F");
        StoredHold tm = addRow("TM");
        store.set(gm.id(), HoldStatus.REJECTED, null);
        HoldOutcome declined = addStep(QUOTE, args("symbol", "GM"), "GM");
        assertThat(declined.result()).isEqualTo(HoldOutcome.Result.ADD_DECLINED);
        assertThat(declined.holdId()).isEqualTo(gm.id());
        assertThat(declined.waiting()).isFalse();
        assertThat(declined.detail()).isEqualTo(String.format(HoldService.ADD_DECLINED, gm.id()));

        store.set(f.id(), HoldStatus.PENDING, Instant.now().minusSeconds(1));
        HoldOutcome late = addStep(QUOTE, args("symbol", "F"), "F");
        assertThat(late.result()).isEqualTo(HoldOutcome.Result.ADD_EXPIRED);
        assertThat(store.rows.get(f.id()).status()).as("ended now").isEqualTo(HoldStatus.EXPIRED);

        store.set(tm.id(), HoldStatus.APPROVED, null);
        store.forgedAdds.add(tm.id());
        assertThat(addStep(QUOTE, args("symbol", "TM"), "TM").result()).isEqualTo(HoldOutcome.Result.ADD_EXPIRED);
        assertThat(store.created).hasSize(3);
    }

    @Test
    @DisplayName("step 69: when every value a step needs was added while it was checked, nothing is kept and the step "
            + "can be tried again")
    void addRetry() {
        HoldOutcome o = addStep(QUOTE, args("symbol", "GM"), "GM");
        store.set(o.holdId(), HoldStatus.APPROVED, null);
        HoldOutcome again = addStep(QUOTE, args("symbol", "GM", "n", 2), "GM");
        assertThat(again.result()).isEqualTo(HoldOutcome.Result.ADD_RETRY);
        assertThat(again.waiting()).isFalse();
        assertThat(store.created).hasSize(1);
        assertThat(state.addedCount()).as("noted for the allowance").isEqualTo(1);
    }

    /** The request of {@link #addStep}, for Watch only's projection. */
    private HoldRequest addRequest(String name, Map<String, Object> args, String... values) {
        Hop h = hop(CapabilityType.TOOL, name, args);
        Map<String, String> toAdd = new LinkedHashMap<>();
        for (String v : values) {
            toAdd.put(key(v), v);
        }
        h.setIntentReservation(new IntentReservation(taskId, state, "loop-key", true, toAdd, false, false, name,
                envelope, 3));
        return request(h, facts(IntentFacts.ADD_OFFERED), IntentRules.ADD_OFFERED);
    }

    @Test
    @DisplayName("step 70: when the request's record of answers doesn't check out, no value it doesn't name is used or "
            + "offered again: added, declined or never asked, the step is refused with no new card, nothing waits, "
            + "and Watch only would have refused it the same")
    void addRecordChanged() {
        addStep(QUOTE, args("symbols", "GM,F"), "GM", "F");
        StoredHold gm = addRow("GM");
        StoredHold f = addRow("F");
        store.set(gm.id(), HoldStatus.APPROVED, null);
        store.set(f.id(), HoldStatus.REJECTED, null);
        assertThat(addStep(QUOTE, args("symbol", "GM", "n", 2), "GM").result()).as("intact: added")
                .isEqualTo(HoldOutcome.Result.ADD_RETRY);
        store.changedChains.add(taskId);
        for (String value : List.of("GM", "F", "TM")) {
            HoldOutcome o = addStep(QUOTE, args("symbol", value, "n", 3), value);
            assertThat(o.result()).as(value).isEqualTo(HoldOutcome.Result.ADD_RECORD_CHANGED);
            assertThat(o.waiting()).isFalse();
            assertThat(o.holdId()).isNull();
            assertThat(o.detail()).isEqualTo(HoldService.ADD_RECORD_CHANGED);
            assertThat(service.project(addRequest(QUOTE, args("symbol", value, "n", 4), value)).result())
                    .isEqualTo(HoldOutcome.Result.ADD_RECORD_CHANGED);
        }
        assertThat(store.created).as("no new card").hasSize(2);
        assertThat(service.readyAddedRuns(taskId, Instant.now())).isEmpty();
    }

    @Test
    @DisplayName("step 70: Add on a request whose record of answers doesn't check out changes nothing: the card still "
            + "waits, nothing counts as added, and the waiting call can't be claimed")
    void addValueRecordChanged() {
        addStep(QUOTE, args("symbol", "GM"), "GM");
        StoredHold gm = addRow("GM");
        store.changedChains.add(taskId);
        Instant now = Instant.now();
        assertThat(service.addValue(store.verify(gm.id()), state, now, null))
                .isEqualTo(HoldService.Claim.RECORD_CHANGED);
        assertThat(store.rows.get(gm.id()).status()).isEqualTo(HoldStatus.PENDING);
        assertThat(state.addedCount()).isZero();
        store.set(gm.id(), HoldStatus.APPROVED, null);
        assertThat(service.claimAddedRun(store.verify(gm.id()), state, now)).isEqualTo(HoldService.Claim.LOST);
        assertThat(store.rows.get(gm.id()).status()).isEqualTo(HoldStatus.APPROVED);
    }

    @Test
    @DisplayName("step 69: with another reason to ask the step gets its exact action's own card, which lists Add last and "
            + "adds nothing; the allowance alone with it still asks to add")
    void addWithAnotherReason() {
        HoldOutcome withRule = addStep(service, CapabilityType.TOOL, QUOTE, args("symbol", "GM"), List.of("GM"),
                facts(IntentFacts.ADD_OFFERED), IntentRules.ADD_OFFERED, "ask-rule");
        assertThat(withRule.result()).isEqualTo(HoldOutcome.Result.HELD);
        assertThat(lastCreated().kind()).isEqualTo(HoldKind.CALL);
        assertThat(lastCreated().card()).isEqualTo(HoldCard.POLICY);
        assertThat(lastCreated().asks()).containsExactly("POLICY", "ADD");
        assertThat(lastCreated().addKey()).isNull();

        HoldOutcome withSend = addStep(service, CapabilityType.TOOL, QUOTE, args("symbol", "F"), List.of("F"),
                facts(IntentFacts.ADD_OFFERED, IntentFacts.ANY_SEND), IntentRules.ADD_OFFERED, IntentRules.ANY_SEND);
        assertThat(withSend.result()).isEqualTo(HoldOutcome.Result.HELD);
        assertThat(lastCreated().asks()).containsExactly("SEND", "ADD");

        HoldOutcome withBudget = addStep(service, CapabilityType.TOOL, QUOTE, args("symbol", "TM"), List.of("TM"),
                facts(IntentFacts.ADD_OFFERED, IntentFacts.BUDGET_REACHED), IntentRules.ADD_OFFERED,
                IntentRules.CALL_BUDGET);
        assertThat(withBudget.result()).isEqualTo(HoldOutcome.Result.ADD_ASKED);
        assertThat(lastCreated().kind()).isEqualTo(HoldKind.ADD);
        assertThat(lastCreated().askedBy()).contains(IntentRules.CALL_BUDGET, IntentRules.ADD_OFFERED);
    }

    @Test
    @DisplayName("step 69: only the add rule's ask makes the Add card")
    void onlyAddMatrix() {
        Map<String, Object> offered = facts(IntentFacts.ADD_OFFERED);
        assertThat(HoldService.onlyAdd(offered, List.of(IntentRules.ADD_OFFERED), List.of(HoldCard.ADD))).isTrue();
        assertThat(HoldService.onlyAdd(offered, List.of(IntentRules.ADD_OFFERED, IntentRules.CALL_BUDGET),
                List.of(HoldCard.ADD))).isTrue();
        assertThat(HoldService.onlyAdd(offered, List.of("ask-rule"), List.of(HoldCard.ADD))).isFalse();
        assertThat(HoldService.onlyAdd(offered, List.of(IntentRules.ADD_OFFERED),
                List.of(HoldCard.POLICY, HoldCard.ADD))).isFalse();
        assertThat(HoldService.onlyAdd(facts(), List.of(IntentRules.ADD_OFFERED), List.of(HoldCard.ADD))).isFalse();
    }

    @Test
    @DisplayName("step 69: a step that isn't a tool call is never kept: it is asked about, and steps that use the value "
            + "run once it is added")
    void addFromAStep() {
        HoldOutcome o = addStep(service, CapabilityType.SKILL, "news.sentiment", args("input", "GM"), List.of("GM"),
                facts(IntentFacts.ADD_OFFERED));
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.ADD_ASKED);
        assertThat(o.detail()).isEqualTo(String.format(HoldService.ADD_ASKED_STEP, o.holdId()));
        assertThat(lastCreated().argsJson()).isNull();
        assertThat(lastCreated().addNeeds()).isEmpty();
    }

    @Test
    @DisplayName("Build order step 88: a prompt or a resource read that reaches a value the request doesn't name is "
            + "kept with its Add card like a tool call, its exact inputs or address, and runs once when it is added")
    void addKeepsAPromptOrARead() {
        HoldOutcome prompt = addStep(service, CapabilityType.PROMPT, "crew_brief", args("flight", "AI202"),
                List.of("AI202"), facts(IntentFacts.ADD_OFFERED));
        assertThat(prompt.result()).isEqualTo(HoldOutcome.Result.ADD_ASKED);
        assertThat(prompt.detail()).isEqualTo(String.format(HoldService.ADD_ASKED_TOOL, prompt.holdId()));
        NewHold keptPrompt = lastCreated();
        assertThat(keptPrompt.capabilityType()).isEqualTo("PROMPT");
        assertThat(keptPrompt.argsJson()).isEqualTo("{\"flight\":\"AI202\"}");
        assertThat(keptPrompt.addNeeds()).containsExactly(keys.addId(taskId, key("AI202")));

        Hop read = new Hop(CapabilityType.RESOURCE, "flight_status", null, "flights://AI305/status",
                RequestContext.empty());
        read.resolve("server", "flights://{flight}/status");
        read.setTraceId("trace-1");
        read.setTaskRef(new TaskRef(taskId, S256));
        read.setIntentWording(FinanceWording.get());
        read.setIntentReservation(new IntentReservation(taskId, state, "loop-key", true,
                new LinkedHashMap<>(Map.of(key("AI305"), "AI305")), false, false, "flight_status", envelope, 3));
        HoldOutcome o = service.hold(request(read, facts(IntentFacts.ADD_OFFERED), IntentRules.ADD_OFFERED));
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.ADD_ASKED);
        assertThat(o.detail()).isEqualTo(String.format(HoldService.ADD_ASKED_TOOL, o.holdId()));
        NewHold keptRead = lastCreated();
        assertThat(keptRead.capabilityType()).isEqualTo("RESOURCE");
        assertThat(keptRead.argsJson()).as("the exact address read").isEqualTo(
                "{\"uri\":\"flights://AI305/status\"}");
        assertThat(keptRead.addNeeds()).containsExactly(keys.addId(taskId, key("AI305")));
    }

    @Test
    @DisplayName("step 69: Add runs the read once: the waiting call is ready only when every value it needs is added, "
            + "is claimed once, and an answer given again changes nothing")
    void addRunsOnce() {
        addStep(QUOTE, args("symbols", "GM,F"), "GM", "F");
        StoredHold gm = addRow("GM");
        StoredHold f = addRow("F");
        Instant now = Instant.now();
        assertThat(service.addValue(store.verify(gm.id()), state, now, null)).isEqualTo(HoldService.Claim.WON);
        assertThat(store.rows.get(gm.id()).status()).isEqualTo(HoldStatus.APPROVED);
        assertThat(service.readyAddedRuns(taskId, now)).as("F not added yet").isEmpty();
        assertThat(service.addValue(store.verify(gm.id()), state, now, null)).as("again")
                .isEqualTo(HoldService.Claim.LOST);
        assertThat(service.addValue(store.verify(f.id()), state, now, null)).isEqualTo(HoldService.Claim.WON);
        assertThat(state.addedCount()).isEqualTo(2);

        List<HoldCheck> ready = service.readyAddedRuns(taskId, now);
        assertThat(ready).hasSize(1);
        UUID carrier = ready.get(0).hold().id();
        assertThat(store.rows.get(carrier).envelope().call()).isNotNull();
        assertThat(service.claimAddedRun(ready.get(0), state, now)).isEqualTo(HoldService.Claim.WON);
        assertThat(store.rows.get(carrier).status()).isEqualTo(HoldStatus.EXECUTING);
        assertThat(service.claimAddedRun(store.verify(carrier), state, now)).as("once")
                .isEqualTo(HoldService.Claim.LOST);
        assertThat(service.readyAddedRuns(taskId, now)).isEmpty();
        UUID other = carrier.equals(gm.id()) ? f.id() : gm.id();
        assertThat(service.claimAddedRun(store.verify(other), state, now)).as("keeps no call")
                .isEqualTo(HoldService.Claim.LOST);
    }

    @Test
    @DisplayName("step 69: the waiting call never runs while a value it needs is declined, unsealed or past its expiry, "
            + "nor once the request is stopped; a call card or a question is never added")
    void addRunRefused() {
        addStep(QUOTE, args("symbols", "GM,F"), "GM", "F");
        StoredHold gm = addRow("GM");
        StoredHold f = addRow("F");
        Instant now = Instant.now();
        service.addValue(store.verify(gm.id()), state, now, null);
        store.set(f.id(), HoldStatus.REJECTED, null);
        assertThat(service.readyAddedRuns(taskId, now)).isEmpty();
        StoredHold carrier = store.rows.values().stream().filter(r -> r.kind() == HoldKind.ADD
                && r.envelope().call() != null).findFirst().orElseThrow();
        assertThat(service.claimAddedRun(store.verify(carrier.id()), state, now)).isNotEqualTo(HoldService.Claim.WON);

        newTask();
        addStep(QUOTE, args("symbol", "TM"), "TM");
        StoredHold tm = addRow("TM");
        service.addValue(store.verify(tm.id()), state, now, null);
        store.forgedAdds.add(tm.id());
        assertThat(service.readyAddedRuns(taskId, now)).as("unsealed").isEmpty();
        store.forgedAdds.remove(tm.id());
        assertThat(service.readyAddedRuns(taskId, now.plus(Duration.ofHours(2)))).as("past its expiry").isEmpty();
        state.markStopped("stopped");
        assertThat(service.claimAddedRun(store.verify(tm.id()), state, now)).isEqualTo(HoldService.Claim.STOPPED);
        assertThat(store.rows.get(tm.id()).status()).isEqualTo(HoldStatus.APPROVED);

        newTask();
        HoldOutcome call = holdTool(ORDER, args("symbol", "F"), IntentFacts.CHANGE_NOT_CONFIRMED);
        assertThat(service.addValue(store.verify(call.holdId()), state, now, null)).isEqualTo(HoldService.Claim.LOST);
        assertThat(store.rows.get(call.holdId()).status()).isEqualTo(HoldStatus.PENDING);
    }

    @Test
    @DisplayName("step 69: a waiting call runs as answered by every rule that asked except the add rule, so its run is "
            + "checked again for the values it uses")
    void addedRunAskedBy() {
        assertThat(HoldService.addedRunAskedBy(List.of(IntentRules.CALL_BUDGET, IntentRules.ADD_OFFERED)))
                .containsExactly(IntentRules.CALL_BUDGET);
        assertThat(HoldService.addedRunAskedBy(List.of(IntentRules.ADD_OFFERED))).isEmpty();
        assertThat(HoldService.addedRunAskedBy(null)).isEmpty();
    }

    @Test
    @DisplayName("step 69: another gateway copy asked about the same value a moment ago: this step waits on its card")
    void addRaceAcrossCopies() {
        java.util.concurrent.atomic.AtomicBoolean blind = new java.util.concurrent.atomic.AtomicBoolean();
        FakeHoldStore racing = new FakeHoldStore(props) {
            @Override
            public AddLedger addLedger(UUID t) {
                return blind.getAndSet(false) ? AddLedger.EMPTY : super.addLedger(t);
            }
        };
        HoldService copy = new HoldService(props, racing, keys, registry, labels, audit);
        copy.setKinds(TestKinds.financeEverywhere());
        HoldOutcome first = addStep(copy, CapabilityType.TOOL, QUOTE, args("symbol", "GM"), List.of("GM"),
                facts(IntentFacts.ADD_OFFERED));
        assertThat(first.result()).isEqualTo(HoldOutcome.Result.ADD_ASKED);
        blind.set(true);
        HoldOutcome second = addStep(copy, CapabilityType.TOOL, QUOTE, args("symbol", "GM", "n", 2), List.of("GM"),
                facts(IntentFacts.ADD_OFFERED));
        assertThat(second.result()).isEqualTo(HoldOutcome.Result.ADD_WAITING);
        assertThat(second.holdId()).isEqualTo(first.holdId());
        assertThat(racing.rows).hasSize(1);
    }

    // ── A newer message (build order step 72) ────────────────────────────────────────────────────────────

    /** Makes the test's current request one sealed in a conversation, its message sent at {@code sentAt}. */
    private void sealedTask(String conversation, Long sentAt) {
        taskId = UUID.randomUUID();
        long exp = Instant.now().getEpochSecond() + 900;
        state = registry.register(taskId, Instant.ofEpochSecond(exp));
        TaskSpec spec = TaskFixtures.spec(TaskMode.READ, false, List.of(), null, null, false, null,
                new CaptureInfo(CaptureMethod.MODEL, null, "m", "h", "p", "v"));
        envelope = new TaskEnvelope(3, taskId.toString(), TENANT,
                new TaskEnvelope.Owner(SUB, IDP, "agent-console", "person@example.com"), "turn", "w", spec,
                exp - 900, exp, new TaskEnvelope.Seal(TaskEnvelope.Source.PERSON, null, conversation, sentAt, null,
                "key-1"));
    }

    @Test
    @DisplayName("step 72: a newer message ends the request: its question and values to add close as no longer "
            + "needed, each recorded; its exact-action cards keep waiting and can still be claimed to run once")
    @SuppressWarnings("unchecked")
    void requestSuperseded() {
        UUID held = holdTool(QUOTE, args("symbol", "TSLA")).holdId();
        UUID question = overBudget(CapabilityType.TOOL, QUOTE, args("symbol", "F")).holdId();
        UUID run = UUID.randomUUID();

        int n = service.requestSuperseded(taskId, state, run, TENANT, Instant.now());

        assertThat(n).isEqualTo(1);
        assertThat(state.isSuperseded()).isTrue();
        assertThat(state.isStopped()).as("ended, not stopped").isFalse();
        assertThat(state.budgetQuestionPending()).isFalse();
        assertThat(store.rows.get(question).status()).isEqualTo(HoldStatus.CANCELLED);
        assertThat(store.rows.get(question).statusReason()).isEqualTo(StoredHold.WITHDRAWN_NO_LONGER_NEEDED);
        assertThat(store.rows.get(held).status()).as("an exact action keeps waiting").isEqualTo(HoldStatus.PENDING);
        ArgumentCaptor<Map<String, Object>> payload = ArgumentCaptor.forClass(Map.class);
        verify(audit).auditIntentHold(eq(AuditEventType.INTENT_HOLD_WITHDRAWN), eq(TENANT), any(), any(), any(), any(),
                any(), any(), any(), any(), any(), payload.capture(),
                eq("Closed: no longer needed after the person's newer message."), any(), any(),
                eq(new RunStamp(run, null)));
        assertThat(payload.getValue()).containsEntry("holdId", question.toString())
                .containsEntry("why", StoredHold.WITHDRAWN_NO_LONGER_NEEDED);

        // The exact action still runs once when the person approves it.
        assertThat(service.claimForRun(store.verify(held), state, Instant.now()))
                .isEqualTo(HoldService.Claim.WON);
        // A new question for the ended request isn't made.
        HoldOutcome again = overBudget(CapabilityType.TOOL, QUOTE, args("symbol", "GM"));
        assertThat(again.result()).isEqualTo(HoldOutcome.Result.CANCELLED);
        assertThat(service.requestSuperseded(taskId, state, run, TENANT, Instant.now())).as("once").isZero();
        assertThat(service.requestSuperseded(null, null, run, TENANT, Instant.now())).isZero();
    }

    @Test
    @DisplayName("step 72: once the request is ended, a question card it couldn't close (its closing failed, or "
            + "raced) still never runs on the person's answer; an exact-action card does")
    void endedRequestQuestionNeverRuns() {
        UUID held = holdTool(QUOTE, args("symbol", "TSLA")).holdId();
        UUID question = overBudget(CapabilityType.TOOL, QUOTE, args("symbol", "F")).holdId();
        state.markSuperseded(); // ended in this gateway; its cards weren't closed

        assertThat(store.rows.get(question).status()).isEqualTo(HoldStatus.PENDING);
        assertThat(service.claimForRun(store.verify(question), state, Instant.now()))
                .isEqualTo(HoldService.Claim.STOPPED);
        assertThat(service.claimForRun(store.verify(held), state, Instant.now()))
                .isEqualTo(HoldService.Claim.WON);
    }

    @Test
    @DisplayName("step 72: 'Buy 10 MSFT' twice in one conversation: the newer card replaces the older one for the "
            + "same action and target (any amount, any case), recorded with the card that replaced it; another "
            + "target, the other way, or another tool keeps its card")
    @SuppressWarnings("unchecked")
    void newerCardReplacesOlder() {
        TaskStore tasks = mock(TaskStore.class);
        service.setTasks(tasks);
        sealedTask("chat-1", 1_000L);
        UUID olderTask = taskId;
        TaskEnvelope olderEnv = envelope;
        UUID older = holdTool(ORDER, args("symbol", "MSFT", "side", "BUY", "quantity", 10)).holdId();
        UUID otherTarget = holdTool(ORDER, args("symbol", "AAPL", "side", "BUY", "quantity", 10)).holdId();
        UUID otherWay = holdTool(ORDER, args("symbol", "MSFT", "side", "SELL", "quantity", 10)).holdId();
        sealedTask("chat-1", 1_500L); // another earlier request, with a card for another tool
        UUID quoteTask = taskId;
        TaskEnvelope quoteEnv = envelope;
        UUID quote = holdTool(QUOTE, args("symbol", "MSFT")).holdId();
        assertThat(List.of(older, otherTarget, otherWay)).doesNotContainNull();
        assertThat(quote).isNotNull();

        sealedTask("chat-1", 2_000L);
        when(tasks.othersInConversation(eq(taskId), eq(envelope), any())).thenReturn(List.of(
                new StoredTask(quoteTask, quoteEnv, "SUPERSEDED", "trace", TaskStore.END_NEWER_MESSAGE),
                new StoredTask(olderTask, olderEnv, "SUPERSEDED", "trace", TaskStore.END_NEWER_MESSAGE)));
        UUID newer = holdTool(ORDER, args("symbol", "msft", "side", "buy", "quantity", 12)).holdId();

        assertThat(store.rows.get(newer).status()).isEqualTo(HoldStatus.PENDING);
        assertThat(store.rows.get(older).status()).isEqualTo(HoldStatus.CANCELLED);
        assertThat(store.rows.get(older).statusReason()).isEqualTo(StoredHold.WITHDRAWN_REPLACED);
        assertThat(store.rows.get(otherTarget).status()).isEqualTo(HoldStatus.PENDING);
        assertThat(store.rows.get(otherWay).status()).isEqualTo(HoldStatus.PENDING);
        assertThat(store.rows.get(quote).status()).isEqualTo(HoldStatus.PENDING);
        ArgumentCaptor<Map<String, Object>> payload = ArgumentCaptor.forClass(Map.class);
        verify(audit).auditIntentHold(eq(AuditEventType.INTENT_HOLD_WITHDRAWN), eq(TENANT), any(), any(), any(), any(),
                eq(ORDER), any(), any(), any(), any(), payload.capture(),
                eq("Replaced by the person's newer request for the same action."), any(), any(), any());
        assertThat(payload.getValue()).containsEntry("holdId", older.toString())
                .containsEntry("why", StoredHold.WITHDRAWN_REPLACED).containsEntry("replacedBy", newer.toString());
    }

    @Test
    @DisplayName("step 72: nothing is replaced for a request in no conversation, by an earlier message's card, or "
            + "when the earlier requests can't be read")
    void replaceOnlyFromNewer() {
        TaskStore tasks = mock(TaskStore.class);
        service.setTasks(tasks);
        sealedTask("chat-1", 5_000L);
        UUID newerTask = taskId;
        TaskEnvelope newerEnv = envelope;
        UUID kept = holdTool(ORDER, args("symbol", "MSFT", "side", "BUY", "quantity", 10)).holdId();

        // A card of an older message, made after the newer message's card: it replaces nothing.
        sealedTask("chat-1", 4_000L);
        when(tasks.othersInConversation(eq(taskId), eq(envelope), any())).thenReturn(List.of(
                new StoredTask(newerTask, newerEnv, "ACTIVE", "trace")));
        holdTool(ORDER, args("symbol", "MSFT", "side", "BUY", "quantity", 10));
        assertThat(store.rows.get(kept).status()).isEqualTo(HoldStatus.PENDING);

        // No conversation: never looked up.
        newTask();
        holdTool(ORDER, args("symbol", "MSFT", "side", "BUY", "quantity", 10));
        assertThat(store.rows.get(kept).status()).isEqualTo(HoldStatus.PENDING);

        // The lookup fails: the newer card still waits, the older one is left alone.
        sealedTask("chat-1", 9_000L);
        when(tasks.othersInConversation(eq(taskId), eq(envelope), any())).thenThrow(new IllegalStateException("db"));
        HoldOutcome o = holdTool(ORDER, args("symbol", "MSFT", "side", "BUY", "quantity", 10));
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.HELD);
        assertThat(store.rows.get(kept).status()).isEqualTo(HoldStatus.PENDING);
    }
}
