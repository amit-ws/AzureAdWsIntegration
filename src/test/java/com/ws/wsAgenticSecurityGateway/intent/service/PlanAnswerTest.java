package com.ws.wsAgenticSecurityGateway.intent.service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.audit.service.RecordNotSavedException;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.common.crypto.TestCrypto;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.capture.PlanMaker;
import com.ws.wsAgenticSecurityGateway.intent.capture.PlanReader.Given;
import com.ws.wsAgenticSecurityGateway.intent.entity.IntentHoldEntity;
import com.ws.wsAgenticSecurityGateway.intent.entity.IntentTaskEntity;
import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueKinds;
import com.ws.wsAgenticSecurityGateway.intent.limit.DoorLimits;
import com.ws.wsAgenticSecurityGateway.intent.limit.RequestLimits;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeSource;
import com.ws.wsAgenticSecurityGateway.intent.mode.StepMode;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldRequest;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentReservation;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import com.ws.wsAgenticSecurityGateway.intent.model.NewTask;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredTask;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskRef;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;
import com.ws.wsAgenticSecurityGateway.intent.pack.TestPlans;
import com.ws.wsAgenticSecurityGateway.intent.repository.IntentTaskRepository;
import com.ws.wsAgenticSecurityGateway.intent.setup.TestLabels;
import com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures;
import com.ws.wsAgenticSecurityGateway.orchestration.HopOrchestrator;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestContext;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import com.ws.wsAgenticSecurityGateway.sts.model.Principal;
import com.ws.wsAgenticSecurityGateway.support.Steps;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.mockito.invocation.Invocation;
import org.springframework.dao.DataAccessResourceFailureException;

import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockingDetails;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * Build order step 114: the person's answer to their request's plan, against the real stores. "Handle this return" waits
 * on its plan; what they fill in is read as a message is and becomes the request, which goes on once; what can't be read
 * confirms nothing and says what is wrong, box by box; Not now ends the request. What they typed is told back to them and
 * never recorded.
 */
class PlanAnswerTest {

    private static final String TENANT = "tenant-a";
    private static final String SUB = "sub-1";
    private static final String IDP = "https://idp.example/realms/r";
    private static final String TURN = "turn-1";
    private static final String WORDS = "Handle this return";
    private static final DoorKinds RECORDS = TestKinds.support();
    /** What the person fills in: the order, its payment, a reason, an amount, the ticket and who the reply goes to. */
    private static final List<Given> FILLED = List.of(new Given(true, List.of("ORD-55121")),
            new Given(true, List.of("PAY-90314", "REQUESTED_BY_CUSTOMER", "42.50")),
            new Given(true, List.of("T-10483", "REQUESTER")));

    private final Map<UUID, IntentTaskEntity> requests = new LinkedHashMap<>();
    private final Map<UUID, IntentHoldEntity> cards = new LinkedHashMap<>();
    private final IntentProperties props = new IntentProperties();
    private IntentTaskRepository requestTable;
    private TaskStateRegistry states;
    private TaskStore tasks;
    private HoldStore store;
    private HoldService holds;
    private HopOrchestrator orchestrator;
    private GatewayAuditService audit;
    private ApprovalService service;
    private TaskViewService view;
    private ApprovalGuard.Person person;
    private TaskRef ref;

    @BeforeEach
    void setUp() {
        requests.clear();
        cards.clear();
        SecretCryptoService crypto = TestCrypto.crypto();
        HoldKeys keys = TestHoldKeys.of(crypto, TENANT);
        states = new TaskStateRegistry(props);
        requestTable = table(requests);
        tasks = new TaskStore(requestTable, crypto, props, states);
        store = new HoldStore(InMemoryHoldRepository.over(cards), crypto, keys, props,
                TestHoldKeys.chains(cards, crypto, keys));
        tasks.setPlans(store);
        ToolLabelCatalog labels = TestLabels.fake().catalog();
        holds = new HoldService(props, store, keys, states, labels, mock(GatewayAuditService.class));
        holds.setKinds(ValueKinds.always(RECORDS));
        orchestrator = mock(HopOrchestrator.class);
        audit = mock(GatewayAuditService.class);
        service = new ApprovalService(store, holds, tasks, states, orchestrator, audit, props, labels);
        service.setKinds(ValueKinds.always(RECORDS));
        IntentFactsService facts = new IntentFactsService(props, tasks, states, labels);
        facts.setKinds(ValueKinds.always(RECORDS));
        view = new TaskViewService(tasks, states, store, facts, props);
        service.setCardWords(view, labels, null);
        person = new ApprovalGuard.Person(SUB, IDP, TENANT, "person", Instant.now().minusSeconds(30));
        ref = asked(TURN);
    }

    /** The request table, in memory. */
    private static IntentTaskRepository table(Map<UUID, IntentTaskEntity> rows) {
        IntentTaskRepository t = mock(IntentTaskRepository.class);
        when(t.save(any())).thenAnswer(inv -> {
            IntentTaskEntity e = inv.getArgument(0);
            rows.put(e.getId(), e);
            return e;
        });
        when(t.findById(any())).thenAnswer(inv -> Optional.ofNullable(rows.get((UUID) inv.getArgument(0))));
        when(t.findByWsTenantNameAndOwnerSubAndFrontDoorAzpAndTurnId(any(), any(), any(), any())).thenAnswer(inv ->
                rows.values().stream().filter(r -> r.getOwnerSub().equals(inv.getArgument(1))
                        && r.getTurnId().equals(inv.getArgument(3))).findFirst());
        when(t.findStopFacts(any())).thenAnswer(inv -> Optional.ofNullable(rows.get((UUID) inv.getArgument(0)))
                .map(e -> new IntentTaskRepository.StopFacts() {
                    @Override
                    public String getWsTenantName() {
                        return e.getWsTenantName();
                    }

                    @Override
                    public String getTaskS256() {
                        return e.getTaskS256();
                    }

                    @Override
                    public String getStatus() {
                        return e.getStatus();
                    }
                }));
        when(t.markStopped(any(), any(), any(), any(), any())).thenAnswer(inv -> ends(rows, inv, "STOPPED"));
        when(t.markSuperseded(any(), any(), any(), any(), any())).thenAnswer(inv -> ends(rows, inv, "SUPERSEDED"));
        return t;
    }

    private static int ends(Map<UUID, IntentTaskEntity> rows, org.mockito.invocation.InvocationOnMock inv,
                            String status) {
        IntentTaskEntity e = rows.get((UUID) inv.getArgument(0));
        if (e == null || !"ACTIVE".equals(e.getStatus())) {
            return 0;
        }
        e.setStatus(status);
        e.setStatusReason(inv.getArgument(1));
        e.setStatusChangedAt(inv.getArgument(2));
        e.setStatusSeal(inv.getArgument(3));
        e.setStatusKeyId(inv.getArgument(4));
        return 1;
    }

    // ── A request that waits on its plan ─────────────────────────────────────

    /** The person's message, stored as the gateway stores it: read safely, with the pack's plan for a return. */
    private TaskRef asked(String turn) {
        TaskSpec spec = TaskFixtures.fallback("unsure");
        spec = spec.withPlan(PlanMaker.planFor(TestPlans.of(TestKinds.SUPPORT), WORDS, spec, RECORDS, 10));
        assertThat(spec.plan().key()).isEqualTo("return");
        return tasks.createTask(new NewTask(TENANT, SUB, IDP, props.getFrontDoorAzp(), "person@example.com", "person",
                turn, WORDS, spec, "trace-1"), Instant.now()).ref();
    }

    /** The assistant's first step of it, which asks for the plan; the id of the plan's card. */
    private UUID held(TaskRef request) {
        Hop hop = new Hop(CapabilityType.SKILL, "support-desk.help", new HashMap<>(Map.of("input", WORDS)), null,
                RequestContext.empty());
        hop.resolve("support-desk", "help");
        hop.setTaskRef(request);
        StoredTask t = check(request).task();
        TaskState state = states.get(request.id(), Instant.ofEpochSecond(t.envelope().exp()));
        hop.setIntentReservation(new IntentReservation(request.id(), state, null, false, Map.of(), false, false,
                hop.publicName(), t.envelope()));
        Steps.stamp(hop, IntentMode.ON, TENANT);
        Map<String, Object> facts = new HashMap<>(Map.of(IntentFacts.ON, true, IntentFacts.TASK_VALID, true,
                IntentFacts.TASK_ID, request.id().toString(), IntentFacts.EFFECT, "HANDOVER",
                IntentFacts.PLAN_TO_CONFIRM, true));
        PolicyEvaluationRequest pdp = PolicyEvaluationRequest.builder().agentName("console").action("toolCall")
                .resourceName(hop.publicName()).customAttributes(facts).build();
        HoldOutcome o = holds.hold(new HoldRequest(hop, new ActChain(List.of(Principal.human(SUB, "person", IDP, true),
                Principal.agent("id-console", "console", "KEYCLOAK", true))), TENANT, "A2A", null, "session-1", "corr-1",
                "console", pdp, PolicyEvaluationResult.requireApproval(Set.of(IntentRules.CONFIRM_PLAN), 1L), 3, false,
                null));
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.PLAN_ASKED);
        return o.holdId();
    }

    private TaskCheck check(TaskRef request) {
        return tasks.check(request.id(), request.s256(), SUB, IDP, TENANT, Instant.now(), false);
    }

    private ApprovalService.Reply confirm(UUID card, List<Given> filled) {
        return service.approve(person, card.toString(), null, List.of(), null, null, filled, Instant.now());
    }

    private StoredHold row(UUID card) {
        return store.verify(card).hold();
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object o) {
        return (Map<String, Object>) o;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> list(Object o) {
        return (List<Map<String, Object>>) o;
    }

    private static String json(Object o) {
        try {
            return new ObjectMapper().findAndRegisterModules().writeValueAsString(o);
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    /** Everything handed to the records, in one text. */
    private String recorded() {
        StringBuilder all = new StringBuilder();
        for (Invocation i : mockingDetails(audit).getInvocations()) {
            all.append(i.getMethod().getName()).append(Arrays.deepToString(i.getArguments())).append('\n');
        }
        return all.toString();
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> answerRecord() {
        ArgumentCaptor<Map<String, Object>> payload = ArgumentCaptor.forClass(Map.class);
        verify(audit, atLeastOnce()).recordIntentApprovalNow(any(), eq(AuditEventType.INTENT_HOLD_ANSWERED), any(),
                any(), any(), any(), any(), any(), any(), any(), payload.capture(), any(), any(), any());
        return payload.getValue();
    }

    private Map<String, Object> body() {
        return view.forTurn(person, TURN, Instant.now()).body();
    }

    // ── The card ─────────────────────────────────────────────────

    @Test
    @DisplayName("the plan's card lists each step with its boxes: what each is called, what must be filled in, and lists "
            + "to pick from as people read them; no rule, code or id of the engine is on it")
    void card() {
        UUID id = held(ref);
        Map<String, Object> card = list(service.list(person, Instant.now()).body().get("approvals")).get(0);
        assertThat(card).containsEntry("id", id.toString()).containsEntry("kind", "plan")
                .containsEntry("title", "A plan for you to confirm before anything runs")
                .containsEntry("label", "Waiting for you").containsEntry("canRun", true).containsEntry("note", null)
                .containsEntry("answers", List.of("approve", "reject"));
        assertThat((String) card.get("meaning"))
                .startsWith("Once you confirm it, your request can go ahead with what you fill in.")
                .contains("still shows you its own card first").endsWith("Not now means nothing runs.");
        assertThat(map(card.get("request"))).containsEntry("line", "Handle a return, with a plan to confirm first")
                .containsEntry("safeDefaults", null);

        Map<String, Object> plan = map(card.get("plan"));
        assertThat(plan).containsEntry("title", "Handle a return");
        List<Map<String, Object>> steps = list(plan.get("steps"));
        assertThat(steps).extracting(s -> s.get("text")).containsExactly("Look up the order, payment or ticket",
                "Refund the payment", "Reply on the ticket");
        assertThat(steps).extracting(s -> s.get("optional")).containsExactly(false, false, true);
        assertThat(list(steps.get(0).get("fields"))).singleElement().satisfies(f -> assertThat(f)
                .containsEntry("required", true).containsEntry("most", 10).containsEntry("options", null)
                .containsEntry("value", ""));
        List<Map<String, Object>> refund = list(steps.get(1).get("fields"));
        assertThat(refund).extracting(f -> f.get("label")).containsExactly("Payment", "Reason", "Up to");
        assertThat(refund).extracting(f -> f.get("most")).containsExactly(10, 1, 1);
        assertThat(list(refund.get(1).get("options"))).contains(Map.of("value", "REQUESTED_BY_CUSTOMER", "label",
                "Requested by customer"));
        assertThat(list(list(steps.get(2).get("fields")).get(1).get("options"))).extracting(o -> o.get("label"))
                .containsExactly("Customer", "Cc");
        assertThat(json(card)).doesNotContain("intent-").doesNotContain("PLAN").doesNotContain(TENANT)
                .doesNotContain(ref.id().toString()).doesNotContain("person@example.com");
    }

    // ── Confirm ─────────────────────────────────────────────────

    @Test
    @DisplayName("confirming makes the request exactly what they filled in, for the time a request like it gets; it is "
            + "told back to them, and its record says how much they filled in, never what")
    void confirmed() {
        UUID id = held(ref);
        Instant before = Instant.now();
        ApprovalService.Reply r = confirm(id, FILLED);

        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body()).containsEntry("outcome", "confirmed").containsEntry("message", PlanCard.CONFIRMED)
                .containsEntry("ref", ApprovalService.ref(id));
        List<Map<String, Object>> steps = list(map(r.body().get("plan")).get("steps"));
        assertThat(steps).extracting(s -> s.get("kept")).containsExactly(true, true, true);
        assertThat(list(steps.get(1).get("fields"))).containsExactly(
                Map.of("label", "Payment", "values", List.of("PAY-90314")),
                Map.of("label", "Reason", "values", List.of("Requested by customer")),
                Map.of("label", "Up to", "values", List.of("USD 42.50")));

        TaskCheck c = check(ref);
        assertThat(c.result()).isEqualTo(TaskCheck.Result.VALID);
        assertThat(c.task().plan().confirmed()).isTrue();
        assertThat(c.task().envelope().task().targets()).extracting(TaskTarget::value).contains("ORD-55121",
                "PAY-90314", "T-10483");
        assertThat(c.task().envelope().task().clauses()).extracting(Clause::effect).containsExactly(
                Clause.Effect.READ, Clause.Effect.CHANGE, Clause.Effect.SEND);
        long lasts = c.task().envelope().exp() - before.getEpochSecond();
        assertThat(lasts).as("a request that changes something").isBetween(299L, 302L);
        verifyNoInteractions(orchestrator); // nothing runs until they go on

        Map<String, Object> record = answerRecord();
        assertThat(record).containsEntry("kind", "PLAN").containsEntry("answer", "APPROVE")
                .containsEntry("stepsKept", 3L).containsEntry("stepsLeftOut", 0L).containsEntry("valuesFilledIn", 6L);
        assertThat(recorded()).doesNotContain("PAY-90314").doesNotContain("ORD-55121").doesNotContain("T-10483")
                .doesNotContain("42.50");
    }

    @Test
    @DisplayName("a plan that only looks things up lasts as long as a look-up request, and the time is the one the app's "
            + "own config pack sets")
    void lasts() {
        DoorLimits own = DoorLimits.of(props, Map.of(DoorLimits.READ_LIFETIME, 2));
        service.setLimits(RequestLimits.from((tenant, app) -> TENANT.equals(tenant)
                && props.getFrontDoorAzp().equals(app) ? own : null, props));
        TaskSpec spec = TaskFixtures.fallback("unsure").withPlan(PlanCardTest.lookUpOnly());
        ref = tasks.createTask(new NewTask(TENANT, SUB, IDP, props.getFrontDoorAzp(), "person@example.com", "person",
                "turn-2", WORDS, spec, "trace-1"), Instant.now()).ref();
        UUID id = held(ref);
        long before = Instant.now().getEpochSecond();
        assertThat(confirm(id, List.of(new Given(true, List.of("ORD-55121")))).status()).isEqualTo(200);
        assertThat(check(ref).task().envelope().exp() - before).isBetween(119L, 122L);
    }

    @Test
    @DisplayName("a value that can't be read confirms nothing: each problem is told at its box, the card still waits, and "
            + "its record repeats nothing they typed")
    void unread() {
        UUID id = held(ref);
        ApprovalService.Reply r = confirm(id, List.of(new Given(true, List.of("ORD-55121")),
                new Given(true, List.of("the usual one", "REQUESTED_BY_CUSTOMER", "lots")),
                new Given(false, List.of())));
        assertThat(r.status()).isEqualTo(422);
        assertThat(r.body()).containsEntry("error", PlanCard.LOOK_AGAIN).containsEntry("stillWaiting", true);
        List<Map<String, Object>> problems = list(r.body().get("problems"));
        assertThat(problems).extracting(p -> p.get("step") + "/" + p.get("field")).containsExactly("1/0", "1/2");
        assertThat((String) problems.get(0).get("text")).contains("the usual one");
        assertThat(row(id).status()).isEqualTo(HoldStatus.PENDING);
        assertThat(check(ref).task().plan().open()).isTrue();
        assertThat(recorded()).contains("PLAN_UNREAD").doesNotContain("the usual one").doesNotContain("ORD-55121");

        assertThat(confirm(id, FILLED).status()).as("put right, it confirms").isEqualTo(200);
    }

    @Test
    @DisplayName("Confirm without what the card asks for, or in another shape, confirms nothing; Continue and Stop aren't "
            + "answers to a plan")
    void wrongAnswers() {
        UUID id = held(ref);
        for (List<Given> bad : Arrays.asList(null, FILLED.subList(0, 2),
                List.of(new Given(true, List.of("ORD-55121")), new Given(true, List.of("PAY-90314")),
                        new Given(false, List.of())))) {
            ApprovalService.Reply r = confirm(id, bad);
            assertThat(r.status()).isEqualTo(422);
            assertThat(r.body()).containsEntry("error", PlanCard.FILL_IN).containsEntry("stillWaiting", true)
                    .doesNotContainKey("problems");
        }
        ApprovalService.Reply go = service.continueRequest(person, id.toString(), null, Instant.now());
        ApprovalService.Reply stop = service.stop(person, id.toString(), Instant.now());
        for (ApprovalService.Reply r : List.of(go, stop)) {
            assertThat(r.status()).isEqualTo(409);
            assertThat(r.body()).containsEntry("error", PlanCard.USE_PLAN);
        }
        assertThat(row(id).status()).isEqualTo(HoldStatus.PENDING);
        assertThat(check(ref).isValid()).isTrue();
    }

    @Test
    @DisplayName("one answer, for good: a second Confirm, a late Not now, an answer after the time, and another person's "
            + "answer change nothing")
    void onceAndInTime() {
        UUID id = held(ref);
        ApprovalGuard.Person other = new ApprovalGuard.Person("sub-2", IDP, TENANT, "other", Instant.now());
        assertThat(service.approve(other, id.toString(), null, List.of(), null, null, FILLED, Instant.now()).status())
                .isEqualTo(404);
        assertThat(confirm(id, FILLED).status()).isEqualTo(200);
        for (ApprovalService.Reply r : List.of(confirm(id, FILLED), service.decline(person, id.toString(),
                Instant.now()))) {
            assertThat(r.status()).isEqualTo(409);
            assertThat(r.body()).containsEntry("error", PlanCard.ALREADY_CONFIRMED);
        }
        assertThat(check(ref).task().plan().confirmed()).isTrue();

        TaskRef late = asked("turn-late");
        UUID lateCard = held(late);
        Instant after = Instant.now().plus(props.getApprovalTtl()).plusSeconds(5);
        ApprovalService.Reply r = service.approve(person, lateCard.toString(), null, List.of(), null, null, FILLED,
                after);
        assertThat(r.status()).isEqualTo(410);
        assertThat(r.body()).containsEntry("error", PlanCard.TOO_LATE);
        assertThat(check(late).task().plan().confirmed()).isFalse();
    }

    @Test
    @DisplayName("a yes whose record can't be saved doesn't count, and one whose request's answers were changed outside "
            + "the gateway confirms nothing; Not now still closes that card")
    void notCounted() {
        UUID id = held(ref);
        doThrow(new RecordNotSavedException("down", null)).when(audit).recordIntentApprovalNow(any(), any(), any(),
                any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any());
        ApprovalService.Reply r = confirm(id, FILLED);
        assertThat(r.status()).isEqualTo(503);

        setUp();
        UUID changed = held(ref);
        cards.get(changed).setAddValueEnc(null); // which plan the card asked for is gone from the table
        ApprovalService.Reply c = confirm(changed, FILLED);
        assertThat(c.status()).isIn(404, 409);
        assertThat(check(ref).task().plan().confirmed()).isFalse();
    }

    // ── Not now ─────────────────────────────────────────────────

    @Test
    @DisplayName("Not now closes the card and ends the request: every screen says it stopped, and nothing of it runs")
    void notNow() {
        UUID id = held(ref);
        ApprovalService.Reply r = service.decline(person, id.toString(), Instant.now());
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body()).containsEntry("outcome", "declined").containsEntry("message", PlanCard.NOT_NOW);
        assertThat(row(id).status()).isEqualTo(HoldStatus.REJECTED);
        assertThat(check(ref).result()).isEqualTo(TaskCheck.Result.STOPPED);
        assertThat(requests.get(ref.id()).getStatusReason()).isEqualTo(TaskStore.STOP_PERSON);
        assertThat(answerRecord()).containsEntry("kind", "PLAN").containsEntry("answer", "REJECT")
                .containsEntry("requestStopped", true);
        verify(audit).auditIntentTaskStopped(eq(TENANT), eq(ref.id()), eq(TaskStore.STOP_PERSON), any(), any(), any());
        assertThat(map(body().get("task"))).containsEntry("status", "stopped").containsEntry("nextStep", "send-again");
        assertThat(map(body().get("plan"))).containsEntry("at", "declined").containsEntry("steps", null);

        ApprovalService.Reply again = confirm(id, FILLED);
        assertThat(again.status()).isEqualTo(409);
        assertThat(again.body()).containsEntry("error", PlanCard.ALREADY_DECLINED);
        verifyNoInteractions(orchestrator);
    }

    @Test
    @DisplayName("Not now counts even when the request's stop can't be saved, and when task checks are off it doesn't "
            + "promise that nothing runs")
    void notNowElse() {
        UUID id = held(ref);
        when(requestTable.findStopFacts(any())).thenThrow(new DataAccessResourceFailureException("down"));
        ApprovalService.Reply r = service.decline(person, id.toString(), Instant.now());
        assertThat(r.status()).isEqualTo(200);
        assertThat(row(id).status()).isEqualTo(HoldStatus.REJECTED);
        assertThat(states.find(ref.id())).hasValueSatisfying(s -> assertThat(s.isStopped()).isTrue());

        setUp();
        service.setIntentModeSource(mode(IntentMode.WATCH));
        assertThat(service.decline(person, held(ref).toString(), Instant.now()).body()).containsEntry("message",
                PlanCard.NOT_NOW_CHECKS_OFF);
    }

    private static IntentModeSource mode(IntentMode mode) {
        return new IntentModeSource() {
            @Override
            public StepMode modeFor(String tenant) {
                return new StepMode(tenant, mode, 3L, StepMode.Source.STORED);
            }

            @Override
            public IntentMode strictest() {
                return mode;
            }

            @Override
            public IntentMode startingValue() {
                return mode;
            }
        };
    }

    @Test
    @DisplayName("a request the person stopped, or ended with a newer message, can't be confirmed any more: its card is "
            + "withdrawn and says why")
    void requestEnded() {
        UUID id = held(ref);
        tasks.stop(ref.id(), TaskStore.STOP_PERSON, Instant.now());
        ApprovalService.Reply r = confirm(id, FILLED);
        assertThat(r.status()).isEqualTo(409);
        assertThat(row(id).status()).isEqualTo(HoldStatus.CANCELLED);
        assertThat(PlanCard.label(row(id), Instant.now())).as("a withdrawn card says by what").isNull();

        TaskRef second = asked("turn-2");
        UUID newer = held(second);
        tasks.supersede(second.id(), Instant.now());
        assertThat(confirm(newer, FILLED).status()).isEqualTo(409);
        assertThat(row(newer).status()).isEqualTo(HoldStatus.CANCELLED);
        assertThat(check(second).task().plan().confirmed()).isFalse();
    }

    // ── The request's own box, and going on ───────────────────────────────────

    @Test
    @DisplayName("the request's box: the plan waits; once confirmed it shows what they filled in and offers to go on, "
            + "once; after the first step it only shows the plan")
    void box() {
        assertThat(body()).as("no step asked for it yet").containsEntry("plan", null);
        UUID id = held(ref);
        Map<String, Object> waiting = body();
        assertThat(map(waiting.get("plan"))).containsEntry("at", "waiting").containsEntry("title", "Handle a return")
                .containsEntry("steps", null).containsEntry("going", null);
        assertThat(map(waiting.get("task"))).containsEntry("status", "active").containsEntry("nextStep",
                "answer-waiting").containsEntry("plan", "Handle a return")
                .containsEntry("line", "Handle a return, with a plan to confirm first")
                .containsEntry("safeDefaults", null);
        assertThat(map(waiting.get("finish"))).containsEntry("available", false).containsEntry("plan", null);
        assertThat(list(waiting.get("approvals"))).singleElement().satisfies(a -> assertThat(a)
                .containsEntry("kind", "plan").containsEntry("status", "waiting").containsEntry("label",
                        "Waiting for you").containsEntry("message", "Waiting for your answer."));

        assertThat(confirm(id, List.of(FILLED.get(0), FILLED.get(1), new Given(false, List.of()))).status())
                .isEqualTo(200);
        Map<String, Object> sure = body();
        Map<String, Object> plan = map(sure.get("plan"));
        assertThat(plan).containsEntry("at", "confirmed").containsEntry("going", false);
        assertThat(list(plan.get("steps"))).extracting(s -> s.get("kept")).containsExactly(true, true, false);
        assertThat(list(list(plan.get("steps")).get(2).get("fields"))).isEmpty();
        assertThat(map(sure.get("task"))).containsEntry("nextStep", "go-on");
        assertThat(map(sure.get("task")).get("line").toString()).as("the request as confirmed").contains("PAY-90314")
                .doesNotContain("Handle a return").doesNotContain("couldn't be read");
        assertThat(map(sure.get("task"))).doesNotContainKey("plan").containsEntry("fallback", false);
        assertThat(map(sure.get("finish"))).containsEntry("available", true).containsEntry("plan", true)
                .containsEntry("note", PlanCard.GO_ON_NOTE).containsEntry("until",
                        Instant.ofEpochSecond(check(ref).task().envelope().exp()).toString());
        assertThat(map(sure.get("values"))).as("a plan's answer isn't a value they added")
                .containsEntry("added", List.of()).containsEntry("notAdded", List.of());
        assertThat(list(sure.get("approvals"))).singleElement().satisfies(a -> assertThat(a)
                .containsEntry("status", "confirmed").containsEntry("label", "Confirmed")
                .containsEntry("message", "You confirmed it. Nothing has run yet.").containsEntry("meaning", null));

        holds.wentOnWithPlan(id, Instant.now());
        Map<String, Object> going = body();
        assertThat(map(going.get("plan"))).containsEntry("at", "confirmed").containsEntry("going", true);
        assertThat(map(going.get("finish"))).containsEntry("available", false).containsEntry("note", null);
        assertThat(map(going.get("task"))).containsEntry("nextStep", null);
        assertThat(list(going.get("approvals"))).singleElement().satisfies(a -> assertThat(a)
                .as("nothing ran for the card itself").containsEntry("status", "confirmed")
                .containsEntry("message", "You confirmed it, and your request went on with it."));
    }

    @Test
    @DisplayName("a request whose plan nobody confirmed in time has ended, whatever time it had left: its box says so and "
            + "what to do, and nothing in it can be stopped or finished")
    void nobodyAnswered() {
        UUID id = held(ref);
        assertThat(map(body().get("task"))).as("while its card waits").containsEntry("status", "active")
                .containsEntry("nextStep", "answer-waiting");
        assertThat(store.expire(id, "nobody answered in time", Instant.now().plus(Duration.ofMinutes(11)))).isTrue();
        assertThat(check(ref).task().envelope().exp()).as("its own time isn't over")
                .isGreaterThan(Instant.now().getEpochSecond() + 60);
        Map<String, Object> body = body();
        assertThat(map(body.get("plan"))).containsEntry("at", "ended");
        assertThat(map(body.get("task"))).containsEntry("status", "ended").containsEntry("stopCause", "time")
                .containsEntry("nextStep", "send-again")
                .containsEntry("line", "Handle a return, with a plan to confirm first");
        assertThat(list(body.get("approvals"))).singleElement().satisfies(a -> assertThat(a)
                .containsEntry("status", "expired").containsEntry("message", "Nobody answered in time. Nothing ran."));
        assertThat(map(body.get("finish"))).containsEntry("available", false);
    }

    @Test
    @DisplayName("a request whose plan the person put off keeps the plan's name, and never says what it could still do")
    void putOff() {
        UUID id = held(ref);
        assertThat(service.decline(person, id.toString(), Instant.now()).status()).isEqualTo(200);
        assertThat(map(body().get("task"))).containsEntry("status", "stopped").containsEntry("stopCause", "person")
                .containsEntry("line", "Handle a return, with a plan to confirm first")
                .containsEntry("safeDefaults", null);
    }

    @Test
    @DisplayName("a confirmed plan can't be gone on with once its time is over or the request was stopped")
    void noLongerGoesOn() {
        UUID id = held(ref);
        assertThat(confirm(id, FILLED).status()).isEqualTo(200);
        Instant over = Instant.now().plus(Duration.ofMinutes(6));
        Map<String, Object> late = view.forTurn(person, TURN, over).body();
        assertThat(map(late.get("finish"))).containsEntry("available", false);
        assertThat(map(late.get("task"))).containsEntry("nextStep", "send-again");
        tasks.stop(ref.id(), TaskStore.STOP_PERSON, Instant.now());
        assertThat(map(body().get("finish"))).containsEntry("available", false);
    }

    // ── The admin's run report ─────────────────────────────────────────

    @Test
    @DisplayName("an admin's run report gets the plan's steps, whether each was kept, and the request as confirmed in "
            + "one line, never who a message goes to; nothing for a request no step asked a plan for")
    void forTheReport() {
        assertThat(view.planSeen(TENANT, ref.id())).isNull();
        assertThat(view.planSeen("tenant-b", ref.id())).isNull();
        assertThat(view.planSeen(null, null)).isNull();
        UUID id = held(ref);
        TaskViewService.PlanSeen waiting = view.planSeen(TENANT, ref.id());
        assertThat(waiting.card()).isEqualTo(id);
        assertThat(waiting.shown()).containsEntry("at", "waiting").containsEntry("line", null)
                .containsEntry("confirmedAt", null);
        assertThat(confirm(id, FILLED).status()).isEqualTo(200);
        Map<String, Object> shown = view.planSeen(TENANT, ref.id()).shown();
        assertThat(shown).containsEntry("at", "confirmed").containsEntry("title", "Handle a return");
        assertThat((String) shown.get("text")).startsWith("The person confirmed it.").contains("hasn't gone on");
        assertThat(list(shown.get("steps"))).containsExactly(
                Map.of("text", "Look up the order, payment or ticket", "kept", true),
                Map.of("text", "Refund the payment", "kept", true), Map.of("text", "Reply on the ticket", "kept", true));
        assertThat((String) shown.get("line")).contains("PAY-90314");
        holds.wentOnWithPlan(id, Instant.now());
        assertThat((String) view.planSeen(TENANT, ref.id()).shown().get("text")).endsWith("went on with it.");
    }
}
