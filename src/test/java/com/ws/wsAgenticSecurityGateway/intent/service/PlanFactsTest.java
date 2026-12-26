package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.capture.PlanReader;
import com.ws.wsAgenticSecurityGateway.intent.contract.IntentFactContract;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueKinds;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.sts.model.ApprovalClaim;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRiskTier;
import com.ws.wsAgenticSecurityGateway.intent.model.PlanState;
import com.ws.wsAgenticSecurityGateway.intent.model.PlanState.At;
import com.ws.wsAgenticSecurityGateway.intent.model.PreviewFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.SealOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredTask;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskRef;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.model.WordsOutcome;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelPreviews;
import com.ws.wsAgenticSecurityGateway.intent.setup.TestLabels;
import com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures;
import com.ws.wsAgenticSecurityGateway.intent.wording.ReasonCode;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestContext;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import com.ws.wsAgenticSecurityGateway.sts.model.Principal;
import com.ws.wsAgenticSecurityGateway.sts.service.StsService;
import com.ws.wsAgenticSecurityGateway.support.Steps;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeSet;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Build order step 114: what each step of a request with a plan is checked as. Until the person confirms the plan, the
 * one thing that holds about a step is that the plan waits: nothing else is worked out, counted or reserved. Once they
 * have, the step is checked against the request as confirmed, and the request is noted as going on with it.
 */
class PlanFactsTest {

    private static final String TENANT = "amitdev.local";
    private static final String SUB = "person-sub";
    private static final String IDP = "http://localhost:8180/realms/ws-gateway";
    private static final String S256 = CanonicalJson.s256("the task's canonical bytes");
    private static final String LOOK_UP = "orders_get_order";
    private static final String REFUND = "billing_create_refund";
    private static final String DESK = "support-desk.help";
    private static final String LOOK_UP_SCHEMA = "{\"properties\":{\"order_id\":{\"type\":\"string\"}}}";
    private static final String REFUND_SCHEMA = "{\"properties\":{\"payment_id\":{},\"reason\":{},\"amount\":{}}}";

    private IntentProperties props;
    private TaskStore store;
    private TaskStateRegistry registry;
    private IntentFactsService service;
    private HoldService holds;
    private UUID taskId;
    private UUID card;
    private long exp;

    @BeforeEach
    void setUp() {
        props = new IntentProperties();
        store = mock(TaskStore.class);
        registry = new TaskStateRegistry(props);
        TestLabels.Fake fake = TestLabels.fake();
        fake.put(new ToolLabel(CapabilityType.TOOL, LOOK_UP, ToolEffect.READ, "order_id", false, null, null, null, true,
                "n"));
        fake.put(new ToolLabel(CapabilityType.TOOL, REFUND, ToolEffect.WRITE, "payment_id", false, "reason", "amount",
                null, false, "n"));
        fake.put(new ToolLabel(CapabilityType.SKILL, DESK, ToolEffect.HANDOVER, null, false, null, null, null, false,
                "n"));
        service = new IntentFactsService(props, store, registry, fake.catalog());
        service.setKinds(ValueKinds.always(TestKinds.support()));
        holds = mock(HoldService.class);
        service.setHoldService(holds);
        taskId = UUID.randomUUID();
        card = UUID.randomUUID();
        exp = Instant.now().getEpochSecond() + 300;
    }

    /** The request as it reads back: its plan standing like this, and once confirmed what they filled in. */
    private void stands(PlanState plan, TaskSpec spec) {
        TaskEnvelope env = new TaskEnvelope(1, taskId.toString(), TENANT, new TaskEnvelope.Owner(SUB, IDP,
                "support-console", "person@example.com"), "turn-1", "w", spec, exp - 300, exp);
        TaskCheck check = new TaskCheck(TaskCheck.Result.VALID, new StoredTask(taskId, env, "ACTIVE", "trace", null,
                false, plan));
        when(store.check(eq(taskId), eq(S256), any(), any(), any(), any(), anyBoolean())).thenReturn(check);
        when(store.check(eq(taskId), eq(S256), any(), any(), any(), any(), any(TaskStore.Use.class), any()))
                .thenReturn(check);
        registry.register(taskId, Instant.ofEpochSecond(exp));
    }

    private static TaskSpec waiting() {
        return TaskFixtures.fallback("unsure").withPlan(PlanHoldTest.PLAN);
    }

    private PlanState at(At at) {
        return new PlanState(at, card, Instant.now().plusSeconds(600), null, false);
    }

    private Hop hop(IntentMode mode, CapabilityType type, String name, Object... kv) {
        Map<String, Object> args = new HashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            args.put((String) kv[i], kv[i + 1]);
        }
        Hop h = new Hop(type, name, args, null, RequestContext.empty());
        h.setTaskRef(new TaskRef(taskId, S256));
        h.setWordsOutcome(WordsOutcome.of(WordsOutcome.Outcome.NONE, null));
        h.setSealOutcome(new SealOutcome(SealOutcome.Outcome.CARRIED, null, taskId));
        return Steps.stamp(h, mode, TENANT);
    }

    private Map<String, Object> facts(Hop hop, String schema) {
        return facts(hop, schema, false);
    }

    private Map<String, Object> facts(Hop hop, String schema, boolean approvedRun) {
        PolicyEvaluationRequest request = PolicyEvaluationRequest.builder().build();
        ActChain chain = new ActChain(List.of(Principal.human(SUB, "person", IDP, true),
                Principal.agent("id-support-desk", "support-desk", "KEYCLOAK", true)));
        if (approvedRun) {
            service.applyForApprovedRun(hop, chain, TENANT, request, schema);
        } else {
            service.apply(hop, chain, TENANT, request, schema);
        }
        assertThat(IntentFactContract.conformance(request.getCustomAttributes(), IntentFactContract.newest()))
                .as("the facts follow the contract").isEmpty();
        return request.getCustomAttributes();
    }

    private TaskState state() {
        return registry.get(taskId, Instant.ofEpochSecond(exp));
    }

    /** The facts that hold of a step, by name. */
    private static TreeSet<String> holding(Map<String, Object> facts) {
        TreeSet<String> out = new TreeSet<>();
        facts.forEach((k, v) -> {
            if (Boolean.TRUE.equals(v)) {
                out.add(k);
            }
        });
        return out;
    }

    // ── Before the person confirms ───────────────────────────────────────

    @Test
    @DisplayName("until the plan is confirmed one thing holds of any step, whatever it does: its plan waits; nothing is "
            + "counted, reserved or read from it, and its reason says so")
    void waits() {
        for (At at : List.of(At.NOT_ASKED, At.WAITING, At.DECLINED, At.ENDED, At.CHANGED)) {
            setUp();
            stands(at == At.NOT_ASKED ? PlanState.NOT_ASKED : at(at), waiting());
            List<Hop> steps = List.of(hop(IntentMode.ON, CapabilityType.SKILL, DESK, "input", "Handle this return"),
                    hop(IntentMode.ON, CapabilityType.TOOL, LOOK_UP, "order_id", "ORD-55121"),
                    hop(IntentMode.ON, CapabilityType.TOOL, REFUND, "payment_id", "PAY-90314", "amount", 9_999),
                    hop(IntentMode.ON, CapabilityType.TOOL, "a_tool_nobody_reviewed", "x", "y"),
                    hop(IntentMode.ON, CapabilityType.PROMPT, "a-prompt", "x", "y"));
            for (Hop h : steps) {
                Map<String, Object> f = facts(h, null);
                String as = at + " " + h.publicName();
                assertThat(f).as(as).containsEntry(IntentFacts.PLAN_TO_CONFIRM, true)
                        .containsEntry(IntentFacts.TASK_VALID, true)
                        .containsEntry(IntentFacts.REASON_CODE, ReasonCode.PLAN_TO_CONFIRM.name())
                        .containsEntry(IntentFacts.REASON, ReasonCode.PLAN_TO_CONFIRM.text())
                        .containsEntry(IntentFacts.STEPS_USED, 0L).containsEntry(IntentFacts.LOOP_COUNT, 0L);
                assertThat(holding(f)).as(as).contains(IntentFacts.ON, IntentFacts.TASK_VALID,
                        IntentFacts.PLAN_TO_CONFIRM).doesNotContain(IntentFacts.OFF_TASK,
                        IntentFacts.CHANGE_NOT_CONFIRMED, IntentFacts.UNLABELLED, IntentFacts.HANDOVER_ASK,
                        IntentFacts.ADD_OFFERED, IntentFacts.OVER_LIMIT, IntentFacts.NEW_RECIPIENT);
                assertThat(h.intentReservation()).as(as).isNotNull();
                assertThat(h.intentReservation().loopKey()).as(as).isNull();
                service.finish(h);
            }
            assertThat(state().stepsUsed()).as(String.valueOf(at)).isZero();
            verify(holds, never()).answersFor(any(), any(), anyBoolean());
            verify(holds, never()).wentOnWithPlan(any(), any());
        }
    }

    @Test
    @DisplayName("words where the person's message can't come from are still refused, with that reason, not the plan's")
    void wrongPlace() {
        stands(PlanState.NOT_ASKED, waiting());
        Hop h = hop(IntentMode.ON, CapabilityType.SKILL, DESK, "input", "x");
        h.setWordsOutcome(WordsOutcome.of(WordsOutcome.Outcome.WRONG_PLACE, null));
        Map<String, Object> f = facts(h, null);
        assertThat(f).containsEntry(IntentFacts.WORDS_WRONG_PLACE, true).containsEntry(IntentFacts.PLAN_TO_CONFIRM, true);
        assertThat(f.get(IntentFacts.REASON_CODE)).isNotEqualTo(ReasonCode.PLAN_TO_CONFIRM.name());
    }

    @Test
    @DisplayName("a run the person approved, and a step such a run caused, are refused when the plan no longer stands "
            + "confirmed: its record was changed since")
    void approvedRunNeedsThePlan() {
        stands(at(At.CHANGED), waiting());
        Hop run = hop(IntentMode.ON, CapabilityType.TOOL, REFUND, "payment_id", "PAY-90314", "reason", "DUPLICATE",
                "amount", 5);
        assertThat(facts(run, REFUND_SCHEMA, true)).containsEntry(IntentFacts.TASK_VALID, false)
                .containsEntry(IntentFacts.TASK_STATUS, TaskCheck.Result.EDITED.name())
                .containsEntry(IntentFacts.REASON_CODE, ReasonCode.PLAN_CHANGED.name());
        assertThat(state().stepsUsed()).isZero();
    }

    @Test
    @DisplayName("in Watch only the step still goes ahead, so outside content it brings in is noted; the request itself "
            + "isn't noted as going on")
    void watchOnly() {
        stands(PlanState.NOT_ASKED, waiting());
        Hop read = hop(IntentMode.WATCH, CapabilityType.TOOL, LOOK_UP, "order_id", "ORD-55121");
        assertThat(facts(read, LOOK_UP_SCHEMA)).containsEntry(IntentFacts.PLAN_TO_CONFIRM, true);
        read.markDispatched();
        read.markResultOk(true);
        service.finish(read);
        assertThat(state().outsideContentRead()).isTrue();
        assertThat(state().stepsUsed()).as("no step of the request is counted for it").isZero();
    }

    @Test
    @DisplayName("a label in preview is worked out as waiting on the plan too")
    void preview() {
        stands(PlanState.NOT_ASKED, waiting());
        LabelPreviews previews = mock(LabelPreviews.class);
        UUID preview = UUID.randomUUID();
        when(previews.forHop(any(), eq(TENANT))).thenReturn(Optional.of(new LabelPreviews.Applied(preview,
                new ToolLabel(CapabilityType.TOOL, "new_tool", ToolEffect.READ, "id", false, null, null, null, false,
                        null), LabelRiskTier.NONE, "MCP", "orders", "k")));
        service.setLabelPreviews(previews);
        Hop h = hop(IntentMode.ON, CapabilityType.TOOL, "new_tool", "id", "ORD-55121");
        facts(h, "{\"properties\":{\"id\":{}}}");
        PreviewFacts p = h.takePreviewFacts();
        assertThat(p.previewId()).isEqualTo(preview);
        assertThat(p.failed()).isFalse();
        assertThat(p.facts()).containsEntry(IntentFacts.PLAN_TO_CONFIRM, true)
                .containsEntry(IntentFacts.EFFECT, "READ").containsEntry(IntentFacts.OFF_TASK, false);
        assertThat(IntentFactContract.conformance(p.facts(), IntentFactContract.newest())).isEmpty();
    }

    @Test
    @DisplayName("the request's live state is kept as long as its plan's card may wait and what it leads to may run, "
            + "past the time the request itself was made for")
    void kept() {
        TaskState s = registry.register(taskId, Instant.ofEpochSecond(exp));
        exp += 400; // the card may wait longer than the request was made for, so the request reads back as lasting
        stands(at(At.WAITING), waiting());
        facts(hop(IntentMode.ON, CapabilityType.TOOL, LOOK_UP, "order_id", "ORD-55121"), LOOK_UP_SCHEMA);
        Instant until = Instant.ofEpochSecond(exp).plus(props.getApprovalTtl()).plusSeconds(StsService.TOKEN_SECONDS);
        registry.evictExpired(until.minusSeconds(2));
        assertThat(registry.find(taskId)).containsSame(s);
        registry.evictExpired(until.plusSeconds(2));
        assertThat(registry.find(taskId)).isEmpty();
    }

    // ── Once the person has confirmed ───────────────────────────────────────

    private PlanState confirmed(boolean going) {
        return new PlanState(At.CONFIRMED, card, Instant.now().plusSeconds(300), PlanHoldTest.ANSWER, going);
    }

    /** The request as confirmed: look up ORD-55121, refund PAY-90314 for up to 42.50 dollars, nothing sent. */
    private static TaskSpec applied() {
        return PlanReader.confirmed(new TaskEnvelope(1, "id", TENANT, new TaskEnvelope.Owner(SUB, IDP,
                "support-console", null), "turn-1", "w", waiting(), 0, 1), PlanHoldTest.ANSWER).task();
    }

    @Test
    @DisplayName("once confirmed, a step is checked against the request as confirmed: a look-up it names runs, the "
            + "refund asks for its own card, and a payment it doesn't name isn't part of it")
    void checkedAsConfirmed() {
        stands(confirmed(false), applied());
        Map<String, Object> read = facts(hop(IntentMode.ON, CapabilityType.TOOL, LOOK_UP, "order_id", "ORD-55121"),
                LOOK_UP_SCHEMA);
        assertThat(read).containsEntry(IntentFacts.PLAN_TO_CONFIRM, false).containsEntry(IntentFacts.OFF_TASK, false)
                .containsEntry(IntentFacts.ADD_OFFERED, false).containsEntry(IntentFacts.STEPS_USED, 1L);
        Map<String, Object> refund = facts(hop(IntentMode.ON, CapabilityType.TOOL, REFUND, "payment_id", "PAY-90314",
                "reason", "REQUESTED_BY_CUSTOMER", "amount", 42.5), REFUND_SCHEMA);
        assertThat(refund).containsEntry(IntentFacts.PLAN_TO_CONFIRM, false)
                .containsEntry(IntentFacts.CHANGE_NOT_CONFIRMED, true).containsEntry(IntentFacts.OFF_TASK, false);
        assertThat(facts(hop(IntentMode.ON, CapabilityType.TOOL, REFUND, "payment_id", "PAY-90312", "reason",
                "REQUESTED_BY_CUSTOMER", "amount", 42.5), REFUND_SCHEMA)).containsEntry(IntentFacts.OFF_TASK, true);
        assertThat(state().stepsUsed()).as("counted like any request's steps").isEqualTo(3);
    }

    @Test
    @DisplayName("the first ordinary step after the person confirmed notes that the request goes on; a later one, a run "
            + "they approved and a step in Watch only don't")
    void goesOnOnce() {
        stands(confirmed(false), applied());
        facts(hop(IntentMode.WATCH, CapabilityType.TOOL, LOOK_UP, "order_id", "ORD-55121"), LOOK_UP_SCHEMA);
        facts(hop(IntentMode.ON, CapabilityType.TOOL, REFUND, "payment_id", "PAY-90314", "reason",
                "REQUESTED_BY_CUSTOMER", "amount", 5), REFUND_SCHEMA, true);
        verify(holds, never()).wentOnWithPlan(any(), any());
        facts(hop(IntentMode.ON, CapabilityType.TOOL, LOOK_UP, "order_id", "ORD-55121"), LOOK_UP_SCHEMA);
        verify(holds).wentOnWithPlan(eq(card), any());

        setUp();
        stands(confirmed(true), applied());
        facts(hop(IntentMode.ON, CapabilityType.TOOL, LOOK_UP, "order_id", "ORD-55121"), LOOK_UP_SCHEMA);
        verify(holds, never()).wentOnWithPlan(any(), any());
    }

    @Test
    @DisplayName("a policy's test run of a message that needs a plan is told what On would tell its first step")
    void testRun() {
        TaskEnvelope env = new TaskEnvelope(1, taskId.toString(), TENANT, new TaskEnvelope.Owner(SUB, IDP,
                "support-console", null), "sample", "w", waiting(), exp - 300, exp);
        Hop h = hop(IntentMode.ON, CapabilityType.TOOL, LOOK_UP, "order_id", "ORD-55121");
        Map<String, Object> f = service.sampleFacts(h, new ActChain(List.of(Principal.human(SUB, "person", IDP, true),
                Principal.agent("id-support-desk", "support-desk", "KEYCLOAK", true))), TENANT, env, LOOK_UP_SCHEMA);
        assertThat(f).containsEntry(IntentFacts.PLAN_TO_CONFIRM, true).containsEntry(IntentFacts.OFF_TASK, false);
        assertThat(registry.find(taskId)).as("a test run keeps no state").isEmpty();
        stands(PlanState.NOT_ASKED, waiting());
        assertThat(f).isEqualTo(facts(hop(IntentMode.ON, CapabilityType.TOOL, LOOK_UP, "order_id", "ORD-55121"),
                LOOK_UP_SCHEMA));
    }

    @Test
    @DisplayName("a step an approved run caused is refused too when the plan no longer stands")
    void causedStepNeedsThePlan() {
        stands(at(At.CHANGED), waiting());
        Hop h = hop(IntentMode.ON, CapabilityType.TOOL, LOOK_UP, "order_id", "ORD-55121");
        h.setCarriedApproval(new ApprovalClaim.Value(UUID.randomUUID(), S256, Instant.now().getEpochSecond() + 60));
        when(holds.approvedCard(any(), eq(taskId), eq(TENANT))).thenReturn(Optional.empty());
        assertThat(facts(h, LOOK_UP_SCHEMA)).containsEntry(IntentFacts.TASK_VALID, false);
    }
}
