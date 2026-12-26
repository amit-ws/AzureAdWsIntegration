package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.common.crypto.TestCrypto;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestContext;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.support.Steps;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCard;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldKind;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldRequest;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentReservation;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import com.ws.wsAgenticSecurityGateway.intent.model.NewHold;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskRef;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import com.ws.wsAgenticSecurityGateway.intent.model.WouldHave;
import com.ws.wsAgenticSecurityGateway.intent.setup.TestLabels;
import com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import com.ws.wsAgenticSecurityGateway.sts.model.Principal;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;

import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;

/**
 * Build order step 114: what each step of a request with a plan is told until the person confirms it. The first asks
 * for the plan, on one card for the request's life that keeps no step; every other step waits on that card, or is
 * refused once the person said no, nobody answered in time, or it was withdrawn. Watch only works out the same and
 * makes no card.
 */
class PlanStepsTest {

    private static final String TENANT = "amitdev.local";
    private static final String SUB = "person-sub";
    private static final String IDP = "http://localhost:8180/realms/ws-gateway";
    private static final String S256 = CanonicalJson.s256("the task's canonical bytes");
    private static final String DESK = "support-desk.help";
    private static final String REFUND = "billing_create_refund";

    private IntentProperties props;
    private FakeHoldStore store;
    private GatewayAuditService audit;
    private HoldService service;
    private UUID taskId;
    private TaskState state;
    private TaskEnvelope envelope;

    @BeforeEach
    void setUp() {
        props = new IntentProperties();
        store = new FakeHoldStore(props);
        TaskStateRegistry registry = new TaskStateRegistry(props);
        audit = mock(GatewayAuditService.class);
        service = new HoldService(props, store, TestHoldKeys.of(TestCrypto.crypto(), TENANT), registry,
                TestLabels.fake().catalog(), audit);
        taskId = UUID.randomUUID();
        long exp = Instant.now().getEpochSecond() + 300;
        state = registry.register(taskId, Instant.ofEpochSecond(exp));
        TaskSpec spec = TaskFixtures.spec(TaskMode.READ, true, List.of(), null, null, false, null,
                new CaptureInfo(CaptureMethod.MODEL, null, "m", "h", "p", "v")).withPlan(PlanHoldTest.PLAN);
        envelope = new TaskEnvelope(1, taskId.toString(), TENANT,
                new TaskEnvelope.Owner(SUB, IDP, "support-console", "person@example.com"), "turn", "w", spec,
                exp - 300, exp);
    }

    private Hop hop(IntentMode mode, CapabilityType type, String name, Object... kv) {
        Map<String, Object> args = new HashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            args.put((String) kv[i], kv[i + 1]);
        }
        Hop h = new Hop(type, name, args, null, RequestContext.empty());
        h.resolve("server", name);
        h.setTaskRef(new TaskRef(taskId, S256));
        h.setIntentReservation(new IntentReservation(taskId, state, null, false, Map.of(), false, false, name,
                envelope));
        return Steps.stamp(h, mode, TENANT);
    }

    private Hop desk(IntentMode mode) {
        return hop(mode, CapabilityType.SKILL, DESK, "input", "Handle this return");
    }

    private HoldRequest request(Hop hop, PolicyEvaluationResult answer, Map<String, Object> more) {
        Map<String, Object> f = new HashMap<>(Map.of(IntentFacts.ON, true, IntentFacts.TASK_VALID, true,
                IntentFacts.TASK_ID, taskId.toString(), IntentFacts.EFFECT, "HANDOVER",
                IntentFacts.PLAN_TO_CONFIRM, true));
        f.putAll(more);
        PolicyEvaluationRequest pdp = PolicyEvaluationRequest.builder().agentName("console").action("toolCall")
                .resourceName(hop.publicName()).customAttributes(f).build();
        ActChain chain = new ActChain(List.of(Principal.human(SUB, "person", IDP, true),
                Principal.agent("id-console", "console", "KEYCLOAK", true)));
        return new HoldRequest(hop, chain, TENANT, "A2A", null, "session-1", "corr-1", "console", pdp, answer, 3,
                false, null);
    }

    private HoldRequest asked(Hop hop) {
        return request(hop, PolicyEvaluationResult.requireApproval(Set.of(IntentRules.CONFIRM_PLAN), 1L), Map.of());
    }

    private StoredHold card() {
        assertThat(store.rows).hasSize(1);
        return store.rows.values().iterator().next();
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> record(AuditEventType type) {
        ArgumentCaptor<Map<String, Object>> payload = ArgumentCaptor.forClass(Map.class);
        verify(audit, atLeastOnce()).auditIntentHold(eq(type), any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), payload.capture(), any(), any(), any(), any());
        return payload.getValue();
    }

    @Test
    @DisplayName("the first step asks for the plan: one card that keeps no step, asked by its own rule, waiting as long "
            + "as any card; its record names no value and no step of the plan")
    void asksOnce() {
        HoldOutcome o = service.hold(asked(desk(IntentMode.ON)));

        assertThat(o.result()).isEqualTo(HoldOutcome.Result.PLAN_ASKED);
        assertThat(o.waiting()).isTrue();
        assertThat(o.detail()).contains("until the person confirms its plan").contains(o.holdId().toString())
                .contains("Do not retry").doesNotContain("Handle").doesNotContain("Refund");
        NewHold made = store.created.get(0);
        assertThat(made.kind()).isEqualTo(HoldKind.PLAN);
        assertThat(made.card()).isEqualTo(HoldCard.PLAN);
        assertThat(made.asks()).containsExactly("PLAN");
        assertThat(made.askedBy()).containsExactly(IntentRules.CONFIRM_PLAN);
        assertThat(made.hasCall()).isFalse();
        assertThat(made.argsJson()).isNull();
        assertThat(made.pdpRequestJson()).isNull();
        assertThat(made.addKey()).isEqualTo(store.planKey(taskId));
        assertThat(made.addValueJson()).as("which plan it asks for").isEqualTo(HoldStore.planMark(PlanHoldTest.PLAN));
        assertThat(card().expiresAt()).isAfter(Instant.now().plus(props.getApprovalTtl()).minusSeconds(5));
        assertThat(record(AuditEventType.INTENT_HOLD_CREATED).toString()).contains("PLAN").doesNotContain("ORD-")
                .doesNotContain("Handle a return");
    }

    @Test
    @DisplayName("every other step waits on the same card, whatever it is: another agent's, a tool call, a prompt, one "
            + "too large to keep, one on the agent's own sign-in, and one no card could ever keep")
    void othersWait() {
        UUID id = service.hold(asked(desk(IntentMode.ON))).holdId();
        List<Hop> steps = List.of(desk(IntentMode.ON),
                hop(IntentMode.ON, CapabilityType.TOOL, REFUND, "payment_id", "PAY-90314", "amount", 42.5),
                hop(IntentMode.ON, CapabilityType.PROMPT, "brief", "about", "x"),
                hop(IntentMode.ON, CapabilityType.TOOL, REFUND, "note", "x".repeat(200_000)),
                hop(IntentMode.ON, CapabilityType.RESOURCE_TEMPLATE, "brief", "about", "x"));
        for (Hop h : steps) {
            HoldOutcome o = service.hold(asked(h));
            assertThat(o.result()).as(h.publicName()).isEqualTo(HoldOutcome.Result.PLAN_WAITING);
            assertThat(o.holdId()).isEqualTo(id);
            assertThat(o.waiting()).isTrue();
        }
        HoldRequest q = asked(desk(IntentMode.ON));
        HoldOutcome own = service.hold(new HoldRequest(q.hop(), q.chain(), TENANT, "A2A", null, "s", "c", "console",
                q.pdpRequest(), q.pdpResult(), 4, true, null));
        assertThat(own.result()).isEqualTo(HoldOutcome.Result.PLAN_WAITING);
        assertThat(store.created).as("one card for the request, for good").hasSize(1);
    }

    @Test
    @DisplayName("a step a policy allowed waits too: nothing of a request runs before its plan is confirmed")
    void allowedWaits() {
        HoldRequest q = request(desk(IntentMode.ON), PolicyEvaluationResult.allow(Set.of("permit"), 1L), Map.of());
        Optional<HoldOutcome> first = service.priorHold(q);
        assertThat(first).hasValueSatisfying(o -> assertThat(o.result()).isEqualTo(HoldOutcome.Result.PLAN_ASKED));
        assertThat(service.priorHold(q)).hasValueSatisfying(o -> assertThat(o.result())
                .isEqualTo(HoldOutcome.Result.PLAN_WAITING));
        // Confirmed: a step checked against the confirmed request runs as any other.
        store.set(card().id(), HoldStatus.APPROVED, null);
        store.planAnswers.put(card().id(), PlanHoldTest.ANSWER);
        assertThat(service.priorHold(request(desk(IntentMode.ON), PolicyEvaluationResult.allow(Set.of("permit"), 1L),
                Map.of(IntentFacts.PLAN_TO_CONFIRM, false)))).isEmpty();
    }

    @Test
    @DisplayName("once the person said no, or nobody answered in time, or the card was withdrawn, every later step is "
            + "refused and says why; nothing asks again")
    void ended() {
        UUID id = service.hold(asked(desk(IntentMode.ON))).holdId();
        store.set(id, HoldStatus.REJECTED, null);
        HoldOutcome no = service.hold(asked(desk(IntentMode.ON)));
        assertThat(no.result()).isEqualTo(HoldOutcome.Result.PLAN_DECLINED);
        assertThat(no.waiting()).isFalse();
        assertThat(no.detail()).contains("chose not to go ahead").contains(id.toString());

        store.set(id, HoldStatus.EXPIRED, null);
        HoldOutcome late = service.hold(asked(desk(IntentMode.ON)));
        assertThat(late.result()).isEqualTo(HoldOutcome.Result.PLAN_EXPIRED);
        assertThat(late.detail()).contains("wasn't confirmed in time");
        assertThat(record(AuditEventType.INTENT_HOLD_REFUSED)).containsEntry("kind", "PLAN");

        store.close(id, HoldStatus.CANCELLED, StoredHold.WITHDRAWN_INTENT_OFF);
        HoldOutcome off = service.hold(asked(desk(IntentMode.ON)));
        assertThat(off.result()).isEqualTo(HoldOutcome.Result.CANCELLED);
        assertThat(off.waiting()).isFalse();
        assertThat(store.created).hasSize(1);
    }

    @Test
    @DisplayName("an administrator who withdraws the plan is told it was the request's plan; its later steps are refused "
            + "and say an administrator withdrew it")
    void withdrawnByAnAdmin() {
        UUID id = service.hold(asked(desk(IntentMode.ON))).holdId();
        assertThat(service.withdrawForAdmin(TENANT, id, "admin.one", "Wrong account", Instant.now()))
                .isEqualTo(HoldService.AdminWithdrawal.WITHDRAWN_PLAN);
        assertThat(card().status()).isEqualTo(HoldStatus.CANCELLED);
        assertThat(record(AuditEventType.INTENT_HOLD_WITHDRAWN)).containsEntry("kind", "PLAN")
                .containsEntry("by", "admin.one").containsEntry("reason", "Wrong account");
        HoldOutcome after = service.hold(asked(desk(IntentMode.ON)));
        assertThat(after.result()).isEqualTo(HoldOutcome.Result.CANCELLED);
        assertThat(after.waiting()).isFalse();
        assertThat(after.detail()).contains("administrator");
        assertThat(service.withdrawForAdmin(TENANT, id, "admin.one", "Again", Instant.now()))
                .isEqualTo(HoldService.AdminWithdrawal.NOT_WAITING);
    }

    @Test
    @DisplayName("a card past its time that nobody swept yet ends when a step finds it, with its own record")
    void lateCardEnds() {
        UUID id = service.hold(asked(desk(IntentMode.ON))).holdId();
        store.set(id, HoldStatus.PENDING, Instant.now().minusSeconds(1));
        assertThat(service.hold(asked(desk(IntentMode.ON))).result()).isEqualTo(HoldOutcome.Result.PLAN_EXPIRED);
        assertThat(card().status()).isEqualTo(HoldStatus.EXPIRED);
        assertThat(record(AuditEventType.INTENT_HOLD_EXPIRED)).containsEntry("kind", "PLAN");
    }

    @Test
    @DisplayName("a step checked just before the person confirmed is told to try again; one whose request's plan record "
            + "was changed is refused")
    void confirmedMeanwhileAndChanged() {
        UUID id = service.hold(asked(desk(IntentMode.ON))).holdId();
        store.set(id, HoldStatus.APPROVED, null);
        store.planAnswers.put(id, PlanHoldTest.ANSWER);
        HoldOutcome again = service.hold(asked(desk(IntentMode.ON)));
        assertThat(again.result()).isEqualTo(HoldOutcome.Result.PLAN_RETRY);
        assertThat(again.waiting()).isFalse();
        assertThat(again.detail()).contains("can be tried again now");

        store.edited.add(id);
        HoldOutcome changed = service.hold(asked(desk(IntentMode.ON)));
        assertThat(changed.result()).isEqualTo(HoldOutcome.Result.PLAN_RECORD_CHANGED);
        assertThat(changed.detail()).contains("couldn't be verified");
        assertThat(store.created).hasSize(1);
    }

    @Test
    @DisplayName("a stopped request, and one a newer message replaced, ask for nothing; a store that can't answer "
            + "refuses the step")
    void noCard() {
        state.markStopped(TaskStore.STOP_PERSON);
        assertThat(service.hold(asked(desk(IntentMode.ON))).result()).isEqualTo(HoldOutcome.Result.CANCELLED);
        setUp();
        state.markSuperseded();
        assertThat(service.hold(asked(desk(IntentMode.ON))).result()).isEqualTo(HoldOutcome.Result.CANCELLED);
        setUp();
        store.failFind = new IllegalStateException("db down");
        HoldOutcome o = service.hold(asked(desk(IntentMode.ON)));
        assertThat(o.waiting()).isFalse();
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.NOT_HELD);
        assertThat(store.created).isEmpty();
    }

    @Test
    @DisplayName("a step an intent check would refuse anyway is refused, with no plan card")
    void blockedFirst() {
        HoldOutcome o = service.hold(request(desk(IntentMode.ON),
                PolicyEvaluationResult.requireApproval(Set.of(IntentRules.CONFIRM_PLAN), 1L),
                Map.of(IntentFacts.WORDS_WRONG_PLACE, true)));
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.DENY_FACT);
        assertThat(store.created).isEmpty();
    }

    @Test
    @DisplayName("going on is noted once, by the first step after the person confirmed; a failure never stops a step")
    void wentOn() {
        UUID id = service.hold(asked(desk(IntentMode.ON))).holdId();
        service.wentOnWithPlan(id, Instant.now());
        assertThat(card().status()).as("not confirmed yet").isEqualTo(HoldStatus.PENDING);
        store.set(id, HoldStatus.APPROVED, null);
        service.wentOnWithPlan(id, Instant.now());
        assertThat(card().status()).isEqualTo(HoldStatus.DONE);
        store.failChange = new IllegalStateException("db down");
        service.wentOnWithPlan(id, Instant.now());
        service.wentOnWithPlan(null, Instant.now());
    }

    @Test
    @DisplayName("Watch only: the first step would have asked for the plan and later ones would have waited on it, with "
            + "no card made and nothing recorded as held")
    void watchOnly() {
        Hop first = desk(IntentMode.WATCH);
        WouldHave.Projection p = service.project(asked(first));
        assertThat(p.result()).isEqualTo(HoldOutcome.Result.PLAN_ASKED);
        assertThat(p.card()).isEqualTo(HoldCard.PLAN);
        service.noteWatchAsked(first, new WouldHave("REQUIRE_APPROVAL", IntentRules.CONFIRM_PLAN, null, 0,
                "PLAN_ASKED", "PLAN"));
        assertThat(service.project(asked(desk(IntentMode.WATCH))).result())
                .isEqualTo(HoldOutcome.Result.PLAN_WAITING);
        assertThat(service.projectPrior(request(desk(IntentMode.WATCH),
                PolicyEvaluationResult.allow(Set.of("permit"), 1L), Map.of())))
                .hasValueSatisfying(x -> assertThat(x.result()).isEqualTo(HoldOutcome.Result.PLAN_WAITING));
        assertThat(state.watchAsked()).as("a plan is no value to add").isEmpty();
        assertThat(store.created).isEmpty();
        verifyNoInteractions(audit);

        // On, for the same request: its own card, asked now.
        assertThat(service.hold(asked(desk(IntentMode.ON))).result()).isEqualTo(HoldOutcome.Result.PLAN_ASKED);
        assertThat(state.watchPlanAsked()).isTrue();
    }

    @Test
    @DisplayName("Watch only gives On's answer for every state the request's plan card can be in")
    void watchMatchesOn() {
        UUID id = service.hold(asked(desk(IntentMode.ON))).holdId();
        record Case(HoldStatus status, Duration expires, HoldOutcome.Result expected) {
        }
        for (Case c : List.of(new Case(HoldStatus.PENDING, Duration.ofMinutes(5), HoldOutcome.Result.PLAN_WAITING),
                new Case(HoldStatus.REJECTED, Duration.ofMinutes(5), HoldOutcome.Result.PLAN_DECLINED),
                new Case(HoldStatus.EXPIRED, Duration.ofMinutes(-5), HoldOutcome.Result.PLAN_EXPIRED))) {
            store.set(id, c.status(), Instant.now().plus(c.expires()));
            assertThat(service.project(asked(desk(IntentMode.WATCH))).result()).as("%s", c).isEqualTo(c.expected());
            assertThat(service.hold(asked(desk(IntentMode.ON))).result()).as("%s", c).isEqualTo(c.expected());
        }
        store.edited.add(id);
        assertThat(service.project(asked(desk(IntentMode.WATCH))).result())
                .isEqualTo(HoldOutcome.Result.PLAN_RECORD_CHANGED);
    }
}
