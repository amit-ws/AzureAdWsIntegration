package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.common.crypto.TestCrypto;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.entity.IntentHoldEntity;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCard;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldKind;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.Money;
import com.ws.wsAgenticSecurityGateway.intent.model.NewHold;
import com.ws.wsAgenticSecurityGateway.intent.model.PlanAnswer;
import com.ws.wsAgenticSecurityGateway.intent.model.PlanState;
import com.ws.wsAgenticSecurityGateway.intent.model.PlanState.At;
import com.ws.wsAgenticSecurityGateway.intent.model.RequestPlan;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.function.Consumer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Build order step 114: a request's plan card and the person's answer to it, as stored. The request has one plan card
 * for good; what they filled in is kept encrypted, sealed with their yes and kept in the request's chain of answers;
 * and a plan whose card, answer or place in that chain was changed outside the gateway confirms nothing.
 */
class PlanHoldTest {

    private static final Instant NOW = Instant.parse("2026-12-27T10:00:00Z");
    private static final String TASK_S256 = CanonicalJson.s256("the task's canonical bytes");

    private final Map<UUID, IntentHoldEntity> rows = new LinkedHashMap<>();
    private final UUID taskId = UUID.randomUUID();
    private SecretCryptoService crypto;
    private HoldKeys keys;
    private HoldStore store;

    @BeforeEach
    void setUp() {
        crypto = TestCrypto.crypto();
        keys = TestHoldKeys.of(crypto, "tenant-a");
        store = new HoldStore(InMemoryHoldRepository.over(rows), crypto, keys, new IntentProperties(),
                TestHoldKeys.chains(rows, crypto, keys));
    }

    static final RequestPlan PLAN = plan("Handle a return");

    static RequestPlan plan(String title) {
        return new RequestPlan("return", title, List.of(
                new RequestPlan.Step(RequestPlan.READ, "records", "Look up the order", false, List.of(
                        new RequestPlan.Field("target", "record", true, 10, "Records", null, null, List.of()))),
                new RequestPlan.Step(RequestPlan.CHANGE, "refund", "Refund the payment", false, List.of(
                        new RequestPlan.Field("target", "record", true, 1, "Payment", "payment", null, List.of()),
                        new RequestPlan.Field("amount", "amount", false, 1, "Up to", null, null, List.of()))),
                new RequestPlan.Step(RequestPlan.SEND, "reply", "Reply on the ticket", true, List.of(
                        new RequestPlan.Field("target", "record", true, 1, "Ticket", "ticket", null, List.of())))));
    }

    static final PlanAnswer ANSWER = new PlanAnswer(PlanAnswer.FORMAT, List.of(
            new PlanAnswer.Step(true, List.of(new PlanAnswer.Field(List.of("ORD-55121"), null))),
            new PlanAnswer.Step(true, List.of(new PlanAnswer.Field(List.of("PAY-90314"), null),
                    new PlanAnswer.Field(List.of("USD 42.50"), new Money("USD", 4_250L, Money.Op.LE, 0, 0)))),
            PlanAnswer.Step.LEFT_OUT), NOW.getEpochSecond(), NOW.getEpochSecond() + 300);

    /** The card of a request's plan, as a step that found the plan unconfirmed asks for it. */
    static NewHold hold(HoldStore store, String tenant, UUID task, String s256, RequestPlan plan) {
        return new NewHold(tenant, task, s256, "sub-1", "https://idp.example/realms/r", HoldKind.PLAN, HoldCard.PLAN,
                List.of("PLAN"), List.of("intent-confirm-plan"), "SKILL", "desk.help", null, null, "A2A", "desk", null,
                null, false, null, null, null, new HoldEnvelope.Flags(false, null, false, false, false, "READ"), null,
                null, "the plan isn't confirmed yet", "corr-1", null, store.planKey(task), HoldStore.planMark(plan),
                List.of());
    }

    private UUID asked() {
        return store.create(hold(store, "tenant-a", taskId, TASK_S256, PLAN), NOW).hold().id();
    }

    private HoldCheck verified(UUID id) {
        HoldCheck c = store.verify(id);
        assertThat(c.result()).isEqualTo(HoldCheck.Result.VALID);
        return c;
    }

    private UUID confirmed() {
        UUID id = asked();
        assertThat(store.confirmPlan(verified(id), ANSWER, "confirmed by the person", NOW)).isTrue();
        return id;
    }

    private PlanState state() {
        return store.planState(taskId, PLAN, NOW);
    }

    @Test
    @DisplayName("Not asked, waiting, confirmed with exactly what they filled in, then going on, once")
    void confirmedOnce() {
        assertThat(state()).isEqualTo(PlanState.NOT_ASKED);
        UUID id = asked();
        PlanState waiting = state();
        assertThat(waiting.at()).isEqualTo(At.WAITING);
        assertThat(waiting.cardId()).isEqualTo(id);
        assertThat(waiting.expiresAt()).isEqualTo(NOW.plus(Duration.ofMinutes(10)));
        assertThat(waiting.answer()).isNull();

        HoldCheck card = verified(id);
        assertThat(card.hold().kind()).isEqualTo(HoldKind.PLAN);
        assertThat(card.hold().card()).isEqualTo(HoldCard.PLAN);
        assertThat(store.confirmPlan(card, ANSWER, "confirmed by the person", NOW)).isTrue();
        PlanState sure = state();
        assertThat(sure.at()).isEqualTo(At.CONFIRMED);
        assertThat(sure.answer()).isEqualTo(ANSWER);
        assertThat(sure.going()).isFalse();
        assertThat(store.confirmPlan(card, ANSWER, "confirmed again", NOW)).as("one answer, for good").isFalse();
        assertThat(store.markNotAdded(card, "a late no", NOW)).isFalse();
        assertThat(store.answersChain(taskId).answers()).containsExactly(Map.entry(id, GrantChain.Answer.ADDED));

        assertThat(store.goOnWithPlan(id, "the request went on", NOW)).isTrue();
        assertThat(store.goOnWithPlan(id, "the request went on", NOW)).as("only the first step goes on first").isFalse();
        PlanState going = state();
        assertThat(going.at()).isEqualTo(At.CONFIRMED);
        assertThat(going.going()).isTrue();
        assertThat(going.answer()).isEqualTo(ANSWER);
        assertThat(rows.get(id).getStatus()).isEqualTo("DONE");
    }

    @Test
    @DisplayName("Nothing they typed is kept in plain")
    void encrypted() {
        UUID id = confirmed();
        IntentHoldEntity row = rows.get(id);
        assertThat(row.getPlanAnswerEnc()).isNotBlank().doesNotContain("PAY-90314").doesNotContain("plan:");
        assertThat(row.getHoldJson()).doesNotContain("PAY-90314").doesNotContain("Handle a return");
        assertThat(row.toString()).doesNotContain("PAY-90314");
    }

    @Test
    @DisplayName("One plan card per request, for good: a second step gets the same card, whatever became of it")
    void oneCard() {
        UUID id = asked();
        HoldStore.Created again = store.create(hold(store, "tenant-a", taskId, TASK_S256, PLAN), NOW);
        assertThat(again.created()).isFalse();
        assertThat(again.hold().id()).isEqualTo(id);
        assertThat(store.markNotAdded(verified(id), "not now", NOW)).isTrue();
        assertThat(store.create(hold(store, "tenant-a", taskId, TASK_S256, PLAN), NOW).hold().status())
                .isEqualTo(HoldStatus.REJECTED);
        UUID other = UUID.randomUUID();
        assertThat(store.create(hold(store, "tenant-a", other, TASK_S256, PLAN), NOW).created())
                .as("another request has its own").isTrue();
        assertThat(rows).hasSize(2);
    }

    @Test
    @DisplayName("A no, no answer in time and a withdrawn card end the plan; nothing counts as confirmed")
    void ends() {
        UUID id = asked();
        Instant late = NOW.plus(Duration.ofMinutes(10));
        assertThat(store.planState(taskId, PLAN, late).at()).as("before the clean-up runs").isEqualTo(At.ENDED);
        assertThat(store.confirmPlan(verified(id), ANSWER, "too late", late)).isFalse();
        assertThat(store.expire(id, "nobody answered in time", late)).isTrue();
        assertThat(store.planState(taskId, PLAN, late).at()).isEqualTo(At.ENDED);

        rows.clear();
        id = asked();
        assertThat(store.markNotAdded(verified(id), "not now", NOW)).isTrue();
        assertThat(state().at()).isEqualTo(At.DECLINED);
        assertThat(store.confirmPlan(verified(id), ANSWER, "after a no", NOW)).isFalse();

        rows.clear();
        id = asked();
        assertThat(store.withdraw(id, "intent-off", NOW)).isTrue();
        assertThat(state().at()).isEqualTo(At.ENDED);
        assertThat(state().answer()).isNull();
    }

    @Test
    @DisplayName("A yes, an answer or a place in the chain that the gateway didn't write confirms nothing")
    void forged() {
        UUID other = UUID.randomUUID();
        UUID theirs = store.create(hold(store, "tenant-a", other, TASK_S256, PLAN), NOW).hold().id();
        PlanAnswer more = new PlanAnswer(PlanAnswer.FORMAT, ANSWER.steps(), ANSWER.at(), ANSWER.until() + 86_400);
        assertThat(store.confirmPlan(verified(theirs), more, "confirmed", NOW)).isTrue();

        Map<String, Consumer<IntentHoldEntity>> edits = new LinkedHashMap<>();
        edits.put("another request's answer", r -> r.setPlanAnswerEnc(rows.get(theirs).getPlanAnswerEnc()));
        edits.put("another request's answer and yes", r -> {
            r.setPlanAnswerEnc(rows.get(theirs).getPlanAnswerEnc());
            r.setAddGrantMac(rows.get(theirs).getAddGrantMac());
        });
        edits.put("no yes", r -> r.setAddGrantMac(null));
        edits.put("a yes to add a value", r -> r.setAddGrantMac(keys.addGrantId(r.getKeyId(), r.getId())));
        edits.put("no answer", r -> r.setPlanAnswerEnc(null));
        edits.put("an answer in plain", r -> r.setPlanAnswerEnc(new String(CanonicalJson.bytes(ANSWER),
                java.nio.charset.StandardCharsets.UTF_8)));
        edits.put("an answer kept as something else", r -> r.setPlanAnswerEnc(crypto.encryptWith(r.getKeyId(),
                "tenant-a", "add:" + new String(CanonicalJson.bytes(ANSWER), java.nio.charset.StandardCharsets.UTF_8))));
        edits.put("not in the chain", r -> {
            r.setGrantSeq(null);
            r.setGrantAnswer(null);
            r.setGrantAt(null);
            r.setGrantLink(null);
        });
        edits.put("a no in the chain", r -> r.setGrantAnswer("NOT_ADDED"));
        edits.put("another card", r -> r.setCard("ADD"));
        edits.forEach((what, edit) -> {
            rows.values().removeIf(r -> r.getTaskId().equals(taskId));
            chainsAgain();
            UUID id = confirmed();
            assertThat(state().confirmed()).as("before: %s", what).isTrue();
            edit.accept(rows.get(id));
            PlanState s = state();
            assertThat(s.at()).as(what).isEqualTo(At.CHANGED);
            assertThat(s.answer()).as(what).isNull();
        });

        rows.values().removeIf(r -> r.getTaskId().equals(taskId));
        chainsAgain();
        UUID id = asked();
        rows.get(id).setStatus("APPROVED");
        assertThat(state().at()).as("a status set in the database").isEqualTo(At.CHANGED);
        rows.get(id).setStatus("DONE");
        assertThat(state().at()).isEqualTo(At.CHANGED);
        rows.get(id).setStatus("EXECUTING");
        assertThat(state().at()).isEqualTo(At.CHANGED);
        rows.get(id).setStatus("PENDING");
        assertThat(state().at()).isEqualTo(At.WAITING);
        assertThat(store.planState(taskId, plan("Another plan"), NOW).at()).as("the card is for another plan")
                .isEqualTo(At.CHANGED);
    }

    @Test
    @DisplayName("A real yes counts only while the request's chain of answers keeps it, even when that chain is whole")
    void needsItsPlaceInTheChain() {
        confirmed();
        assertThat(state().confirmed()).isTrue();
        store = new HoldStore(InMemoryHoldRepository.over(rows), crypto, keys, new IntentProperties(),
                TestHoldKeys.chains(new LinkedHashMap<>(), crypto, keys)); // whole, and knows of no such answer
        assertThat(store.answersChain(taskId).intact()).isTrue();
        assertThat(state().at()).isEqualTo(At.CHANGED);
        assertThat(state().answer()).isNull();
    }

    /** The same cards with every request's chain of answers empty again, as a new request's is. */
    private void chainsAgain() {
        store = new HoldStore(InMemoryHoldRepository.over(rows), crypto, keys, new IntentProperties(),
                TestHoldKeys.chains(rows, crypto, keys));
    }

    @Test
    @DisplayName("A value added to the request keeps its place beside the plan; a plan never counts as a value to add")
    void besideAddedValues() {
        UUID id = confirmed();
        NewHold p = hold(store, "tenant-a", taskId, TASK_S256, PLAN);
        NewHold add = new NewHold(p.tenant(), taskId, TASK_S256, p.ownerSub(), p.ownerIdp(), HoldKind.ADD, HoldCard.ADD,
                List.of("ADD"), List.of("intent-add-offered"), "TOOL", "desk_lookup", "desk", "lookup", "MCP", "desk", null,
                null, false, null, null, null, p.flags(), null, null, "not named", "corr-2", null,
                keys.addId(taskId, "ORD-55199"), "{\"shown\":\"ORD-55199\"}", List.of());
        UUID added = store.create(add, NOW).hold().id();
        assertThat(store.addLedger(taskId).answers()).as("only the value").hasSize(1)
                .containsOnlyKeys(keys.addId(taskId, "ORD-55199"));
        assertThat(store.markAdded(verified(added), "added", NOW)).isTrue();
        assertThat(store.answersChain(taskId).answers().keySet()).containsExactly(id, added);
        assertThat(state().confirmed()).isTrue();
        assertThat(store.pendingCallCount(taskId, NOW)).isZero();
        assertThat(store.callHoldCount(taskId)).isZero();
    }

    @Test
    @DisplayName("Each answer fits its own kind of card: a plan is never run, added or continued, and only a plan is "
            + "confirmed")
    void kindsApart() {
        UUID id = asked();
        HoldCheck c = verified(id);
        assertThatThrownBy(() -> store.markAdded(c, "added", NOW)).isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> store.continueWithoutCall(c, "continued", NOW))
                .isInstanceOf(IllegalArgumentException.class);
        assertThat(store.startExecuting(c, "run", NOW)).isFalse();
        assertThat(store.goOnWithPlan(id, "not confirmed yet", NOW)).isFalse();
        assertThat(store.addValueJson(c)).as("its mark isn't a value to show").isEmpty();
        assertThat(state().at()).isEqualTo(At.WAITING);
        assertThatThrownBy(() -> store.confirmPlan(c, null, "nothing", NOW)).isInstanceOf(IllegalArgumentException.class);
        PlanAnswer huge = new PlanAnswer(1, List.of(new PlanAnswer.Step(true, List.of(new PlanAnswer.Field(
                List.of("x".repeat(HoldStore.MAX_PLAN_ANSWER)), null)))), 1, 2);
        assertThatThrownBy(() -> store.confirmPlan(c, huge, "too long", NOW))
                .isInstanceOf(IllegalArgumentException.class);
        assertThat(state().at()).isEqualTo(At.WAITING);
    }

    @Test
    @DisplayName("A plan card holds no call, no value to type and no other card's fields")
    void shape() {
        NewHold p = hold(store, "tenant-a", taskId, TASK_S256, PLAN);
        Map<String, NewHold> wrong = new LinkedHashMap<>();
        wrong.put("another card", with(p, HoldCard.ADD, null, null, p.addKey(), p.addValueJson(), List.of()));
        wrong.put("a call's identity", with(p, HoldCard.PLAN, p.addKey(), "{}", p.addKey(), p.addValueJson(), List.of()));
        wrong.put("a call", with(p, HoldCard.PLAN, null, "{}", p.addKey(), p.addValueJson(), List.of()));
        wrong.put("no identity", with(p, HoldCard.PLAN, null, null, null, p.addValueJson(), List.of()));
        wrong.put("no plan", with(p, HoldCard.PLAN, null, null, p.addKey(), null, List.of()));
        wrong.put("the plan itself", with(p, HoldCard.PLAN, null, null, p.addKey(), "{\"key\":\"return\"}",
                List.of()));
        wrong.put("values it needs", with(p, HoldCard.PLAN, null, null, p.addKey(), p.addValueJson(),
                List.of(p.addKey())));
        wrong.forEach((what, h) -> assertThatThrownBy(() -> store.create(h, NOW)).as(what)
                .isInstanceOf(IllegalArgumentException.class));
        assertThat(rows).isEmpty();
    }

    private static NewHold with(NewHold p, HoldCard card, String callMac, String args, String key, String value,
                                List<String> needs) {
        return new NewHold(p.tenant(), p.taskId(), p.taskS256(), p.ownerSub(), p.ownerIdp(), HoldKind.PLAN, card, p.asks(),
                p.askedBy(), p.capabilityType(), p.publicName(), p.serverName(), p.originalName(), p.protocol(),
                p.actorKey(), p.agentId(), p.sessionId(), false, callMac, args, args, p.flags(), null, null, p.reason(),
                p.correlationId(), null, key, value, needs);
    }
}
