package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.SharedDevDatabaseTest;
import com.ws.wsAgenticSecurityGateway.intent.entity.IntentHoldEntity;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCard;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldKind;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.NewHold;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;
import com.ws.wsAgenticSecurityGateway.intent.repository.IntentHoldRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The hold store against the real database (intent-authZ MVP, piece 8). The unit tests mock the repository; this one
 * proves what only the real table can: both unique keys exist and are enforced by the database (one hold per call;
 * one waiting "continue?" per task, with nulls never colliding), the sealed bytes come back exactly, times are stored
 * as UTC, every guarded status change is won by one caller only and is bound to the sealed expiry, and an edit made
 * directly in the database is caught.
 *
 * <p>Runs against the local Postgres like the application test does. It uses its own tenant name and deletes every
 * row it creates; the one table-wide update (after a restart) runs inside a transaction that is rolled back.
 */
@SharedDevDatabaseTest
class HoldStoreDatabaseTest {

    private static final String TASK_S256 = CanonicalJson.s256("the task's canonical bytes");
    private static final String ARGS = "{\"note\":\"naïve — ünïcode ✓\",\"quantity\":7777,\"symbol\":\"TSLA\"}";
    private static final String PDP = "{\"action\":\"toolCall\",\"customAttributes\":{\"intentTaskValid\":true}}";

    @Autowired
    private HoldStore store;

    @Autowired
    private HoldKeys keys;

    @Autowired
    private IntentHoldRepository repository;

    @Autowired
    private JdbcTemplate jdbc;

    @Autowired
    private PlatformTransactionManager transactions;

    private final String tenant = "test-intent-hold-" + UUID.randomUUID();
    private final UUID taskId = UUID.randomUUID();

    @Autowired
    private SecretCryptoService crypto;

    /** This test's tasks aren't stored: their calls are keyed with the tenant's key, as a stored task's are (step 55). */
    private String callId(byte[] identity) {
        return TestHoldKeys.of(crypto, tenant).callId(taskId, identity);
    }

    @AfterEach
    void cleanUp() {
        jdbc.update("delete from ws_agentic_security.intent_hold where ws_tenant_name = ?", tenant);
    }

    private NewHold call(String argsJson) {
        return new NewHold(tenant, taskId, TASK_S256, "sub-db", "https://idp.example/realms/r", HoldKind.CALL,
                HoldCard.CHANGE_IN_RESEARCH, List.of("CHANGE_IN_RESEARCH", "POLICY"), List.of("ask-rule"), "TOOL",
                "broker_place_order", "broker", "place_order", "MCP", "advisor", "agent-id-1", "session-1", false,
                callId(("call:" + argsJson).getBytes(java.nio.charset.StandardCharsets.UTF_8)), argsJson, PDP,
                new HoldEnvelope.Flags(false, null, false, false, false, "WRITE"), null, "quantity",
                "an order in a research request", "corr-db", null);
    }

    private NewHold question() {
        return new NewHold(tenant, taskId, TASK_S256, "sub-db", "https://idp.example/realms/r", HoldKind.BUDGET,
                HoldCard.BUDGET, List.of(), List.of("intent-call-budget"), "SKILL", "news.sentiment", null, null, "A2A",
                "advisor", null, null, false, null, null, null,
                new HoldEnvelope.Flags(false, null, false, true, false, "READ"), null, null, "needs more lookups", "corr-db",
                null);
    }

    private static Instant now() {
        return Instant.now().truncatedTo(ChronoUnit.SECONDS);
    }

    private HoldCheck verified(UUID id) {
        HoldCheck check = store.verify(id);
        assertThat(check.result()).isEqualTo(HoldCheck.Result.VALID);
        return check;
    }

    @Test
    @DisplayName("the table has its three unique keys: one call, one allowance question and, since build order step 69, "
            + "one value to add per request (the gateway refuses to start with intent on otherwise)")
    void constraintsExist() {
        assertThat(repository.countHoldConstraints()).isEqualTo(3L);
    }

    @Test
    @DisplayName("a stored hold reads back VALID, its encrypted copies exact, its times stored as UTC")
    void roundTrip() {
        Instant now = now();
        HoldStore.Created c = store.create(call(ARGS), now);
        UUID id = c.hold().id();

        IntentHoldEntity row = repository.findById(id).orElseThrow();
        assertThat(row.getKeyId()).as("sealed with the tenant's active key, which it names")
                .isEqualTo(crypto.activeKeyId(tenant));
        assertThat(keys.seal(row.getKeyId(), row.getHoldJson())).isEqualTo(row.getHoldMac());
        assertThat(row.getArgsEnc()).startsWith("ENCv2:" + row.getKeyId() + ":");
        HoldCheck check = verified(id);
        assertThat(check.hold().envelope()).isEqualTo(c.hold().envelope());
        assertThat(store.argsJson(check)).contains(ARGS);
        assertThat(store.policyRequestJson(check)).contains(PDP);

        LocalDateTime stored = jdbc.queryForObject(
                "select expires_at from ws_agentic_security.intent_hold where id = ?", LocalDateTime.class, id);
        assertThat(stored).isEqualTo(HoldStore.utc(now.getEpochSecond() + 600));
        assertThat(jdbc.queryForObject("select args_enc like 'ENCv2:%' and pdp_request_enc like 'ENCv2:%' "
                + "and hold_json not like '%7777%' and hold_json not like '%TSLA%' "
                + "from ws_agentic_security.intent_hold where id = ?", Boolean.class, id)).isTrue();
    }

    @Test
    @DisplayName("the same call returns the same hold; the database itself refuses a copied row for that call")
    void oneHoldPerCall() {
        Instant now = now();
        HoldStore.Created first = store.create(call(ARGS), now);
        HoldStore.Created again = store.create(call(ARGS), now);
        assertThat(again.created()).isFalse();
        assertThat(again.hold().id()).isEqualTo(first.hold().id());

        IntentHoldEntity copy = repository.findById(first.hold().id()).orElseThrow();
        copy.setId(UUID.randomUUID());
        copy.setVersion(null);
        assertThatThrownBy(() -> repository.saveAndFlush(copy)).isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    @DisplayName("8 parallel copies of one call: exactly one row, and every copy gets its id")
    void parallelSameCall() throws Exception {
        Instant now = now();
        ExecutorService pool = Executors.newFixedThreadPool(8);
        CountDownLatch go = new CountDownLatch(1);
        List<Future<HoldStore.Created>> futures = new ArrayList<>();
        for (int i = 0; i < 8; i++) {
            futures.add(pool.submit(() -> {
                go.await();
                return store.create(call(ARGS), now);
            }));
        }
        go.countDown();
        List<HoldStore.Created> results = new ArrayList<>();
        for (Future<HoldStore.Created> f : futures) {
            results.add(f.get());
        }
        pool.shutdown();

        assertThat(results.stream().filter(HoldStore.Created::created)).hasSize(1);
        assertThat(results.stream().map(r -> r.hold().id()).distinct()).hasSize(1);
        assertThat(jdbc.queryForObject("select count(*) from ws_agentic_security.intent_hold where task_id = ?",
                Long.class, taskId)).isEqualTo(1L);
    }

    @Test
    @DisplayName("one waiting 'continue?' per task; once answered its slot frees, and nulls never collide")
    void oneWaitingQuestion() {
        Instant now = now();
        HoldStore.Created q1 = store.create(question(), now);
        assertThat(store.create(question(), now).hold().id()).isEqualTo(q1.hold().id());
        assertThat(store.pendingQuestion(taskId)).map(StoredHold::id).contains(q1.hold().id());

        assertThat(store.continueWithoutCall(verified(q1.hold().id()), "continued", now)).isTrue();
        assertThat(store.pendingQuestion(taskId)).isEmpty();
        HoldStore.Created q2 = store.create(question(), now);
        assertThat(q2.created()).isTrue();
        assertThat(store.continueWithoutCall(verified(q2.hold().id()), "continued", now)).isTrue();
        HoldStore.Created q3 = store.create(question(), now);
        assertThat(q3.created()).isTrue();

        // Two answered questions (slot null, call null) and two held calls (slot null) coexist in one task.
        store.create(call(ARGS), now);
        store.create(call("{\"symbol\":\"F\"}"), now);
        assertThat(jdbc.queryForObject("select count(*) from ws_agentic_security.intent_hold where task_id = ? "
                + "and budget_slot is null", Long.class, taskId)).isEqualTo(4L);
        assertThat(jdbc.queryForObject("select count(*) from ws_agentic_security.intent_hold where task_id = ? "
                + "and budget_slot = 1", Long.class, taskId)).isEqualTo(1L);
        assertThat(store.callHoldCount(taskId)).as("held calls only").isEqualTo(2L);
    }

    @Test
    @DisplayName("status changes are guarded: run once, finish once, never after expiry, never from the wrong status")
    void guardedTransitions() {
        Instant now = now();
        UUID id = store.create(call(ARGS), now).hold().id();
        HoldCheck check = verified(id);
        assertThat(store.startExecuting(check, "approved", now)).isTrue();
        assertThat(store.startExecuting(check, "approved", now)).isFalse();
        assertThat(store.close(check, HoldStatus.REJECTED, "declined", now)).isFalse();
        assertThat(store.expire(id, "expired", now.plus(Duration.ofHours(1)))).isFalse();
        assertThat(store.finish(id, HoldStatus.DONE, "ran", now)).isTrue();
        assertThat(store.finish(id, HoldStatus.FAILED, "ran", now)).isFalse();
        assertThat(status(id)).isEqualTo("DONE");

        UUID late = store.create(call("{\"symbol\":\"LATE\"}"), now.minus(Duration.ofMinutes(11))).hold().id();
        HoldCheck lateCheck = verified(late);
        assertThat(store.startExecuting(lateCheck, "approved", now)).isFalse();
        assertThat(store.close(lateCheck, HoldStatus.REJECTED, "declined", now)).isFalse();
        // The sweep's query is table-wide: look at it inside a transaction that is rolled back, with every other
        // overdue row set aside, so this test neither depends on nor touches anyone else's holds.
        new TransactionTemplate(transactions).executeWithoutResult(tx -> {
            jdbc.update("update ws_agentic_security.intent_hold set status = 'EXPIRED', budget_slot = null "
                    + "where status = 'PENDING' and expires_at <= ? and id <> ?", HoldStore.utc(now.getEpochSecond()),
                    late);
            assertThat(store.expiredPending(now)).extracting(StoredHold::id).containsExactly(late);
            tx.setRollbackOnly();
        });
        assertThat(store.expire(late, "expired", now)).isTrue();
        assertThat(store.expire(late, "expired", now)).isFalse();
        assertThat(status(late)).isEqualTo("EXPIRED");

        UUID early = store.create(call("{\"symbol\":\"EARLY\"}"), now).hold().id();
        assertThat(store.expire(early, "expired", now)).isFalse();
        assertThat(status(early)).isEqualTo("PENDING");
        assertThatThrownBy(() -> store.continueWithoutCall(verified(early), "continued", now))
                .as("a held call never becomes DONE without running").isInstanceOf(IllegalArgumentException.class);
        assertThat(repository.markContinued(early, "continued", HoldStore.utc(now.getEpochSecond()),
                HoldStore.utc(now.getEpochSecond() + 600))).as("the query refuses it too").isZero();
    }

    @Test
    @DisplayName("after a restart, only runs that started before this boot become OUTCOME_UNKNOWN (rolled back here)")
    void unknownAfterRestart() {
        Instant now = now();
        UUID before = store.create(call("{\"symbol\":\"RUN1\"}"), now).hold().id();
        assertThat(store.startExecuting(verified(before), "approved", now)).isTrue();
        Instant bootedAt = now.plusSeconds(1);
        UUID after = store.create(call("{\"symbol\":\"RUN2\"}"), now).hold().id();
        assertThat(store.startExecuting(verified(after), "approved", now.plusSeconds(5))).isTrue();

        TransactionTemplate tx = new TransactionTemplate(transactions);
        tx.executeWithoutResult(status -> {
            assertThat(store.markUnknownAfterRestart("restarted", now.plusSeconds(6), bootedAt)).isGreaterThanOrEqualTo(1);
            assertThat(status(before)).isEqualTo("OUTCOME_UNKNOWN");
            assertThat(status(after)).isEqualTo("EXECUTING");
            status.setRollbackOnly(); // never touch other tenants' rows in the shared database
        });
        assertThat(status(before)).isEqualTo("EXECUTING");
    }

    @Test
    @DisplayName("M0b: withdrawing a card: only a waiting one before its time, once, with its code; it frees the question "
            + "slot and reads back as withdrawn, still verified")
    void withdraw() {
        Instant now = now();
        UUID a = store.create(call(ARGS), now).hold().id();
        UUID q = store.create(question(), now).hold().id();
        UUID running = store.create(call("{\"symbol\":\"F\"}"), now).hold().id();
        store.startExecuting(verified(running), "approved", now);

        assertThat(store.withdraw(a, StoredHold.WITHDRAWN_INTENT_OFF, now)).isTrue();
        assertThat(store.withdraw(a, StoredHold.WITHDRAWN_INTENT_OFF, now)).as("once").isFalse();
        assertThat(store.withdraw(q, StoredHold.WITHDRAWN_INTENT_OFF, now)).isTrue();
        assertThat(store.withdraw(running, StoredHold.WITHDRAWN_INTENT_OFF, now)).as("running").isFalse();
        assertThat(store.withdraw(UUID.randomUUID(), StoredHold.WITHDRAWN_INTENT_OFF, now)).isFalse();

        assertThat(status(a)).isEqualTo("CANCELLED");
        assertThat(status(running)).isEqualTo("EXECUTING");
        assertThat(jdbc.queryForObject("select status_reason from ws_agentic_security.intent_hold where id = ?",
                String.class, a)).isEqualTo(StoredHold.WITHDRAWN_INTENT_OFF);
        assertThat(store.verify(a).hold().withdrawnForIntentOff()).isTrue();
        assertThat(store.forTask(taskId)).filteredOn(h -> h.id().equals(q)).singleElement()
                .satisfies(h -> assertThat(h.withdrawnForIntentOff()).isTrue());
        assertThat(store.pendingQuestion(taskId)).isEmpty();
        assertThat(store.create(question(), now).created()).as("the question slot is free").isTrue();

        UUID late = store.create(call("{\"symbol\":\"GM\"}"), now).hold().id();
        assertThat(store.withdraw(late, StoredHold.WITHDRAWN_INTENT_OFF, now.plusSeconds(601))).as("past its time")
                .isFalse();
        assertThat(status(late)).isEqualTo("PENDING");
    }

    @Test
    @DisplayName("stopping a request cancels its waiting holds (and frees the question slot), nothing else")
    void cancelForTask() {
        Instant now = now();
        UUID a = store.create(call(ARGS), now).hold().id();
        UUID q = store.create(question(), now).hold().id();
        UUID running = store.create(call("{\"symbol\":\"F\"}"), now).hold().id();
        store.startExecuting(verified(running), "approved", now);

        assertThat(store.cancelPendingForTask(taskId, "stopped", now)).isEqualTo(2);
        assertThat(status(a)).isEqualTo("CANCELLED");
        assertThat(status(q)).isEqualTo("CANCELLED");
        assertThat(status(running)).isEqualTo("EXECUTING");
        assertThat(store.pendingQuestion(taskId)).isEmpty();
        assertThat(store.pendingCallCount(taskId, now)).isZero();
    }

    @Test
    @DisplayName("an edit made directly in the database is caught, and a hold it touched can't be run or answered")
    void databaseEditCaught() {
        Instant now = now();
        UUID id = store.create(call(ARGS), now).hold().id();
        HoldCheck before = verified(id);

        jdbc.update("update ws_agentic_security.intent_hold set hold_json = replace(hold_json, 'broker_place_order', "
                + "'broker_cancel_order') where id = ?", id);
        HoldCheck after = store.verify(id);
        assertThat(after.result()).isEqualTo(HoldCheck.Result.EDITED);
        assertThat(store.argsJson(after)).isEmpty();

        jdbc.update("update ws_agentic_security.intent_hold set hold_json = replace(hold_json, 'broker_cancel_order', "
                + "'broker_place_order'), args_enc = pdp_request_enc where id = ?", id);
        assertThat(store.verify(id).result()).isEqualTo(HoldCheck.Result.VALID);
        assertThat(store.argsJson(before)).as("swapped copy").isEmpty();

        jdbc.update("update ws_agentic_security.intent_hold set expires_at = expires_at + interval '1 day' "
                + "where id = ?", id);
        assertThat(store.verify(id).result()).as("an extended expiry").isEqualTo(HoldCheck.Result.EDITED);
        assertThat(store.startExecuting(before, "approved", now)).as("bound to the sealed expiry").isFalse();
        assertThat(store.close(before, HoldStatus.REJECTED, "declined", now)).isFalse();
    }

    @Test
    @DisplayName("a person's live waiting holds, oldest first; answered, overdue and other people's are left out")
    void pendingForOwner() {
        Instant now = now();
        UUID first = store.create(call(ARGS), now).hold().id();
        UUID second = store.create(question(), now.plusSeconds(1)).hold().id();
        UUID answered = store.create(call("{\"symbol\":\"F\"}"), now.plusSeconds(2)).hold().id();
        store.close(verified(answered), HoldStatus.REJECTED, "declined", now.plusSeconds(2));
        store.create(call("{\"symbol\":\"OLD\"}"), now.minus(Duration.ofMinutes(11)));

        assertThat(store.pendingForOwner(tenant, "sub-db", now)).extracting(StoredHold::id)
                .containsExactly(first, second);
        assertThat(store.pendingForOwner(tenant, "someone-else", now)).isEmpty();
        assertThat(store.pendingForOwner("other-tenant", "sub-db", now)).isEmpty();
        assertThat(store.pendingCallCount(taskId, now)).isEqualTo(1L);
    }

    @Test
    @DisplayName("Continue without running: only a question with no call, once, before its sealed expiry")
    void continueGuards() {
        Instant now = now();
        NewHold carrying = new NewHold(tenant, taskId, TASK_S256, "sub-db", "https://idp.example/realms/r",
                HoldKind.BUDGET, HoldCard.BUDGET, List.of(), List.of("intent-call-budget"), "TOOL",
                "alphavantage_GLOBAL_QUOTE", "alphavantage", "GLOBAL_QUOTE", "MCP", "advisor", null, null, false,
                callId("q".getBytes(java.nio.charset.StandardCharsets.UTF_8)), ARGS, PDP,
                new HoldEnvelope.Flags(false, null, false, true, false, "READ"), null, null, "needs more lookups", "corr-db",
                null);
        UUID withCall = store.create(carrying, now).hold().id();
        assertThatThrownBy(() -> store.continueWithoutCall(verified(withCall), "continued", now))
                .isInstanceOf(IllegalArgumentException.class);
        assertThat(repository.markContinued(withCall, "continued", HoldStore.utc(now.getEpochSecond()),
                HoldStore.utc(now.getEpochSecond() + 600))).as("the query refuses a question carrying a call").isZero();
        assertThat(store.close(verified(withCall), HoldStatus.CANCELLED, "x", now)).isTrue(); // frees the slot

        UUID q = store.create(question(), now).hold().id();
        HoldCheck check = verified(q);
        assertThat(store.continueWithoutCall(check, "continued", now)).isTrue();
        assertThat(store.continueWithoutCall(check, "continued", now)).as("once").isFalse();

        UUID overdue = store.create(question(), now.minus(Duration.ofMinutes(11))).hold().id();
        assertThat(store.continueWithoutCall(verified(overdue), "continued", now)).as("past its expiry").isFalse();
        store.expire(overdue, "expired", now);

        UUID edited = store.create(question(), now).hold().id();
        HoldCheck before = verified(edited);
        jdbc.update("update ws_agentic_security.intent_hold set expires_at = expires_at + interval '1 day' where id = ?",
                edited);
        assertThat(store.continueWithoutCall(before, "continued", now)).as("bound to the sealed expiry").isFalse();
    }

    @Test
    @DisplayName("the same call fingerprint in two tasks: two holds (the database's key is per task)")
    void sameCallInAnotherTask() {
        Instant now = now();
        NewHold a = call(ARGS);
        NewHold b = new NewHold(a.tenant(), UUID.randomUUID(), a.taskS256(), a.ownerSub(), a.ownerIdp(), a.kind(),
                a.card(), a.asks(), a.askedBy(), a.capabilityType(), a.publicName(), a.serverName(), a.originalName(),
                a.protocol(), a.actorKey(), a.agentId(), a.sessionId(), a.ownCredentials(), a.callMac(), a.argsJson(),
                a.pdpRequestJson(), a.flags(), null, a.retypeArg(), a.reason(), a.correlationId(), a.traceIdHint());
        HoldStore.Created first = store.create(a, now);
        HoldStore.Created second = store.create(b, now);
        assertThat(first.created()).isTrue();
        assertThat(second.created()).isTrue();
        assertThat(second.hold().id()).isNotEqualTo(first.hold().id());
    }

    @Test
    @DisplayName("the gateway wires holds in: the orchestrator and the facts service both get the hold service")
    void holdsAreWired(@Autowired com.ws.wsAgenticSecurityGateway.orchestration.HopOrchestrator hops,
                       @Autowired IntentFactsService facts, @Autowired HoldService holds) {
        Object orchestrator = org.springframework.test.util.AopTestUtils.getUltimateTargetObject(hops);
        Object factsTarget = org.springframework.test.util.AopTestUtils.getUltimateTargetObject(facts);
        Object holdsTarget = org.springframework.test.util.AopTestUtils.getUltimateTargetObject(holds);
        assertThat(org.springframework.test.util.AopTestUtils.<Object>getUltimateTargetObject(
                org.springframework.test.util.ReflectionTestUtils.getField(orchestrator, "holdService")))
                .isSameAs(holdsTarget);
        assertThat(org.springframework.test.util.AopTestUtils.<Object>getUltimateTargetObject(
                org.springframework.test.util.ReflectionTestUtils.getField(factsTarget, "holdService")))
                .isSameAs(holdsTarget);
    }

    private String status(UUID id) {
        return jdbc.queryForObject("select status from ws_agentic_security.intent_hold where id = ?", String.class, id);
    }
}
