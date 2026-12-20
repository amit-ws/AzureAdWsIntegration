package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.SharedDevDatabaseTest;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCard;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldKind;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.NewHold;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.RepeatedTest;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/**
 * Answers against the real database (intent-authZ MVP, piece 9): only the table's own guarded updates can prove that
 * parallel answers to one hold have exactly one winner, that an approval and a decline (or the expiry) never both
 * win, and that Continue and Stop never both take effect. Runs against the local Postgres like the hold store's own
 * database test, with its own tenant; every row it creates is deleted.
 */
@SharedDevDatabaseTest
class ApprovalDatabaseTest {

    private static final String TASK_S256 = CanonicalJson.s256("the task's canonical bytes");

    @Autowired
    private HoldStore store;

    @Autowired
    private HoldKeys keys;

    @Autowired
    private JdbcTemplate jdbc;

    private final String tenant = "test-intent-approval-" + UUID.randomUUID();
    private final UUID taskId = UUID.randomUUID();

    @Autowired
    private SecretCryptoService crypto;

    /** This test's tasks aren't stored: their calls are keyed with the tenant's key, as a stored task's are (step 55). */
    private String callId(byte[] identity) {
        return TestHoldKeys.of(crypto, tenant).callId(taskId, identity);
    }
    private final TaskState state = new TaskState(true, Instant.now().plusSeconds(900));
    private HoldService holds;

    /** The hold service with intent on (the test's application runs with intent off), over the real store. */
    @BeforeEach
    void setUp() {
        IntentProperties on = new IntentProperties();
        holds = new HoldService(on, store, keys, new TaskStateRegistry(on), mock(ToolLabelCatalog.class),
                mock(GatewayAuditService.class));
        holds.setKinds(TestKinds.financeEverywhere());
    }

    @AfterEach
    void cleanUp() {
        jdbc.update("delete from ws_agentic_security.intent_hold where ws_tenant_name = ?", tenant);
    }

    private NewHold call(String symbol) {
        String args = "{\"symbol\":\"" + symbol + "\"}";
        return new NewHold(tenant, taskId, TASK_S256, "sub-db", "https://idp.example/realms/r", HoldKind.CALL,
                HoldCard.POLICY, List.of("POLICY"), List.of("admin-quotes"), "TOOL", "alphavantage_GLOBAL_QUOTE",
                "alphavantage", "GLOBAL_QUOTE", "MCP", "advisor", "agent-id-1", "session-1", false,
                callId(("call:" + args).getBytes(java.nio.charset.StandardCharsets.UTF_8)), args,
                "{\"action\":\"toolCall\"}", new HoldEnvelope.Flags(false, null, false, false, false, "READ"), null, null,
                "an approval rule asked for this action", "corr-db", null);
    }

    private NewHold question(String callArgs) {
        String mac = callArgs != null
                ? callId(("call:" + callArgs).getBytes(java.nio.charset.StandardCharsets.UTF_8)) : null;
        return new NewHold(tenant, taskId, TASK_S256, "sub-db", "https://idp.example/realms/r", HoldKind.BUDGET,
                HoldCard.BUDGET, List.of(), List.of("intent-call-budget"), "TOOL", "alphavantage_GLOBAL_QUOTE",
                "alphavantage", "GLOBAL_QUOTE", "MCP", "advisor", "agent-id-1", "session-1", false, mac, callArgs,
                callArgs != null ? "{\"action\":\"toolCall\"}" : null,
                new HoldEnvelope.Flags(false, null, false, true, false, "READ"), null, null,
                "this request has used its allowance of steps", "corr-db", null);
    }

    private static Instant now() {
        return Instant.now().truncatedTo(ChronoUnit.SECONDS);
    }

    private HoldCheck verified(UUID id) {
        HoldCheck check = store.verify(id);
        assertThat(check.result()).isEqualTo(HoldCheck.Result.VALID);
        return check;
    }

    private String status(UUID id) {
        return jdbc.queryForObject("select status from ws_agentic_security.intent_hold where id = ?", String.class, id);
    }

    @Test
    @DisplayName("eight parallel approvals of one hold: exactly one claims it, and it finishes exactly once")
    void oneWinnerOfEight() throws Exception {
        UUID id = store.create(call("RACE"), now()).hold().id();
        List<HoldService.Claim> claims = race(8, () -> holds.claimForRun(verified(id), state, Instant.now()));
        assertThat(claims).filteredOn(c -> c == HoldService.Claim.WON).hasSize(1);
        assertThat(claims).filteredOn(c -> c != HoldService.Claim.WON)
                .allMatch(c -> c == HoldService.Claim.LOST || c == HoldService.Claim.BUSY);
        assertThat(status(id)).isEqualTo("EXECUTING");
        List<Boolean> finishes = race(4, () -> store.finish(id, HoldStatus.DONE, "ran once", Instant.now()));
        assertThat(finishes).filteredOn(Boolean::booleanValue).hasSize(1);
        assertThat(status(id)).isEqualTo("DONE");
    }

    @RepeatedTest(5)
    @DisplayName("an approval and a decline at the same moment: exactly one wins, never both")
    void approveOrDecline() throws Exception {
        UUID id = store.create(call("BOTH-" + UUID.randomUUID()), now()).hold().id();
        HoldCheck check = verified(id);
        List<Object> results = race(2, List.of(
                () -> holds.claimForRun(check, state, Instant.now()),
                () -> store.close(check, HoldStatus.REJECTED, "declined by the person", Instant.now())));
        boolean approved = results.get(0) == HoldService.Claim.WON;
        boolean declined = Boolean.TRUE.equals(results.get(1));
        assertThat(approved ^ declined).as(results.toString()).isTrue();
        assertThat(status(id)).isEqualTo(approved ? "EXECUTING" : "REJECTED");
    }

    @Test
    @DisplayName("at the expiry boundary an approval never wins with the expiry: before it, the approval; at it, only "
            + "the expiry")
    void approveOrExpire() {
        Instant created = now();
        UUID late = store.create(call("LATE"), created).hold().id();
        Instant expiry = verified(late).hold().expiresAt();
        assertThat(holds.claimForRun(verified(late), state, expiry)).isEqualTo(HoldService.Claim.LOST);
        assertThat(store.expire(late, "nobody answered in time", expiry)).isTrue();
        assertThat(status(late)).isEqualTo("EXPIRED");

        UUID inTime = store.create(call("IN-TIME"), created).hold().id();
        assertThat(holds.claimForRun(verified(inTime), state, expiry.minusSeconds(1)))
                .isEqualTo(HoldService.Claim.WON);
        assertThat(store.expire(inTime, "nobody answered in time", expiry)).isFalse();
        assertThat(status(inTime)).isEqualTo("EXECUTING");
    }

    @RepeatedTest(5)
    @DisplayName("Continue and Stop at the same moment: the request ends stopped, and the question is answered once")
    void continueOrStop() throws Exception {
        TaskState task = new TaskState(true, Instant.now().plusSeconds(900));
        UUID q = store.create(question(null), now()).hold().id();
        task.questionOpened(q);
        HoldCheck check = verified(q);
        List<Object> results = race(2, List.of(
                () -> holds.continueQuestion(check, task, Instant.now()),
                () -> {
                    holds.taskStopped(taskId, task, TaskStore.STOP_PERSON, "the person stopped this request",
                            Instant.now());
                    return null;
                }));
        String end = status(q);
        assertThat(task.isStopped()).isTrue();
        assertThat(task.budgetQuestionPending()).isFalse();
        if (results.get(0) == HoldService.Claim.WON) {
            assertThat(end).isEqualTo("DONE");
            assertThat(task.allowanceGrants()).isEqualTo(1);
        } else {
            assertThat(results.get(0)).isIn(HoldService.Claim.STOPPED, HoldService.Claim.LOST);
            assertThat(end).isEqualTo("CANCELLED");
            assertThat(task.allowanceGrants()).isZero();
        }
    }

    @Test
    @DisplayName("Continue claims a question carrying a call (granting at once); answering it without running is refused")
    void questionWithCall() {
        UUID q = store.create(question("{\"symbol\":\"OVER\"}"), now()).hold().id();
        state.questionOpened(q);
        assertThat(holds.continueQuestion(verified(q), state, Instant.now())).isEqualTo(HoldService.Claim.LOST);
        assertThat(status(q)).isEqualTo("PENDING");
        assertThat(state.allowanceGrants()).isZero();

        assertThat(holds.claimForRun(verified(q), state, Instant.now())).isEqualTo(HoldService.Claim.WON);
        assertThat(status(q)).isEqualTo("EXECUTING");
        assertThat(state.allowanceGrants()).isEqualTo(1);
        assertThat(state.budgetQuestionPending()).isFalse();
        assertThat(jdbc.queryForObject("select budget_slot is null from ws_agentic_security.intent_hold where id = ?",
                Boolean.class, q)).as("the slot is free for the next question").isTrue();
        assertThat(store.verify(q).result()).isEqualTo(HoldCheck.Result.VALID);
    }

    private static <T> List<T> race(int threads, Callable<T> job) throws Exception {
        List<Callable<T>> jobs = new ArrayList<>();
        for (int i = 0; i < threads; i++) {
            jobs.add(job);
        }
        return race(threads, jobs);
    }

    private static <T> List<T> race(int threads, List<Callable<T>> jobs) throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<T>> futures = new ArrayList<>();
        for (Callable<T> job : jobs) {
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
}
