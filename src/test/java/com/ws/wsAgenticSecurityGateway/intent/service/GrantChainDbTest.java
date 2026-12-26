package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.service.AuditGapTracker;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.audit.service.MustWriteRecords;
import com.ws.wsAgenticSecurityGateway.audit.service.RecordChain;
import com.ws.wsAgenticSecurityGateway.audit.service.RecordsCheckService;
import com.ws.wsAgenticSecurityGateway.audit.service.RunStamp;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.entity.IntentTaskEntity;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCard;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldKind;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.NewHold;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import com.ws.wsAgenticSecurityGateway.intent.repository.IntentTaskRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Proxy;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;

/**
 * Build order step 70 against a real database: each answer about a value to add joins its request's chain in the
 * answer's own transaction, the chain reads back from the tables as written, a change made in the tables is found by
 * the gateway and by the records check, and the requests made before the chains get theirs once.
 */
@ThrowawayDatabaseTest
class GrantChainDbTest {

    private static final String S = "ws_agentic_security.";
    private static final String TASK_S256 = CanonicalJson.s256("the task's canonical bytes");

    @Autowired
    private HoldStore store;

    @Autowired
    private HoldKeys keys;

    @Autowired
    private GrantChainStore chains;

    @Autowired
    private JdbcTemplate jdbc;

    @Autowired
    private SecretCryptoService crypto;

    @Autowired
    private PlatformTransactionManager transactions;

    @Autowired
    private GatewayAuditLogRepository timeline;

    @Autowired
    private PdpAuditLogRepository ledger;

    @Autowired
    private RecordChain chain;

    @Autowired
    private RecordsCheckService checks;

    @Autowired
    private IntentTaskRepository tasks;

    private final String tenant = "test-grants-" + UUID.randomUUID();
    private final TaskState state = new TaskState(true, Instant.now().plusSeconds(900));
    private UUID taskId;
    private GatewayAuditService audit;
    private HoldService holds;

    @BeforeEach
    void setUp() {
        AuditGapTracker gaps = new AuditGapTracker();
        audit = new GatewayAuditService(timeline, ledger);
        audit.setGapTracker(gaps);
        audit.setMustWriteRecords(new MustWriteRecords(transactions, gaps, Duration.ofSeconds(5)));
        audit.setRecordChain(chain);
        IntentProperties on = new IntentProperties();
        holds = new HoldService(on, store, keys, new TaskStateRegistry(on), mock(ToolLabelCatalog.class), audit);
        holds.setKinds(TestKinds.financeEverywhere());
        holds.setAnswerTransactions(transactions, Duration.ofSeconds(5));
        taskId = request(true);
    }

    @AfterEach
    void cleanUp() {
        jdbc.update("delete from " + S + "intent_hold where ws_tenant_name = ?", tenant);
        jdbc.update("delete from " + S + "intent_task where ws_tenant_name = ?", tenant);
    }

    /** A request of the tenant, made as the gateway makes one; with {@code chained} false, as made before step 70. */
    private UUID request(boolean chained) {
        UUID id = UUID.randomUUID();
        String keyId = crypto.activeKeyId(tenant);
        LocalDateTime made = LocalDateTime.now(ZoneOffset.UTC).truncatedTo(ChronoUnit.SECONDS);
        IntentTaskEntity.IntentTaskEntityBuilder b = IntentTaskEntity.builder()
                .id(id).wsTenantName(tenant).ownerSub("sub-db").ownerIdp("https://idp.example/realms/r")
                .frontDoorAzp("console").turnId("turn-" + id).wordsEnc("x").keyId(keyId).wordsS256(TASK_S256)
                .taskJson("{}").taskS256(TASK_S256).createdAt(made).expiresAt(made.plusMinutes(15)).status("ACTIVE")
                .statusKeyId(keyId).statusSeal(TaskStatusSeal.seal(crypto, keyId, id, TASK_S256, "ACTIVE", null,
                        null));
        if (chained) {
            b.grantsCount(0).grantsSeal(GrantChain.end(crypto, keyId, id, 0, null));
        }
        tasks.saveAndFlush(b.build());
        return id;
    }

    private static String key(String value) {
        return CanonicalJson.s256("value:" + value);
    }

    private UUID created(UUID task, String value) {
        NewHold h = new NewHold(tenant, task, TASK_S256, "sub-db", "https://idp.example/realms/r", HoldKind.ADD,
                HoldCard.ADD, List.of(HoldCard.ADD.name()), List.of("intent-add-offered"), "TOOL",
                "alphavantage_GLOBAL_QUOTE", "alphavantage", "GLOBAL_QUOTE", "MCP", "advisor", "agent-id-1",
                "session-1", false, null, null, null, new HoldEnvelope.Flags(false, null, false, false, false, "READ"),
                null, null, "a value the request doesn't name", "corr-db", null, key(value),
                "{\"shown\":\"" + value + "\"}", List.of());
        return store.create(h, now()).hold().id();
    }

    private static Instant now() {
        return Instant.now().truncatedTo(ChronoUnit.SECONDS);
    }

    private HoldCheck verified(UUID id) {
        HoldCheck check = store.verify(id);
        assertThat(check.result()).isEqualTo(HoldCheck.Result.VALID);
        return check;
    }

    /** The person's answer as the gateway records it: in the records chain, with its request and value. */
    private void answered(UUID hold, String answer) {
        answered(taskId, hold, HoldKind.ADD, answer);
    }

    private void answered(UUID request, UUID hold, HoldKind kind, String answer) {
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("holdId", hold.toString());
        payload.put("taskId", request.toString());
        payload.put("kind", kind.name());
        payload.put("card", kind.name());
        payload.put("answer", answer);
        audit.recordIntentApprovalNow(AuditGapTracker.Reason.SAVE_FAILED, AuditEventType.INTENT_HOLD_ANSWERED,
                AuditStatus.SUCCESS, tenant, "trace-db", "corr-answer", "person", "sub-db",
                "alphavantage_GLOBAL_QUOTE", "alphavantage", payload, "an answer", LocalDateTime.now(), RunStamp.NONE);
    }

    private HoldService.Claim add(UUID hold) {
        return holds.addValue(verified(hold), state, now(), () -> answered(hold, "APPROVE"));
    }

    private boolean leaveOut(UUID hold) {
        boolean closed = store.markNotAdded(verified(hold), "not added by the person", now());
        if (closed) {
            answered(hold, "REJECT");
        }
        return closed;
    }

    private Map<String, Object> row(String table, UUID id) {
        return jdbc.queryForMap("select * from " + S + table + " where id = ?", id);
    }

    private long count(RecordsCheckService.Result r, RecordsCheckService.Problem p) {
        return r.counts().getOrDefault(p, 0L);
    }

    @Test
    @DisplayName("each answer joins its request's chain in its own transaction, in the order given, and reads back from "
            + "the tables as written; the records check finds every recorded answer in it")
    void answersChained() {
        UUID gm = created(taskId, "GM");
        UUID f = created(taskId, "F");
        UUID tm = created(taskId, "TM");
        assertThat(add(gm)).isEqualTo(HoldService.Claim.WON);
        assertThat(leaveOut(f)).isTrue();
        assertThat(add(tm)).isEqualTo(HoldService.Claim.WON);

        GrantChain.Check c = chains.check(taskId);
        assertThat(c.intact()).isTrue();
        assertThat(c.answers()).containsExactly(Map.entry(gm, GrantChain.Answer.ADDED),
                Map.entry(f, GrantChain.Answer.NOT_ADDED), Map.entry(tm, GrantChain.Answer.ADDED));
        assertThat(row("intent_hold", gm)).containsEntry("grant_seq", 1).containsEntry("grant_answer", "ADDED");
        assertThat(row("intent_hold", f)).containsEntry("grant_seq", 2).containsEntry("grant_answer", "NOT_ADDED")
                .containsEntry("status", "REJECTED");
        assertThat(row("intent_task", taskId)).containsEntry("grants_count", 3)
                .containsEntry("grants_head", row("intent_hold", tm).get("grant_link"));
        assertThat(store.addLedger(taskId).intact()).isTrue();
        assertThat(store.addLedger(taskId).answers().get(key("F")).added()).isFalse();
        assertThat(store.addLedger(taskId).answers().get(key("GM")).added()).isTrue();
        assertThat(store.addLedger(taskId).lastAdded()).as("build order step 115: when the last one was added")
                .isNotNull().isEqualTo(((java.sql.Timestamp) row("intent_hold", tm).get("grant_at"))
                        .toLocalDateTime());

        RecordsCheckService.Result r = checks.check(tenant, 1);
        assertThat(r.clean()).as(String.valueOf(r.findings())).isTrue();
    }

    @Test
    @DisplayName("Build order step 115: when a value was last added is the last yes in the record of answers: none for "
            + "a request with only noes, not a later no, and none once the record doesn't check out")
    void lastAdded() {
        assertThat(store.addLedger(taskId).lastAdded()).as("nothing asked").isNull();
        UUID gm = created(taskId, "GM");
        UUID f = created(taskId, "F");
        UUID tm = created(taskId, "TM");
        assertThat(store.addLedger(taskId).lastAdded()).as("nothing answered").isNull();
        assertThat(leaveOut(f)).isTrue();
        assertThat(store.addLedger(taskId).lastAdded()).as("only a no").isNull();

        Instant first = now();
        assertThat(holds.addValue(verified(gm), state, first, () -> answered(gm, "APPROVE")))
                .isEqualTo(HoldService.Claim.WON);
        assertThat(store.addLedger(taskId).lastAdded()).isEqualTo(LocalDateTime.ofInstant(first, ZoneOffset.UTC));
        assertThat(holds.addValue(verified(tm), state, first.plusSeconds(40), () -> answered(tm, "APPROVE")))
                .isEqualTo(HoldService.Claim.WON);
        assertThat(store.addLedger(taskId).lastAdded())
                .isEqualTo(LocalDateTime.ofInstant(first.plusSeconds(40), ZoneOffset.UTC));

        jdbc.update("update " + S + "intent_hold set grant_at = grant_at + interval '1 hour' where id = ?", tm);
        assertThat(store.addLedger(taskId).lastAdded()).as("a time changed in the tables offers nothing").isNull();
    }

    @Test
    @DisplayName("an answer changed in the tables is found: no value counts as added, Add changes nothing, Don't add "
            + "still leaves a value out, and the records check names the request")
    void changedInTheTables() {
        UUID gm = created(taskId, "GM");
        UUID f = created(taskId, "F");
        UUID tm = created(taskId, "TM");
        UUID amd = created(taskId, "AMD");
        assertThat(add(gm)).isEqualTo(HoldService.Claim.WON);
        assertThat(leaveOut(f)).isTrue();

        jdbc.update("update " + S + "intent_hold set status = 'APPROVED' where id = ?", f);
        assertThat(chains.check(taskId).problem()).isEqualTo(GrantChain.Problem.ANSWER_CHANGED);
        UUID noAnswers = request(true);
        jdbc.update("update " + S + "intent_task set grants_seal = null where id = ?", noAnswers);
        assertThat(chains.check(noAnswers).problem()).isEqualTo(GrantChain.Problem.NO_END);
        assertThat(store.addLedger(taskId).intact()).isFalse();
        assertThat(store.addLedger(taskId).answers().values()).noneMatch(HoldStore.AddAnswer::added);

        assertThat(add(tm)).isEqualTo(HoldService.Claim.RECORD_CHANGED);
        assertThat(row("intent_hold", tm)).containsEntry("status", "PENDING").containsEntry("grant_link", null)
                .containsEntry("add_grant_mac", null);
        assertThat(row("intent_task", taskId)).containsEntry("grants_count", 2);

        assertThat(leaveOut(amd)).isTrue();
        assertThat(row("intent_hold", amd)).containsEntry("status", "REJECTED").containsEntry("grant_link", null);

        RecordsCheckService.Result r = checks.check(tenant, 1);
        assertThat(count(r, RecordsCheckService.Problem.ANSWERS_CHANGED)).as("both requests").isEqualTo(2);
        assertThat(r.findings()).filteredOn(x -> x.problem() == RecordsCheckService.Problem.ANSWERS_CHANGED)
                .extracting(RecordsCheckService.Finding::record).containsExactlyInAnyOrder(taskId, noAnswers);
        assertThat(r.findings()).filteredOn(x -> x.problem() == RecordsCheckService.Problem.ANSWERS_CHANGED
                        && taskId.equals(x.record()))
                .singleElement().satisfies(x -> {
                    assertThat(x.record()).isEqualTo(taskId);
                    assertThat(x.words()).startsWith("The record of the person's answers in a request made ")
                            .endsWith(" was changed outside the gateway.");
                });
    }

    @Test
    @DisplayName("build order step 114: a plan the person confirmed, and one they didn't, are answers of their request "
            + "like any other: the records check finds them in its chain, and one changed or taken out is found")
    void planAnswers() {
        UUID yes = store.create(PlanHoldTest.hold(store, tenant, taskId, TASK_S256, PlanHoldTest.PLAN), now()).hold()
                .id();
        assertThat(holds.confirmPlan(verified(yes), PlanHoldTest.ANSWER, state, now(),
                () -> answered(taskId, yes, HoldKind.PLAN, "APPROVE"))).isEqualTo(HoldService.Claim.WON);
        UUID other = request(true);
        UUID no = store.create(PlanHoldTest.hold(store, tenant, other, TASK_S256, PlanHoldTest.PLAN), now()).hold()
                .id();
        assertThat(store.markNotAdded(verified(no), "not confirmed by the person", now())).isTrue();
        answered(other, no, HoldKind.PLAN, "REJECT");
        assertThat(chains.check(taskId).answers()).containsExactly(Map.entry(yes, GrantChain.Answer.ADDED));
        assertThat(chains.check(other).answers()).containsExactly(Map.entry(no, GrantChain.Answer.NOT_ADDED));
        RecordsCheckService.Result clean = checks.check(tenant, 1);
        assertThat(clean.clean()).as(String.valueOf(clean.findings())).isTrue();

        // A second Confirm of the same card changes nothing and writes nothing.
        assertThat(holds.confirmPlan(verified(yes), PlanHoldTest.ANSWER, state, now(), () -> {
            throw new AssertionError("nothing to record");
        })).isEqualTo(HoldService.Claim.LOST);

        // The person's no turned into a yes, and a confirmed plan's answer taken out of its request's record.
        jdbc.update("update " + S + "intent_hold set status = 'APPROVED' where id = ?", no);
        jdbc.update("update " + S + "intent_hold set grant_seq = null, grant_answer = null, grant_at = null, "
                + "grant_link = null where id = ?", yes);
        RecordsCheckService.Result r = checks.check(tenant, 1);
        assertThat(count(r, RecordsCheckService.Problem.ANSWERS_CHANGED)).isEqualTo(2);
        assertThat(store.planState(other, PlanHoldTest.PLAN, now()).confirmed()).isFalse();
        assertThat(store.planState(taskId, PlanHoldTest.PLAN, now()).confirmed()).isFalse();
    }

    @Test
    @DisplayName("an answer taken back with an earlier copy of the chain's end: the chain alone checks out, but the "
            + "answer's own record isn't in it, so the records check finds it")
    void rolledBackToAnEarlierCopy() {
        UUID gm = created(taskId, "GM");
        UUID f = created(taskId, "F");
        assertThat(add(gm)).isEqualTo(HoldService.Claim.WON);
        Map<String, Object> afterOne = row("intent_task", taskId);
        assertThat(leaveOut(f)).isTrue();

        jdbc.update("update " + S + "intent_hold set status = 'PENDING', status_reason = null, status_changed_at = "
                + "null, grant_seq = null, grant_answer = null, grant_at = null, grant_link = null where id = ?", f);
        jdbc.update("update " + S + "intent_task set grants_count = ?, grants_head = ?, grants_seal = ? where id = ?",
                afterOne.get("grants_count"), afterOne.get("grants_head"), afterOne.get("grants_seal"), taskId);
        assertThat(chains.check(taskId).intact()).as("the honest limit: rows and end put back together").isTrue();

        RecordsCheckService.Result r = checks.check(tenant, 1);
        assertThat(count(r, RecordsCheckService.Problem.ANSWERS_CHANGED)).isEqualTo(1);
    }

    @Test
    @DisplayName("at the first start after the upgrade, requests made before get their chain, answers in the order "
            + "given; a value marked added without its answer's fingerprint stays out, so its request shows changed; "
            + "once any request has a chain, a start chains nothing")
    void oldRequestsChainedOnce() {
        UUID old = request(false);
        UUID older = request(false);
        UUID gm = created(old, "GM");
        UUID f = created(old, "F");
        UUID nvda = created(older, "NVDA");
        UUID forged = created(older, "TM");
        LocalDateTime t = LocalDateTime.now(ZoneOffset.UTC).truncatedTo(ChronoUnit.SECONDS);
        answeredBefore(gm, "APPROVED", t.minusMinutes(3), true);
        answeredBefore(f, "REJECTED", t.minusMinutes(2), false);
        answeredBefore(nvda, "DONE", t.minusMinutes(1), true);
        answeredBefore(forged, "APPROVED", t, false);

        GrantChainsAtStart firstStart = new GrantChainsAtStart(noChainYet(), crypto, keys, jdbc, transactions);
        assertThat(firstStart.chainOldRequests()).isGreaterThanOrEqualTo(2);

        GrantChain.Check first = chains.check(old);
        assertThat(first.intact()).isTrue();
        assertThat(first.answers()).containsExactly(Map.entry(gm, GrantChain.Answer.ADDED),
                Map.entry(f, GrantChain.Answer.NOT_ADDED));
        GrantChain.Check second = chains.check(older);
        assertThat(second.problem()).isEqualTo(GrantChain.Problem.UNCHAINED_ANSWER);
        assertThat(row("intent_hold", nvda)).containsEntry("grant_seq", 1);
        assertThat(row("intent_hold", forged)).containsEntry("grant_link", null);

        jdbc.update("update " + S + "intent_task set grants_seal = null where id = ?", old);
        assertThat(new GrantChainsAtStart(tasks, crypto, keys, jdbc, transactions).chainOldRequests()).isZero();
        assertThat(chains.check(old).problem()).isEqualTo(GrantChain.Problem.NO_END);
    }

    private String addKeyOf(UUID hold) {
        return jdbc.queryForObject("select add_key from " + S + "intent_hold where id = ?", String.class, hold);
    }

    /** In one transaction: the next place in the request's chain, the answer written there, the value left out. */
    private GrantChainStore.Next leftOutDirectly(GrantChainStore.Next at, UUID hold, Runnable between) {
        return new TransactionTemplate(transactions).execute(s -> {
            GrantChainStore.Next n = at != null ? at : chains.lockNext(taskId);
            between.run();
            chains.append(n, hold, addKeyOf(hold), GrantChain.Answer.NOT_ADDED,
                    LocalDateTime.now(ZoneOffset.UTC).truncatedTo(ChronoUnit.SECONDS));
            jdbc.update("update " + S + "intent_hold set status = 'REJECTED' where id = ?", hold);
            return n;
        });
    }

    @Test
    @DisplayName("an answer's link is written once, and the end moves only from where it was checked: either miss "
            + "undoes the whole answer")
    void writtenOnce() {
        UUID gm = created(taskId, "GM");
        UUID f = created(taskId, "F");
        GrantChainStore.Next first = leftOutDirectly(null, gm, () -> { });
        assertThat(first.seq()).isEqualTo(1);
        String link = (String) row("intent_hold", gm).get("grant_link");

        assertThatThrownBy(() -> leftOutDirectly(new GrantChainStore.Next(taskId, first.keyId(), 2, link), gm,
                () -> { })).as("a link already on the row").isInstanceOf(GrantChainStore.Changed.class);
        assertThatThrownBy(() -> leftOutDirectly(first, f, () -> { }))
                .as("the end moved since this place was checked").isInstanceOf(GrantChainStore.Changed.class);
        assertThat(row("intent_hold", f)).containsEntry("grant_link", null).containsEntry("status", "PENDING");
        assertThat(row("intent_hold", gm)).containsEntry("grant_seq", 1).containsEntry("grant_link", link);
        assertThat(row("intent_task", taskId)).containsEntry("grants_count", 1).containsEntry("grants_head", link);
        assertThat(chains.check(taskId).intact()).isTrue();
    }

    @Test
    @DisplayName("two answers at the same moment on one request: the second waits for the first, so both join, in turn")
    void answersInTurn() throws Exception {
        UUID gm = created(taskId, "GM");
        UUID f = created(taskId, "F");
        CountDownLatch holding = new CountDownLatch(1);
        ExecutorService other = Executors.newSingleThreadExecutor();
        try {
            Future<GrantChainStore.Next> second = other.submit(() -> {
                assertThat(holding.await(10, TimeUnit.SECONDS)).isTrue();
                return leftOutDirectly(null, f, () -> { });
            });
            GrantChainStore.Next first = leftOutDirectly(null, gm, () -> {
                holding.countDown(); // the other answer starts while this one holds the request
                try {
                    Thread.sleep(700);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            });
            assertThat(first.seq()).isEqualTo(1);
            assertThat(second.get(20, TimeUnit.SECONDS).seq()).as("it waited for the first").isEqualTo(2);
        } finally {
            other.shutdownNow();
        }
        assertThat(chains.check(taskId).answers()).containsExactly(Map.entry(gm, GrantChain.Answer.NOT_ADDED),
                Map.entry(f, GrantChain.Answer.NOT_ADDED));
    }

    /** A value answered before the chains: its status and time, and the answer's fingerprint when it was added. */
    private void answeredBefore(UUID hold, String status, LocalDateTime at, boolean fingerprint) {
        String keyId = jdbc.queryForObject("select key_id from " + S + "intent_hold where id = ?", String.class, hold);
        jdbc.update("update " + S + "intent_hold set status = ?, status_changed_at = ?, add_grant_mac = ? where id = ?",
                status, at, fingerprint ? keys.addGrantId(keyId, hold) : null, hold);
    }

    /** The real repository, answering as on a database where no request has a chain yet. */
    private IntentTaskRepository noChainYet() {
        return (IntentTaskRepository) Proxy.newProxyInstance(getClass().getClassLoader(),
                new Class<?>[]{IntentTaskRepository.class}, (proxy, method, args) -> {
                    if ("existsByGrantsSealIsNotNull".equals(method.getName())) {
                        return false;
                    }
                    try {
                        return method.invoke(tasks, args);
                    } catch (InvocationTargetException e) {
                        throw e.getCause();
                    }
                });
    }
}
