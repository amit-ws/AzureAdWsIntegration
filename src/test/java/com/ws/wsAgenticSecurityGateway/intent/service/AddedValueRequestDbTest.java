package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.service.AuditGapTracker;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.audit.service.MustWriteRecords;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.entity.IntentHoldEntity;
import com.ws.wsAgenticSecurityGateway.intent.entity.IntentTaskEntity;
import com.ws.wsAgenticSecurityGateway.intent.repository.IntentTaskRepository;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCard;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldKind;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.NewHold;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import jakarta.persistence.EntityManager;
import jakarta.persistence.EntityManagerFactory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.orm.jpa.EntityManagerFactoryUtils;
import org.springframework.orm.jpa.support.OpenEntityManagerInViewInterceptor;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.web.context.request.ServletWebRequest;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.UUID;
import java.util.function.Supplier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

/**
 * Build order step 69 against a real database, inside one web request that keeps its database session: it keeps every
 * row it has read until it ends (Spring's open-in-view), while a hold's answer and its run are written straight to the
 * table. A value the person adds must read back as added in that same request, or the step waiting on it never runs;
 * and each later change (running, done) must read back as it now is. The gateway's own requests don't keep a session
 * any more (DatabaseSessionConfig), but a transaction keeps its rows the same way.
 */
@ThrowawayDatabaseTest
class AddedValueRequestDbTest {

    private static final String TASK_S256 = CanonicalJson.s256("the task's canonical bytes");
    private static final String ARGS = "{\"symbol\":\"GM\"}";
    private static final String PDP = "{\"action\":\"toolCall\",\"customAttributes\":{\"intentTaskValid\":true}}";

    @Autowired
    private HoldStore store;

    @Autowired
    private HoldKeys keys;

    @Autowired
    private JdbcTemplate jdbc;

    @Autowired
    private SecretCryptoService crypto;

    @Autowired
    private PlatformTransactionManager transactions;

    @Autowired
    private EntityManagerFactory entityManagers;

    @Autowired
    private GatewayAuditLogRepository timeline;

    @Autowired
    private PdpAuditLogRepository ledger;

    @Autowired
    private IntentTaskRepository tasks;

    private final String tenant = "test-added-value-" + UUID.randomUUID();
    private final UUID taskId = UUID.randomUUID();
    private final TaskState state = new TaskState(true, Instant.now().plusSeconds(900));
    private HoldService holds;

    @BeforeEach
    void setUp() {
        GatewayAuditService audit = new GatewayAuditService(timeline, ledger);
        AuditGapTracker gaps = new AuditGapTracker();
        audit.setGapTracker(gaps);
        audit.setMustWriteRecords(new MustWriteRecords(transactions, gaps, Duration.ofSeconds(5)));
        IntentProperties on = new IntentProperties();
        holds = new HoldService(on, store, keys, new TaskStateRegistry(on), mock(ToolLabelCatalog.class), audit);
        holds.setKinds(TestKinds.financeEverywhere());
        holds.setAnswerTransactions(transactions, Duration.ofSeconds(5));
        request();
    }

    @AfterEach
    void cleanUp() {
        jdbc.update("delete from ws_agentic_security.intent_hold where ws_tenant_name = ?", tenant);
        jdbc.update("delete from ws_agentic_security.intent_task where ws_tenant_name = ?", tenant);
    }

    /** The request the values are added to, made as the gateway makes one: its record of answers started (step 70). */
    private void request() {
        String keyId = crypto.activeKeyId(tenant);
        LocalDateTime made = LocalDateTime.now(ZoneOffset.UTC).truncatedTo(ChronoUnit.SECONDS);
        tasks.saveAndFlush(IntentTaskEntity.builder()
                .id(taskId).wsTenantName(tenant).ownerSub("sub-db").ownerIdp("https://idp.example/realms/r")
                .frontDoorAzp("console").turnId("turn-" + taskId).wordsEnc("x").keyId(keyId).wordsS256(TASK_S256)
                .taskJson("{}").taskS256(TASK_S256).createdAt(made).expiresAt(made.plusMinutes(15)).status("ACTIVE")
                .statusKeyId(keyId).statusSeal(TaskStatusSeal.seal(crypto, keyId, taskId, TASK_S256, "ACTIVE", null,
                        null))
                .grantsCount(0).grantsSeal(GrantChain.end(crypto, keyId, taskId, 0, null)).build());
    }

    /** Runs the body as one web request does: one place for the rows it reads, open from start to end. */
    private <T> T inOneRequest(Supplier<T> body) {
        OpenEntityManagerInViewInterceptor openInView = new OpenEntityManagerInViewInterceptor();
        openInView.setEntityManagerFactory(entityManagers);
        ServletWebRequest request = new ServletWebRequest(new MockHttpServletRequest());
        openInView.preHandle(request);
        try {
            return body.get();
        } finally {
            openInView.afterCompletion(request, null);
        }
    }

    private static String key(String value) {
        return CanonicalJson.s256("value:" + value);
    }

    /** A value to add; with a waiting call when it needs any values (its own among them). */
    private NewHold add(String value, List<String> needs) {
        boolean waits = !needs.isEmpty();
        return new NewHold(tenant, taskId, TASK_S256, "sub-db", "https://idp.example/realms/r", HoldKind.ADD,
                HoldCard.ADD, List.of(HoldCard.ADD.name()), List.of("intent-add-offered"), "TOOL",
                "alphavantage_GLOBAL_QUOTE", "alphavantage", "GLOBAL_QUOTE", "MCP", "advisor", "agent-id-1",
                "session-1", false, null, waits ? ARGS : null, waits ? PDP : null,
                new HoldEnvelope.Flags(false, null, false, false, false, "READ"), null, null,
                "a value the request doesn't name", "corr-db", null, key(value),
                "{\"shown\":\"" + value + "\"}", needs.stream().sorted().toList());
    }

    private UUID created(NewHold h) {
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

    @Test
    @DisplayName("a value added in a request reads back as added in that request, and its waiting step is ready")
    void addedReadsBackInTheSameRequest() {
        UUID gm = created(add("GM", List.of(key("GM"))));

        List<UUID> ready = inOneRequest(() -> {
            HoldCheck check = verified(gm); // the answer reads the card first, as the approvals page does
            assertThat(holds.addValue(check, state, now(), () -> { })).isEqualTo(HoldService.Claim.WON);
            assertThat(store.addLedger(taskId).answers().get(key("GM")).added())
                    .as("the value just added counts as added").isTrue();
            assertThat(verified(gm).hold().status()).isEqualTo(HoldStatus.APPROVED);
            return holds.readyAddedRuns(taskId, Instant.now()).stream().map(c -> c.hold().id()).toList();
        });

        assertThat(ready).as("the step waiting only on the value just added may run now").containsExactly(gm);
    }

    @Test
    @DisplayName("the waiting step's run reads back as running, then as done, in the request that answered")
    void runReadsBackInTheSameRequest() {
        UUID gm = created(add("GM", List.of(key("GM"))));

        inOneRequest(() -> {
            assertThat(holds.addValue(verified(gm), state, now(), () -> { })).isEqualTo(HoldService.Claim.WON);
            HoldCheck ready = holds.readyAddedRuns(taskId, Instant.now()).get(0);
            assertThat(holds.claimAddedRun(ready, state, Instant.now())).isEqualTo(HoldService.Claim.WON);
            assertThat(verified(gm).hold().status()).isEqualTo(HoldStatus.EXECUTING);
            assertThat(holds.readyAddedRuns(taskId, Instant.now())).as("a step that started never runs again").isEmpty();
            assertThat(store.finish(gm, HoldStatus.DONE, "ran once", now())).isTrue();
            assertThat(verified(gm).hold().status()).isEqualTo(HoldStatus.DONE);
            assertThat(store.addLedger(taskId).answers().get(key("GM")).added())
                    .as("a value whose step ran stays added").isTrue();
            return null;
        });
    }

    @Test
    @DisplayName("a step needing two values waits for the second, then is ready in the request that added it")
    void secondValueCompletesTheStep() {
        UUID gm = created(add("GM", List.of()));
        UUID f = created(add("F", List.of(key("F"), key("GM"))));

        List<UUID> afterFirst = inOneRequest(() -> {
            verified(f); // both cards are read before the answer, as the grouped card shows them
            assertThat(holds.addValue(verified(gm), state, now(), () -> { })).isEqualTo(HoldService.Claim.WON);
            return holds.readyAddedRuns(taskId, Instant.now()).stream().map(c -> c.hold().id()).toList();
        });
        assertThat(afterFirst).as("still waiting on the other value").isEmpty();

        List<UUID> afterSecond = inOneRequest(() -> {
            verified(gm);
            assertThat(holds.addValue(verified(f), state, now(), () -> { })).isEqualTo(HoldService.Claim.WON);
            return holds.readyAddedRuns(taskId, Instant.now()).stream().map(c -> c.hold().id()).toList();
        });
        assertThat(afterSecond).containsExactly(f);
    }

    @Test
    @DisplayName("a declined value and a stopped request read back as ended in the request that ended them")
    void endsReadBackInTheSameRequest() {
        UUID gm = created(add("GM", List.of(key("GM"))));
        UUID f = created(add("F", List.of(key("F"))));

        inOneRequest(() -> {
            assertThat(store.markNotAdded(verified(gm), "not added by the person", now())).isTrue();
            assertThat(verified(gm).hold().status()).isEqualTo(HoldStatus.REJECTED);
            assertThat(store.answersChain(taskId).answers()).containsEntry(gm, GrantChain.Answer.NOT_ADDED);
            verified(f);
            assertThat(store.cancelPendingForTask(taskId, "the request was stopped", now())).isEqualTo(1);
            assertThat(verified(f).hold().status()).isEqualTo(HoldStatus.CANCELLED);
            assertThat(store.addLedger(taskId).answers().values()).noneMatch(HoldStore.AddAnswer::added);
            return null;
        });
    }

    @Test
    @DisplayName("only the changed row is dropped: every other row the request has read stays with it")
    void onlyTheChangedRowIsDropped() {
        UUID gm = created(add("GM", List.of(key("GM"))));
        UUID f = created(add("F", List.of(key("F"))));

        inOneRequest(() -> {
            EntityManager kept = EntityManagerFactoryUtils.getTransactionalEntityManager(entityManagers);
            IntentHoldEntity other = kept.find(IntentHoldEntity.class, f);
            HoldCheck check = verified(gm);
            IntentHoldEntity before = kept.find(IntentHoldEntity.class, gm);
            assertThat(before.getStatus()).isEqualTo(HoldStatus.PENDING.name());

            assertThat(holds.addValue(check, state, now(), () -> { })).isEqualTo(HoldService.Claim.WON);

            assertThat(kept.contains(before)).as("the request's copy of the changed row is dropped").isFalse();
            assertThat(kept.find(IntentHoldEntity.class, gm).getStatus()).isEqualTo(HoldStatus.APPROVED.name());
            assertThat(kept.contains(other)).as("a row the change didn't touch stays with the request").isTrue();
            return null;
        });
    }
}
