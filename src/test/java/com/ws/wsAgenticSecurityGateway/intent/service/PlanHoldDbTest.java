package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.intent.entity.IntentTaskEntity;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.PlanState;
import com.ws.wsAgenticSecurityGateway.intent.model.PlanState.At;
import com.ws.wsAgenticSecurityGateway.intent.repository.IntentTaskRepository;
import jakarta.persistence.EntityManagerFactory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.orm.jpa.support.OpenEntityManagerInViewInterceptor;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.web.context.request.ServletWebRequest;

import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Build order step 114 against a real database: a request's plan card and its answer in the real tables, read back in
 * the web request that changed them, once, in one transaction with its place in the request's chain of answers.
 */
@ThrowawayDatabaseTest
class PlanHoldDbTest {

    private static final String S = "ws_agentic_security.";
    private static final String TASK_S256 = CanonicalJson.s256("the task's canonical bytes");

    @Autowired
    private HoldStore store;
    @Autowired
    private JdbcTemplate jdbc;
    @Autowired
    private SecretCryptoService crypto;
    @Autowired
    private PlatformTransactionManager transactions;
    @Autowired
    private EntityManagerFactory entityManagers;
    @Autowired
    private IntentTaskRepository tasks;

    private final String tenant = "test-plan-" + UUID.randomUUID();
    private final UUID taskId = UUID.randomUUID();

    @BeforeEach
    void request() {
        String keyId = crypto.activeKeyId(tenant);
        LocalDateTime made = LocalDateTime.now(ZoneOffset.UTC).truncatedTo(ChronoUnit.SECONDS);
        tasks.saveAndFlush(IntentTaskEntity.builder()
                .id(taskId).wsTenantName(tenant).ownerSub("sub-1").ownerIdp("https://idp.example/realms/r")
                .frontDoorAzp("console").turnId("turn-" + taskId).wordsEnc("x").keyId(keyId).wordsS256(TASK_S256)
                .taskJson("{}").taskS256(TASK_S256).createdAt(made).expiresAt(made.plusMinutes(15)).status("ACTIVE")
                .statusKeyId(keyId).statusSeal(TaskStatusSeal.seal(crypto, keyId, taskId, TASK_S256, "ACTIVE", null,
                        null))
                .grantsCount(0).grantsSeal(GrantChain.end(crypto, keyId, taskId, 0, null)).build());
    }

    @AfterEach
    void cleanUp() {
        jdbc.update("delete from " + S + "intent_hold where ws_tenant_name = ?", tenant);
        jdbc.update("delete from " + S + "intent_task where ws_tenant_name = ?", tenant);
    }

    private static Instant now() {
        return Instant.now().truncatedTo(ChronoUnit.SECONDS);
    }

    private HoldStore.Created ask() {
        return store.create(PlanHoldTest.hold(store, tenant, taskId, TASK_S256, PlanHoldTest.PLAN), now());
    }

    private PlanState state() {
        return store.planState(taskId, PlanHoldTest.PLAN, now());
    }

    private HoldCheck verified(UUID id) {
        HoldCheck c = store.verify(id);
        assertThat(c.result()).isEqualTo(HoldCheck.Result.VALID);
        return c;
    }

    @Test
    @DisplayName("Asked once, confirmed, then going on: each reads back at once in the web request that changed it")
    void oneRequest() {
        OpenEntityManagerInViewInterceptor openInView = new OpenEntityManagerInViewInterceptor();
        openInView.setEntityManagerFactory(entityManagers);
        ServletWebRequest web = new ServletWebRequest(new MockHttpServletRequest());
        openInView.preHandle(web);
        UUID id;
        try {
            assertThat(state()).isEqualTo(PlanState.NOT_ASKED);
            id = ask().hold().id();
            assertThat(ask().hold().id()).as("one card per request").isEqualTo(id);
            assertThat(state().at()).isEqualTo(At.WAITING);
            assertThat(store.confirmPlan(verified(id), PlanHoldTest.ANSWER, "confirmed", now())).isTrue();
            assertThat(state().answer()).isEqualTo(PlanHoldTest.ANSWER);
            assertThat(store.goOnWithPlan(id, "went on", now())).isTrue();
            assertThat(state().going()).isTrue();
        } finally {
            openInView.afterCompletion(web, null);
        }
        assertThat(jdbc.queryForObject("select count(*) from " + S + "intent_hold where task_id = ?", Long.class,
                taskId)).isEqualTo(1);
        assertThat(jdbc.queryForObject("select plan_answer_enc from " + S + "intent_hold where id = ?", String.class, id))
                .doesNotContain("PAY-90314");
        assertThat(jdbc.queryForObject("select grants_count from " + S + "intent_task where id = ?", Integer.class,
                taskId)).isEqualTo(1);
    }

    @Test
    @DisplayName("A record that can't be saved takes the yes back with it: nothing is confirmed")
    void rolledBack() {
        UUID id = ask().hold().id();
        HoldCheck card = verified(id);
        new TransactionTemplate(transactions).executeWithoutResult(t -> {
            assertThat(store.confirmPlan(card, PlanHoldTest.ANSWER, "confirmed", now())).isTrue();
            t.setRollbackOnly();
        });
        assertThat(state().at()).isEqualTo(At.WAITING);
        assertThat(store.confirmPlan(verified(id), PlanHoldTest.ANSWER, "confirmed", now())).isTrue();
        assertThat(state().confirmed()).isTrue();
    }

    @Test
    @DisplayName("A yes and a no at the same moment: one counts")
    void oneAnswer() throws Exception {
        UUID id = ask().hold().id();
        HoldCheck card = verified(id);
        CountDownLatch both = new CountDownLatch(2);
        ExecutorService two = Executors.newFixedThreadPool(2);
        try {
            Future<Boolean> yes = two.submit(() -> {
                both.countDown();
                both.await();
                return store.confirmPlan(card, PlanHoldTest.ANSWER, "confirmed", now());
            });
            Future<Boolean> no = two.submit(() -> {
                both.countDown();
                both.await();
                return store.markNotAdded(card, "not now", now());
            });
            assertThat(yes.get() ^ no.get()).as("exactly one").isTrue();
            assertThat(state().at()).isEqualTo(yes.get() ? At.CONFIRMED : At.DECLINED);
        } finally {
            two.shutdownNow();
        }
    }

    @Test
    @DisplayName("Set to confirmed in the database, it confirms nothing")
    void setInTheTable() {
        UUID id = ask().hold().id();
        jdbc.update("update " + S + "intent_hold set status = 'APPROVED' where id = ?", id);
        assertThat(state().at()).isEqualTo(At.CHANGED);
        assertThat(store.goOnWithPlan(id, "went on", now())).as("the row moves, but it still confirms nothing").isTrue();
        assertThat(state().at()).isEqualTo(At.CHANGED);
        assertThat(state().answer()).isNull();
    }
}
