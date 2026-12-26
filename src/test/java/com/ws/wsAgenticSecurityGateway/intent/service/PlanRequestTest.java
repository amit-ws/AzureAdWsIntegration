package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.common.crypto.TestCrypto;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.capture.PlanReader;
import com.ws.wsAgenticSecurityGateway.intent.entity.IntentTaskEntity;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.NewTask;
import com.ws.wsAgenticSecurityGateway.intent.model.PlanAnswer;
import com.ws.wsAgenticSecurityGateway.intent.model.PlanState;
import com.ws.wsAgenticSecurityGateway.intent.model.PlanState.At;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredTask;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskRef;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;
import com.ws.wsAgenticSecurityGateway.intent.repository.IntentTaskRepository;
import com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.dao.DataAccessResourceFailureException;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Build order step 114: a request with a plan is read as it stands. Until the person confirms the plan it is what they
 * asked, open for as long as the card waits; once they did it is what they confirmed, for as long as their answer says.
 * What is stored, its fingerprint and the tokens that name it never change.
 */
class PlanRequestTest {

    private static final Instant NOW = Instant.now().truncatedTo(ChronoUnit.SECONDS);
    private static final UUID CARD = UUID.randomUUID();

    private final Map<UUID, IntentTaskEntity> rows = new LinkedHashMap<>();
    private final IntentProperties props = new IntentProperties();
    private TaskStore store;
    private volatile PlanState at = PlanState.NOT_ASKED;
    private volatile RuntimeException fails;
    private int asked;

    @BeforeEach
    void setUp() {
        IntentTaskRepository repository = mock(IntentTaskRepository.class);
        when(repository.save(any())).thenAnswer(inv -> {
            IntentTaskEntity e = inv.getArgument(0);
            rows.put(e.getId(), e);
            return e;
        });
        when(repository.findById(any())).thenAnswer(inv -> Optional.ofNullable(rows.get((UUID) inv.getArgument(0))));
        when(repository.findByWsTenantNameAndOwnerSubAndFrontDoorAzpAndTurnId(any(), any(), any(), any()))
                .thenAnswer(inv -> rows.values().stream().filter(r -> r.getTurnId().equals(inv.getArgument(3)))
                        .findFirst());
        store = new TaskStore(repository, TestCrypto.crypto(), props, new TaskStateRegistry(props));
        store.setPlans((task, plan, now) -> {
            asked++;
            assertThat(plan).isEqualTo(PlanHoldTest.PLAN);
            if (fails != null) {
                throw fails;
            }
            return at;
        });
    }

    private TaskRef made(TaskSpec spec) {
        return store.createTask(new NewTask("tenant-a", "sub-1", "https://idp.example/realms/r", "console",
                "person@example.com", "person", "turn-1", "Handle this return", spec, "trace-1"), NOW).ref();
    }

    private static TaskSpec withPlan() {
        return TaskFixtures.fallback("test").withPlan(PlanHoldTest.PLAN);
    }

    private TaskCheck check(TaskRef ref, Instant now) {
        return store.check(ref.id(), ref.s256(), "sub-1", "https://idp.example/realms/r", "tenant-a", now, false);
    }

    private static PlanAnswer until(Instant until) {
        return new PlanAnswer(PlanAnswer.FORMAT, PlanHoldTest.ANSWER.steps(), NOW.getEpochSecond(),
                until.getEpochSecond());
    }

    private static PlanState confirmed(PlanAnswer a) {
        return new PlanState(At.CONFIRMED, CARD, NOW.plusSeconds(600), a, false);
    }

    @Test
    @DisplayName("A request with no plan is read as before, and nothing is asked about one")
    void noPlan() {
        TaskRef ref = made(TaskFixtures.fallback("test"));
        TaskCheck c = check(ref, NOW);
        assertThat(c.result()).isEqualTo(TaskCheck.Result.VALID);
        assertThat(c.task().plan()).isEqualTo(PlanState.NONE);
        assertThat(asked).isZero();
        assertThat(rows.get(ref.id()).getTaskJson()).doesNotContain("\"plan\"");
    }

    @Test
    @DisplayName("Before a card, and while it waits, the request is what they asked; it lasts as long as the card does")
    void waiting() {
        TaskRef ref = made(withPlan());
        TaskCheck c = check(ref, NOW);
        assertThat(c.task().plan().at()).isEqualTo(At.NOT_ASKED);
        long sealed = c.task().envelope().exp();
        assertThat(c.task().envelope().task().targets()).isEmpty();

        at = new PlanState(At.WAITING, CARD, Instant.ofEpochSecond(sealed + 200), null, false);
        TaskCheck w = check(ref, Instant.ofEpochSecond(sealed + 100));
        assertThat(w.result()).as("past its own time, while the card waits").isEqualTo(TaskCheck.Result.VALID);
        assertThat(w.task().envelope().exp()).isEqualTo(sealed + 200);
        assertThat(w.task().envelope().task()).isEqualTo(c.task().envelope().task());
        assertThat(check(ref, Instant.ofEpochSecond(sealed + 200)).result()).isEqualTo(TaskCheck.Result.EXPIRED);

        at = new PlanState(At.WAITING, CARD, Instant.ofEpochSecond(sealed - 200), null, false);
        assertThat(check(ref, NOW).task().envelope().exp()).as("never shorter than its own time").isEqualTo(sealed);
    }

    @Test
    @DisplayName("Once confirmed it is the request they confirmed, for as long as their answer says, wherever it is read")
    void confirmedView() {
        TaskRef ref = made(withPlan());
        String stored = rows.get(ref.id()).getTaskJson();
        long sealed = check(ref, NOW).task().envelope().exp();
        PlanAnswer a = until(Instant.ofEpochSecond(sealed + 300));
        at = confirmed(a);

        TaskCheck c = check(ref, Instant.ofEpochSecond(sealed + 299));
        assertThat(c.result()).isEqualTo(TaskCheck.Result.VALID);
        assertThat(c.task().envelope()).isEqualTo(PlanReader.confirmed(readBack(ref), a));
        assertThat(c.task().envelope().task().targets()).extracting(TaskTarget::value)
                .contains("ORD-55121", "PAY-90314");
        assertThat(c.task().envelope().task().clauses()).extracting(Clause::effect)
                .containsExactly(Clause.Effect.READ, Clause.Effect.CHANGE);
        assertThat(check(ref, Instant.ofEpochSecond(sealed + 300)).result()).isEqualTo(TaskCheck.Result.EXPIRED);
        assertThat(rows.get(ref.id()).getTaskJson()).as("what is stored never changes").isEqualTo(stored);
        assertThat(rows.get(ref.id()).getTaskS256()).isEqualTo(ref.s256());

        StoredTask own = store.findOwnTurn("tenant-a", "sub-1", "https://idp.example/realms/r", "console", "turn-1")
                .orElseThrow();
        assertThat(own.plan().confirmed()).isTrue();
        assertThat(own.envelope()).isEqualTo(c.task().envelope());
        assertThat(store.findInTenant("tenant-a", ref.id()).orElseThrow().envelope()).isEqualTo(c.task().envelope());

        PlanAnswer shorter = until(NOW.plusSeconds(60));
        at = confirmed(shorter);
        assertThat(check(ref, NOW.plusSeconds(60)).result()).as("their answer decides, not the first time")
                .isEqualTo(TaskCheck.Result.EXPIRED);
    }

    private TaskEnvelope readBack(TaskRef ref) {
        PlanState was = at;
        at = PlanState.NOT_ASKED;
        try {
            return check(ref, NOW).task().envelope();
        } finally {
            at = was;
        }
    }

    @Test
    @DisplayName("A no, no answer, a changed card and an answer for another plan leave it as they asked it, unconfirmed")
    void notConfirmed() {
        TaskRef ref = made(withPlan());
        TaskSpec asIs = check(ref, NOW).task().envelope().task();
        for (At a : List.of(At.DECLINED, At.ENDED, At.CHANGED)) {
            at = new PlanState(a, CARD, NOW.plusSeconds(6_000), null, false);
            TaskCheck c = check(ref, NOW);
            assertThat(c.task().plan().at()).isEqualTo(a);
            assertThat(c.task().plan().open()).isTrue();
            assertThat(c.task().envelope().task()).isEqualTo(asIs);
            assertThat(c.task().envelope().exp()).as("no longer than its own time")
                    .isLessThan(NOW.plusSeconds(6_000).getEpochSecond());
        }
        at = confirmed(new PlanAnswer(PlanAnswer.FORMAT, PlanHoldTest.ANSWER.steps().subList(0, 2),
                NOW.getEpochSecond(), NOW.getEpochSecond() + 300));
        TaskCheck c = check(ref, NOW);
        assertThat(c.task().plan().at()).as("one step short").isEqualTo(At.CHANGED);
        assertThat(c.task().plan().answer()).isNull();
        assertThat(c.task().envelope().task()).isEqualTo(asIs);
    }

    @Test
    @DisplayName("With nothing to ask, the plan isn't confirmed; when the cards can't be read, neither can the request")
    void unread() {
        TaskRef ref = made(withPlan());
        fails = new DataAccessResourceFailureException("down");
        assertThatThrownBy(() -> check(ref, NOW)).isInstanceOf(DataAccessResourceFailureException.class);
        store.setPlans(null);
        assertThat(check(ref, NOW).task().plan().at()).isEqualTo(At.NOT_ASKED);
    }

    @Test
    @DisplayName("Someone else's request is refused before its plan is looked at")
    void ownerFirst() {
        TaskRef ref = made(withPlan());
        assertThat(store.check(ref.id(), ref.s256(), "someone-else", "https://idp.example/realms/r", "tenant-a", NOW,
                false).result()).isEqualTo(TaskCheck.Result.WRONG_OWNER);
        assertThat(store.check(ref.id(), ref.s256(), "sub-1", "https://idp.example/realms/r", "tenant-b", NOW, false)
                .result()).isEqualTo(TaskCheck.Result.WRONG_TENANT);
        assertThat(asked).isZero();
    }
}
