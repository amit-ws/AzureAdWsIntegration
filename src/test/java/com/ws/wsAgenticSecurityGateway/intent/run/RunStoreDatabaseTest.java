package com.ws.wsAgenticSecurityGateway.intent.run;

import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.NewTask;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskRef;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskStore;
import com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;

import java.sql.Timestamp;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Runs on a real, freshly created database (M0b). The gateway creates the run table with both unique keys (or doesn't
 * start); parallel steps of one turn get one run; activity only moves forward; the Off mark and a task's link are
 * written in the same transaction as the task's stop, in either order; and nothing crosses tenants.
 */
@ThrowawayDatabaseTest
class RunStoreDatabaseTest {

    private static final String SUB = "sub-db";
    private static final String IDP = "https://idp.example/realms/r";

    @Autowired
    private RunStore store;

    @Autowired
    private TaskStore tasks;

    @Autowired
    private JdbcTemplate jdbc;

    private final String tenant = "throwaway-runs-" + UUID.randomUUID();

    private RunKey key(String turn) {
        return new RunKey(tenant, SUB, "agent-console", turn);
    }

    private RunStore.RunRow run(String turn, Instant at) {
        return store.findOrCreate(key(turn), RunOrigin.CONSOLE, "person", "ON", at);
    }

    private TaskRef task(String turn, Instant at) {
        TaskSpec spec = TaskFixtures.spec(TaskMode.READ, false, List.of(), null, null, false, null,
                new CaptureInfo(CaptureMethod.MODEL, null, "test-model", null, "p1", "v1"));
        return tasks.create(new NewTask(tenant, SUB, IDP, "agent-console", "person@example.com", "person", turn,
                "look something up", spec, null), at);
    }

    private TaskCheck check(TaskRef ref, Instant at) {
        return tasks.check(ref.id(), ref.s256(), SUB, IDP, tenant, at, false);
    }

    private Timestamp column(UUID runId, String column) {
        return jdbc.queryForObject("select " + column + " from ws_agentic_security.intent_run where id = ?",
                Timestamp.class, runId);
    }

    private static java.time.LocalDateTime utc(Instant at) {
        return java.time.LocalDateTime.ofInstant(at, java.time.ZoneOffset.UTC);
    }

    private static Instant now() {
        return Instant.now().truncatedTo(ChronoUnit.SECONDS);
    }

    @Test
    @DisplayName("fresh install: the run table has both unique keys, so the gateway started")
    void freshInstall() {
        Long keys = jdbc.queryForObject("select count(*) from pg_constraint where conname in "
                + "('uk_intent_run_turn', 'uk_intent_run_task') and contype = 'u'", Long.class);
        assertThat(keys).isEqualTo(2L);
        assertThat(jdbc.queryForObject("select count(*) from pg_indexes where schemaname = 'ws_agentic_security' and "
                + "indexname = 'idx_intent_run_finish_task'", Long.class)).as("build order step 115").isEqualTo(1L);
    }

    @Test
    @DisplayName("one run per turn: the same key finds the same run; another tenant's same key is another run")
    void oneRunPerTurn() {
        Instant at = now();
        RunStore.RunRow first = run("turn-1", at);
        RunStore.RunRow again = run("turn-1", at.plusSeconds(5));
        assertThat(again.id()).isEqualTo(first.id());
        assertThat(first.offSeen()).isFalse();
        assertThat(first.taskId()).isNull();

        RunStore.RunRow other = store.findOrCreate(new RunKey(tenant + "-other", SUB, "agent-console", "turn-1"),
                RunOrigin.CONSOLE, "person", "ON", at);
        assertThat(other.id()).isNotEqualTo(first.id());

        assertThat(jdbc.queryForObject("select origin || '/' || mode_at_start || '/' || owner_username "
                + "from ws_agentic_security.intent_run where id = ?", String.class, first.id()))
                .isEqualTo("CONSOLE/ON/person");
    }

    @Test
    @DisplayName("parallel steps of one turn all get the same single run")
    void parallelSteps() throws Exception {
        Instant at = now();
        ExecutorService pool = Executors.newFixedThreadPool(8);
        CountDownLatch go = new CountDownLatch(1);
        Set<UUID> ids = ConcurrentHashMap.newKeySet();
        try {
            List<Future<?>> all = new ArrayList<>();
            for (int i = 0; i < 8; i++) {
                all.add(pool.submit(() -> {
                    go.await();
                    ids.add(run("turn-parallel", at).id());
                    return null;
                }));
            }
            go.countDown();
            for (Future<?> f : all) {
                f.get(20, TimeUnit.SECONDS);
            }
        } finally {
            pool.shutdownNow();
        }
        assertThat(ids).hasSize(1);
        assertThat(jdbc.queryForObject("select count(*) from ws_agentic_security.intent_run where ws_tenant_name = ? "
                + "and turn_id = 'turn-parallel'", Long.class, tenant)).isEqualTo(1L);
    }

    @Test
    @DisplayName("activity only moves forward, and only in the run's own tenant")
    void touch() {
        Instant at = now();
        UUID id = run("turn-touch", at).id();

        assertThat(store.touch(id, tenant, at.plusSeconds(60))).isPresent();
        assertThat(column(id, "last_activity_at").toLocalDateTime())
                .isEqualTo(java.time.LocalDateTime.ofEpochSecond(at.plusSeconds(60).getEpochSecond(), 0,
                        java.time.ZoneOffset.UTC));
        store.touch(id, tenant, at.plusSeconds(10));
        assertThat(column(id, "last_activity_at").toLocalDateTime())
                .isEqualTo(java.time.LocalDateTime.ofEpochSecond(at.plusSeconds(60).getEpochSecond(), 0,
                        java.time.ZoneOffset.UTC));

        assertThat(store.touch(id, tenant + "-other", at.plusSeconds(90))).isEmpty();
        assertThat(store.touch(UUID.randomUUID(), tenant, at)).isEmpty();
    }

    @Test
    @DisplayName("the Off mark is set once and keeps its first time; a run without a task stops nothing")
    void offMarkOnce() {
        Instant at = now();
        UUID id = run("turn-off", at).id();

        RunStore.OffMark first = store.markOffStep(id, tenant, at);
        RunStore.OffMark second = store.markOffStep(id, tenant, at.plusSeconds(30));

        assertThat(first).isEqualTo(new RunStore.OffMark(true, true, null, false));
        assertThat(second).isEqualTo(new RunStore.OffMark(true, false, null, false));
        assertThat(column(id, "off_seen_at")).isNotNull();
        assertThat(column(id, "off_seen_at").toLocalDateTime()).isEqualTo(
                java.time.LocalDateTime.ofEpochSecond(at.getEpochSecond(), 0, java.time.ZoneOffset.UTC));
        assertThat(run("turn-off", at).offSeen()).isTrue();
    }

    @Test
    @DisplayName("link, then an Off step: the mark stops the linked task in the same write, which then checks STOPPED")
    void linkThenOff() {
        Instant at = now();
        UUID id = run("turn-link-off", at).id();
        TaskRef ref = task("turn-link-off", at);

        assertThat(store.linkTask(id, tenant, ref.id(), at))
                .isEqualTo(new RunStore.LinkResult(RunStore.Link.LINKED, false));
        assertThat(store.runIdForTask(tenant, ref.id())).contains(id);
        assertThat(check(ref, at).result()).isEqualTo(TaskCheck.Result.VALID);

        RunStore.OffMark mark = store.markOffStep(id, tenant, at.plusSeconds(1));

        assertThat(mark).isEqualTo(new RunStore.OffMark(true, true, ref.id(), true));
        TaskCheck after = check(ref, at.plusSeconds(2));
        assertThat(after.result()).isEqualTo(TaskCheck.Result.STOPPED);
        assertThat(after.task().stopCode()).isEqualTo(TaskStore.STOP_INTENT_OFF);
        assertThat(after.task().stoppedForIntentOff()).isTrue();
        assertThat(store.markOffStep(id, tenant, at.plusSeconds(3)).stoppedTask()).isFalse();
    }

    @Test
    @DisplayName("an Off step, then the link: the task is stopped as it's linked and can't be used")
    void offThenLink() {
        Instant at = now();
        UUID id = run("turn-off-link", at).id();
        store.markOffStep(id, tenant, at);
        TaskRef ref = task("turn-off-link", at);

        assertThat(store.linkTask(id, tenant, ref.id(), at.plusSeconds(1)))
                .isEqualTo(new RunStore.LinkResult(RunStore.Link.OFF_SEEN, true));
        assertThat(store.runIdForTask(tenant, ref.id())).contains(id);
        assertThat(check(ref, at.plusSeconds(2)).result()).isEqualTo(TaskCheck.Result.STOPPED);
        assertThat(store.stopTaskForOff(ref.id(), at.plusSeconds(3))).isFalse();
    }

    @Test
    @DisplayName("a run keeps its first task: the same task links again, another one is refused")
    void oneTaskPerRun() {
        Instant at = now();
        UUID id = run("turn-one-task", at).id();
        TaskRef ref = task("turn-one-task", at);
        TaskRef other = task("turn-other-task", at);

        store.linkTask(id, tenant, ref.id(), at);

        assertThat(store.linkTask(id, tenant, ref.id(), at).link()).isEqualTo(RunStore.Link.LINKED);
        assertThat(store.linkTask(id, tenant, other.id(), at).link()).isEqualTo(RunStore.Link.CONFLICT);
        assertThat(store.find(id, tenant).orElseThrow().getTaskId()).isEqualTo(ref.id());
        assertThat(check(other, at).result()).isEqualTo(TaskCheck.Result.VALID);
    }

    @Test
    @DisplayName("build order step 71: a turn's run that finishes an earlier request is linked to it and to its run, "
            + "and is found from that run; it never takes a request of its own")
    void finishLink() {
        Instant at = now();
        UUID asked = run("turn-asked", at).id();
        TaskRef ref = task("turn-asked", at);
        store.linkTask(asked, tenant, ref.id(), at);
        UUID finishing = run("turn-finish", at.plusSeconds(420)).id();

        assertThat(store.linkFinish(finishing, tenant, ref.id(), asked, at.plusSeconds(420)))
                .isEqualTo(new RunStore.LinkResult(RunStore.Link.LINKED, false));
        assertThat(store.linkFinish(finishing, tenant, ref.id(), asked, at.plusSeconds(421)).link())
                .as("again: the same").isEqualTo(RunStore.Link.LINKED);
        IntentRunEntity row = store.find(finishing, tenant).orElseThrow();
        assertThat(row.getFinishTaskId()).isEqualTo(ref.id());
        assertThat(row.getFinishesRunId()).isEqualTo(asked);
        assertThat(row.getTaskId()).as("no request of its own").isNull();
        assertThat(store.runIdForTask(tenant, ref.id())).as("the request's own run").contains(asked);
        assertThat(store.finishing(tenant, asked)).extracting(IntentRunEntity::getId).containsExactly(finishing);
        assertThat(store.finishing(tenant + "-other", asked)).isEmpty();
        assertThat(store.find(finishing, tenant).orElseThrow().getFinishTaskId()).isEqualTo(ref.id());

        // Build order step 115: when a turn last went on with the request, for its own tenant only. The turn that asks
        // doesn't count itself: its first steps may come side by side, the first of them linking its run.
        assertThat(store.lastGoneOnWith(tenant, ref.id(), null)).contains(utc(at.plusSeconds(420)));
        assertThat(store.lastGoneOnWith(tenant, ref.id(), finishing)).as("only its own run").isEmpty();
        UUID again = run("turn-finish-again", at.plusSeconds(500)).id();
        store.linkFinish(again, tenant, ref.id(), asked, at.plusSeconds(500));
        assertThat(store.lastGoneOnWith(tenant, ref.id(), null)).as("the last of two")
                .contains(utc(at.plusSeconds(500)));
        assertThat(store.lastGoneOnWith(tenant, ref.id(), again)).as("the one before its own")
                .contains(utc(at.plusSeconds(420)));
        assertThat(store.lastGoneOnWith(tenant + "-other", ref.id(), null)).isEmpty();
        assertThat(store.lastGoneOnWith(tenant, null, null)).isEmpty();
        assertThat(store.lastGoneOnWith(null, ref.id(), null)).isEmpty();

        TaskRef other = task("turn-other-finish", at);
        assertThat(store.lastGoneOnWith(tenant, other.id(), null)).as("a request no turn went on with").isEmpty();
        assertThat(store.linkFinish(finishing, tenant, other.id(), null, at).link()).as("another request")
                .isEqualTo(RunStore.Link.CONFLICT);
        assertThat(store.linkFinish(asked, tenant, ref.id(), null, at).link()).as("a run with its own request")
                .isEqualTo(RunStore.Link.CONFLICT);
        UUID self = run("turn-self", at).id();
        assertThat(store.linkFinish(self, tenant, ref.id(), self, at).link()).as("its own run")
                .isEqualTo(RunStore.Link.CONFLICT);
        assertThat(store.linkFinish(finishing, tenant + "-other", ref.id(), asked, at).link())
                .isEqualTo(RunStore.Link.NO_RUN);
        assertThat(store.linkTask(finishing, tenant, other.id(), at).link()).as("never a request of its own")
                .isEqualTo(RunStore.Link.CONFLICT);
    }

    @Test
    @DisplayName("build order step 71: a finishing turn that already took a step with checks off stops the request as "
            + "it's linked; an Off step after the link stops it too")
    void finishLinkAndOff() {
        Instant at = now();
        UUID asked = run("turn-asked-off", at).id();
        TaskRef ref = task("turn-asked-off", at);
        store.linkTask(asked, tenant, ref.id(), at);
        UUID finishing = run("turn-finish-off", at).id();
        store.markOffStep(finishing, tenant, at);
        assertThat(store.linkFinish(finishing, tenant, ref.id(), asked, at.plusSeconds(1)))
                .isEqualTo(new RunStore.LinkResult(RunStore.Link.OFF_SEEN, true));
        assertThat(check(ref, at.plusSeconds(2)).result()).isEqualTo(TaskCheck.Result.STOPPED);

        UUID asked2 = run("turn-asked-off-2", at).id();
        TaskRef ref2 = task("turn-asked-off-2", at);
        store.linkTask(asked2, tenant, ref2.id(), at);
        UUID finishing2 = run("turn-finish-off-2", at).id();
        store.linkFinish(finishing2, tenant, ref2.id(), asked2, at);
        RunStore.OffMark mark = store.markOffStep(finishing2, tenant, at.plusSeconds(1));
        assertThat(mark.stoppedTask()).isTrue();
        assertThat(check(ref2, at.plusSeconds(2)).result()).isEqualTo(TaskCheck.Result.STOPPED);
    }

    @Test
    @DisplayName("nothing crosses tenants: another tenant can't read, mark or link a run")
    void tenants() {
        Instant at = now();
        UUID id = run("turn-tenant", at).id();
        TaskRef ref = task("turn-tenant", at);
        String other = tenant + "-other";

        assertThat(store.find(id, other)).isEmpty();
        assertThat(store.markOffStep(id, other, at).found()).isFalse();
        assertThat(store.linkTask(id, other, ref.id(), at).link()).isEqualTo(RunStore.Link.NO_RUN);
        assertThat(store.runIdForTask(other, ref.id())).isEmpty();
        assertThat(column(id, "off_seen_at")).isNull();
        assertThat(check(ref, at).result()).isEqualTo(TaskCheck.Result.VALID);
    }
}
