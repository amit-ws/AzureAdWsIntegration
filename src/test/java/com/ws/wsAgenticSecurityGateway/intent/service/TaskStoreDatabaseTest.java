package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.SharedDevDatabaseTest;
import com.ws.wsAgenticSecurityGateway.intent.entity.IntentTaskEntity;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.NewTask;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredTask;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskRef;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;
import com.ws.wsAgenticSecurityGateway.intent.repository.IntentTaskRepository;
import com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataIntegrityViolationException;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * The task store against the real database (intent-authZ MVP, piece 3). The unit tests mock the repository; this one
 * proves what only the real table can: the stored bytes come back exactly (so the fingerprint still matches), the
 * one-task-per-turn key is enforced by the database, and the stop query works.
 *
 * <p>Runs against the local Postgres like the application test does. It uses its own tenant name and deletes every
 * row it creates. Intent is pinned off, so an exported WS_INTENT_ENABLED can't start this context with intent on
 * (whose startup would touch a running gateway's rows in the shared database).
 */
@SharedDevDatabaseTest
class TaskStoreDatabaseTest {

    private static final String WORDS = "share me aaa news — and its price, please";

    @Autowired
    private TaskStore store;

    @Autowired
    private IntentTaskRepository repository;

    private final String tenant = "test-intent-" + UUID.randomUUID();
    private final List<UUID> created = new ArrayList<>();

    @AfterEach
    void cleanUp() {
        created.forEach(repository::deleteById);
        repository.findAll().stream()
                .filter(r -> tenant.equals(r.getWsTenantName()))
                .forEach(repository::delete);
    }

    private NewTask newTask(String turn) {
        int at = WORDS.indexOf("aaa");
        TaskSpec spec = TaskFixtures.spec(TaskMode.READ, false,
                List.of(new TaskTarget("AAA", at, at + 3, TaskTarget.Provenance.MAPPED)),
                null, null, false, null,
                new CaptureInfo(CaptureMethod.MODEL, null, "test-model", null, "p1", "v1"));
        return new NewTask(tenant, "sub-db", "https://idp.example/realms/r", "agent-console",
                "person@example.com", "person", turn, WORDS, spec, null);
    }

    @Test
    @DisplayName("a stored task reads back VALID: the database keeps its bytes exact")
    void roundTrip() {
        Instant now = Instant.now();
        TaskRef ref = store.create(newTask("db-turn-1"), now);
        created.add(ref.id());

        IntentTaskEntity row = repository.findById(ref.id()).orElseThrow();
        assertThat(CanonicalJson.s256(row.getTaskJson())).isEqualTo(row.getTaskS256()).isEqualTo(ref.s256());
        assertThat(store.findWords(ref.id())).contains(WORDS);

        TaskCheck check = store.check(ref.id(), ref.s256(), "sub-db", "https://idp.example/realms/r", tenant,
                now, false);
        assertThat(check.result()).isEqualTo(TaskCheck.Result.VALID);
        assertThat(check.task().envelope().task().targets()).extracting(TaskTarget::value).containsExactly("AAA");
    }

    @Test
    @DisplayName("the same turn returns the same task; the database itself refuses a second row for that turn")
    void oneTaskPerTurn() {
        Instant now = Instant.now();
        TaskRef first = store.create(newTask("db-turn-2"), now);
        created.add(first.id());
        assertThat(store.create(newTask("db-turn-2"), now)).isEqualTo(first);

        IntentTaskEntity copy = repository.findById(first.id()).orElseThrow();
        copy.setId(UUID.randomUUID());
        copy.setVersion(null);
        assertThatThrownBy(() -> repository.saveAndFlush(copy)).isInstanceOf(DataIntegrityViolationException.class);
    }

    @Test
    @DisplayName("step 13: an admin's tenant finds its request, and whether it still runs, in the database; another "
            + "tenant finds neither; an admin's End is kept as ended by an administrator")
    void adminTenantReads() {
        Instant now = Instant.now();
        TaskRef ref = store.create(newTask("db-turn-13"), now);
        created.add(ref.id());

        assertThat(store.findInTenant(tenant, ref.id())).hasValueSatisfying(t -> {
            assertThat(t.id()).isEqualTo(ref.id());
            assertThat(t.status()).isEqualTo(TaskStore.ACTIVE);
        });
        assertThat(store.findInTenant("other-" + tenant, ref.id())).isEmpty();
        assertThat(repository.findOpen(ref.id(), tenant)).hasValueSatisfying(v -> {
            assertThat(v.getStatus()).isEqualTo(TaskStore.ACTIVE);
            assertThat(v.getExpiresAt()).isAfter(java.time.LocalDateTime.now(java.time.ZoneOffset.UTC));
        });
        assertThat(repository.findOpen(ref.id(), "other-" + tenant)).isEmpty();

        assertThat(store.stop(ref.id(), TaskStore.STOP_ADMIN, now)).isTrue();
        assertThat(repository.findOpen(ref.id(), tenant)).hasValueSatisfying(v ->
                assertThat(v.getStatus()).isNotEqualTo(TaskStore.ACTIVE));
        assertThat(store.findInTenant(tenant, ref.id())).hasValueSatisfying(t ->
                assertThat(t.stopCode()).isEqualTo(TaskStore.STOP_ADMIN));
    }

    @Test
    @DisplayName("stopping works once, and the task then checks as STOPPED")
    void stop() {
        Instant now = Instant.now();
        TaskRef ref = store.create(newTask("db-turn-3"), now);
        created.add(ref.id());

        assertThat(store.stop(ref.id(), "loop", now)).isTrue();
        assertThat(store.stop(ref.id(), "loop", now)).isFalse();
        assertThat(store.check(ref.id(), ref.s256(), "sub-db", "https://idp.example/realms/r", tenant, now, false)
                .result()).isEqualTo(TaskCheck.Result.STOPPED);
    }

    @Test
    @DisplayName("M0b: why a task was stopped is stored and read back with it (the first stop's reason wins)")
    void stopCode() {
        Instant now = Instant.now();
        TaskRef off = store.create(newTask("db-turn-off"), now);
        created.add(off.id());
        TaskRef loop = store.create(newTask("db-turn-loop"), now);
        created.add(loop.id());

        assertThat(store.stop(off.id(), TaskStore.STOP_INTENT_OFF, now)).isTrue();
        assertThat(store.stop(off.id(), TaskStore.STOP_LOOP, now)).isFalse();
        store.stop(loop.id(), TaskStore.STOP_LOOP, now);

        TaskCheck c = store.check(off.id(), off.s256(), "sub-db", "https://idp.example/realms/r", tenant, now, false);
        assertThat(c.result()).isEqualTo(TaskCheck.Result.STOPPED);
        assertThat(c.task().stopCode()).isEqualTo(TaskStore.STOP_INTENT_OFF);
        assertThat(c.task().stoppedForIntentOff()).isTrue();
        assertThat(store.findOwnTurn(tenant, "sub-db", "https://idp.example/realms/r", "agent-console", "db-turn-off"))
                .hasValueSatisfying(t -> assertThat(t.stoppedForIntentOff()).isTrue());
        assertThat(store.check(loop.id(), loop.s256(), "sub-db", "https://idp.example/realms/r", tenant, now, false)
                .task().stoppedForIntentOff()).isFalse();
    }

    /** A request typed in a conversation at the console, its message received at {@code sentAt}. */
    private NewTask chatTask(String conversation, String turn, long sentAt) {
        NewTask plain = newTask(turn);
        return new NewTask(plain.tenant(), plain.ownerSub(), plain.ownerIdp(), plain.frontDoorAzp(),
                plain.ownerEmail(), plain.ownerUsername(), plain.turnId(), plain.words(), plain.task(),
                plain.traceIdHint(), false, null, null, TaskEnvelope.Source.PERSON, null, conversation, sentAt, null);
    }

    @Test
    @DisplayName("build order step 72: a request finds the person's earlier requests of its conversation only; ended by "
            + "a newer message once, it reads back as ended from the database (as after a restart), with why, its "
            + "status sealed; only the run of an approved exact action still checks valid; a stop no longer applies")
    void newerMessage() {
        Instant now = Instant.now();
        TaskStore.Created older = store.createTask(chatTask("db-chat-1", "db-turn-c1", 1_000L), now.minusSeconds(30));
        created.add(older.ref().id());
        TaskStore.Created newer = store.createTask(chatTask("db-chat-1", "db-turn-c2", 2_000L), now);
        created.add(newer.ref().id());
        TaskStore.Created apart = store.createTask(chatTask("db-chat-2", "db-turn-c3", 3_000L), now);
        created.add(apart.ref().id());
        TaskRef none = store.create(newTask("db-turn-c4"), now);
        created.add(none.id());

        assertThat(newer.envelope().seal().conversation()).isEqualTo("db-chat-1");
        assertThat(newer.envelope().seal().sentAt()).isEqualTo(2_000L);
        List<StoredTask> others = store.othersInConversation(newer.ref().id(), newer.envelope(),
                now.minusSeconds(3600));
        assertThat(others).extracting(StoredTask::id).containsExactly(older.ref().id());
        assertThat(TaskStore.earlier(others.get(0).envelope(), newer.envelope())).isTrue();
        assertThat(store.othersInConversation(newer.ref().id(), newer.envelope(), now.minusSeconds(5)))
                .as("made before the look-back").isEmpty();

        assertThat(store.supersede(older.ref().id(), now)).isTrue();
        assertThat(store.supersede(older.ref().id(), now)).as("once").isFalse();
        assertThat(store.stop(older.ref().id(), TaskStore.STOP_PERSON, now)).as("no longer running").isFalse();
        // The database itself ends only a running request: the update leaves a stopped one as it was.
        TaskStore.Created stoppedFirst = store.createTask(chatTask("db-chat-3", "db-turn-c5", 1_500L),
                now.minusSeconds(20));
        created.add(stoppedFirst.ref().id());
        assertThat(store.stop(stoppedFirst.ref().id(), TaskStore.STOP_PERSON, now)).isTrue();
        assertThat(repository.markSuperseded(stoppedFirst.ref().id(), TaskStore.END_NEWER_MESSAGE,
                java.time.LocalDateTime.now(java.time.ZoneOffset.UTC), "x", "k")).isZero();
        assertThat(repository.findById(stoppedFirst.ref().id()).orElseThrow().getStatus()).isEqualTo("STOPPED");

        String sub = "sub-db";
        String idp = "https://idp.example/realms/r";
        TaskCheck step = store.check(older.ref().id(), older.ref().s256(), sub, idp, tenant, now, false);
        assertThat(step.result()).isEqualTo(TaskCheck.Result.SUPERSEDED);
        assertThat(step.task().stopCode()).isEqualTo(TaskStore.END_NEWER_MESSAGE);
        assertThat(step.task().superseded()).isTrue();
        assertThat(store.check(older.ref().id(), older.ref().s256(), sub, idp, tenant, now, true).result())
                .as("any approved run").isEqualTo(TaskCheck.Result.SUPERSEDED);
        assertThat(store.check(older.ref().id(), older.ref().s256(), sub, idp, tenant, now,
                TaskStore.Use.APPROVED_EXACT_ACTION, null).result()).isEqualTo(TaskCheck.Result.VALID);
        assertThat(store.findOwnTurn(tenant, sub, idp, "agent-console", "db-turn-c1"))
                .hasValueSatisfying(t -> assertThat(t.superseded()).isTrue());
        assertThat(store.check(newer.ref().id(), newer.ref().s256(), sub, idp, tenant, now, false).result())
                .isEqualTo(TaskCheck.Result.VALID);

        // Its status set back to running outside the gateway: the seal no longer matches.
        IntentTaskEntity row = repository.findById(older.ref().id()).orElseThrow();
        row.setStatus("ACTIVE");
        repository.saveAndFlush(row);
        assertThat(store.check(older.ref().id(), older.ref().s256(), sub, idp, tenant, now, false).result())
                .isNotIn(TaskCheck.Result.VALID, TaskCheck.Result.SUPERSEDED);
        assertThat(store.othersInConversation(newer.ref().id(), newer.envelope(), now.minusSeconds(3600)))
                .as("a changed row is left alone").isEmpty();
    }

    @Test
    @DisplayName("an edit made directly in the database is caught on the next check")
    void databaseEditCaught() {
        Instant now = Instant.now();
        TaskRef ref = store.create(newTask("db-turn-4"), now);
        created.add(ref.id());

        IntentTaskEntity row = repository.findById(ref.id()).orElseThrow();
        row.setTaskJson(row.getTaskJson().replace("\"AAA\"", "\"ZZZ\""));
        repository.saveAndFlush(row);

        assertThat(store.check(ref.id(), ref.s256(), "sub-db", "https://idp.example/realms/r", tenant, now, false)
                .result()).isEqualTo(TaskCheck.Result.EDITED);
    }
    @Test
    @DisplayName("M0b: a task captured in Watch only keeps its mark, capture time and state; the first On use clears "
            + "the mark once, and the bytes still check")
    void watchOnlyMark() {
        Instant now = Instant.now();
        NewTask plain = newTask("db-turn-watch");
        NewTask watched = new NewTask(plain.tenant(), plain.ownerSub(), plain.ownerIdp(), plain.frontDoorAzp(),
                plain.ownerEmail(), plain.ownerUsername(), plain.turnId(), plain.words(), plain.task(),
                plain.traceIdHint(), true, 1234, "WATCH");
        TaskRef ref = store.create(watched, now);
        created.add(ref.id());

        IntentTaskEntity row = repository.findById(ref.id()).orElseThrow();
        assertThat(row.isWatchOnly()).isTrue();
        assertThat(row.getCaptureMs()).isEqualTo(1234);
        assertThat(row.getCaptureMode()).isEqualTo("WATCH");
        assertThat(store.findOwnTurn(tenant, "sub-db", "https://idp.example/realms/r", "agent-console",
                "db-turn-watch")).hasValueSatisfying(t -> assertThat(t.watchOnly()).isTrue());

        assertThat(store.markEnforced(ref.id())).isTrue();
        assertThat(store.markEnforced(ref.id())).as("cleared once").isFalse();
        assertThat(repository.findById(ref.id()).orElseThrow().isWatchOnly()).isFalse();
        assertThat(store.findOwnTurn(tenant, "sub-db", "https://idp.example/realms/r", "agent-console",
                "db-turn-watch")).hasValueSatisfying(t -> assertThat(t.watchOnly()).isFalse());
        assertThat(store.check(ref.id(), ref.s256(), "sub-db", "https://idp.example/realms/r", tenant, now, false)
                .result()).isEqualTo(TaskCheck.Result.VALID);

        TaskRef on = store.create(newTask("db-turn-on"), now);
        created.add(on.id());
        assertThat(repository.findById(on.id()).orElseThrow().isWatchOnly()).as("the older form: no mark").isFalse();
        assertThat(store.markEnforced(on.id())).isFalse();
    }

    @Test
    @DisplayName("build order step 64: the startup check's queries run on the real table: the one-request-per-turn key "
            + "is there, and a request of this format carries the format's mark, so it isn't counted as an older one")
    void startupQueries() {
        assertThat(repository.countTurnKey()).isEqualTo(1L);
        String mark = "%" + TaskStore.FORMAT_MARK + "%";
        long before = repository.countNotMarked(mark);
        TaskRef ref = store.create(newTask("db-turn-v2"), Instant.now());
        created.add(ref.id());
        assertThat(repository.countNotMarked(mark)).isEqualTo(before);
        assertThat(repository.findById(ref.id()).orElseThrow().getTaskJson()).contains(TaskStore.FORMAT_MARK);
        store.checkStoredFormat();
    }
}
