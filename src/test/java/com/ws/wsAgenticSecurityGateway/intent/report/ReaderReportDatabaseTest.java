package com.ws.wsAgenticSecurityGateway.intent.report;

import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.capture.ReaderHealth;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.NewTask;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.repository.IntentTaskRepository;
import com.ws.wsAgenticSecurityGateway.intent.run.RunKey;
import com.ws.wsAgenticSecurityGateway.intent.run.RunOrigin;
import com.ws.wsAgenticSecurityGateway.intent.run.RunStore;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskStore;
import com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Build order step 19 on a real, freshly created database: the Request reader card's counts come from the stored
 * requests and runs. Read or fell back and why, reading time (median and 95th percentile of successful reads only),
 * Watch only requests counted too, the window, the tenant, and the per-person limit's hits in On and in Watch only. A
 * run keeps the first reason noted, and only an On step's note is shown to the person.
 */
@ThrowawayDatabaseTest
class ReaderReportDatabaseTest {

    private static final String SUB = "sub-reader";
    private static final String IDP = "https://idp.example/realms/r";

    @Autowired
    private TaskStore tasks;

    @Autowired
    private RunStore runs;

    @Autowired
    private IntentTaskRepository taskRepository;

    @Autowired
    private JdbcTemplate jdbc;

    private final String tenant = "throwaway-reader-" + UUID.randomUUID();
    private final AtomicInteger turns = new AtomicInteger();
    private final Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);

    private static TaskSpec read() {
        return TaskFixtures.spec(TaskMode.READ, false, List.of(), null, null, false, null,
                new CaptureInfo(CaptureMethod.MODEL, null, "test-model", null, "p1", "v1"));
    }

    private static TaskSpec fellBack(String cause) {
        return TaskFixtures.spec(TaskMode.READ, true, List.of(), null, null, false, null,
                new CaptureInfo(CaptureMethod.FALLBACK, cause, "test-model", null, "p1", "v1"));
    }

    private void task(String inTenant, TaskSpec spec, Integer ms, boolean watchOnly, Instant at) {
        tasks.create(new NewTask(inTenant, SUB, IDP, "agent-console", "person@example.com", "person",
                "turn-" + turns.incrementAndGet(), "look something up", spec, null, watchOnly, ms,
                watchOnly ? "WATCH" : "ON"), at);
    }

    private UUID run(String inTenant, String sub, Instant at) {
        return runs.findOrCreate(new RunKey(inTenant, sub, "agent-console", "turn-" + turns.incrementAndGet()),
                RunOrigin.CONSOLE, "person", "ON", at).id();
    }

    private ReaderReportService report(ReaderHealth health, IntentProperties props) {
        return new ReaderReportService(health, taskRepository, runs, props, Clock.fixed(now.plusSeconds(1),
                ZoneOffset.UTC));
    }

    private static ReaderHealth checkedJustNow(Instant at) {
        ReaderHealth health = mock(ReaderHealth.class);
        when(health.snapshot()).thenReturn(new ReaderHealth.Snapshot(ReaderHealth.State.UP, at, at, null,
                "test-model", "test-model", ReaderHealth.ModelCheck.MATCHES, null, at, null, null, 20, 4000));
        return health;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object o) {
        return (Map<String, Object>) o;
    }

    @Test
    @DisplayName("fresh install: the run's no-request columns and the requests' tenant-and-time index exist")
    void freshInstall() {
        assertThat(jdbc.queryForObject("select count(*) from information_schema.columns where table_schema = "
                + "'ws_agentic_security' and table_name = 'intent_run' and column_name in ('no_task_cause', "
                + "'no_task_mode', 'no_task_at')", Long.class)).isEqualTo(3L);
        assertThat(jdbc.queryForObject("select count(*) from pg_indexes where schemaname = 'ws_agentic_security' "
                + "and indexname = 'idx_intent_task_tenant_created'", Long.class)).isEqualTo(1L);
    }

    @Test
    @DisplayName("read or fell back and why, reading time of successful reads only, Watch only counted, other tenants "
            + "and older requests left out")
    void reads() {
        for (int ms : new int[]{1000, 2000, 3000, 4000, 5000}) {
            task(tenant, read(), ms, false, now.minusSeconds(60));
        }
        task(tenant, read(), null, true, now.minusSeconds(60));            // Watch only, no time recorded
        task(tenant, fellBack("timeout"), 4004, false, now.minusSeconds(30));
        task(tenant, fellBack("timeout"), 4010, true, now.minusSeconds(30));
        task(tenant, fellBack("model-down"), 3, false, now.minusSeconds(30));
        task(tenant, fellBack("invalid-output"), 2500, false, now.minusSeconds(30));
        task(tenant, fellBack("unsure"), 1800, false, now.minusSeconds(30));
        task(tenant, fellBack("something-new"), 10, false, now.minusSeconds(30));
        task(tenant + "-other", fellBack("model-down"), 3, false, now.minusSeconds(30));
        task(tenant + "-other", read(), 900, false, now.minusSeconds(30));
        task(tenant, fellBack("model-down"), 3, false, now.minus(Duration.ofDays(2)));
        task(tenant, read(), 99_000, false, now.minus(Duration.ofDays(2)));

        Map<String, Object> out = report(checkedJustNow(now), new IntentProperties()).report(tenant, 1);
        Map<String, Object> reads = map(out.get("reads"));
        assertThat(reads.get("total")).isEqualTo(12L);
        assertThat(reads.get("read")).isEqualTo(6L);
        assertThat(reads.get("fellBack")).isEqualTo(6L);
        assertThat(reads.get("byReason")).isEqualTo(List.of(
                Map.of("code", "unavailable", "label", "Reader unavailable", "count", 1L),
                Map.of("code", "slow", "label", "Too slow", "count", 2L),
                Map.of("code", "didnt-fit", "label", "Its answer didn't fit", "count", 1L),
                Map.of("code", "unsure", "label", "Couldn't tell what was asked", "count", 1L),
                Map.of("code", "other", "label", "Other", "count", 1L)));
        Map<String, Object> time = map(reads.get("readTime"));
        assertThat(time.get("p50Ms")).isEqualTo(3000L);
        assertThat(time.get("p95Ms")).isEqualTo(4800L);
        assertThat(time.get("of")).isEqualTo(5L);

        Map<String, Object> week = map(report(checkedJustNow(now), new IntentProperties()).report(tenant, 3)
                .get("reads"));
        assertThat(week.get("total")).isEqualTo(14L);
        assertThat(week.get("read")).isEqualTo(7L);
    }

    @Test
    @DisplayName("no requests in the window: zero counts, no reading time, no reasons")
    void nothingYet() {
        Map<String, Object> reads = map(report(checkedJustNow(now), new IntentProperties()).report(tenant, 1)
                .get("reads"));
        assertThat(reads.get("total")).isEqualTo(0L);
        assertThat(reads.get("byReason")).isEqualTo(List.of());
        assertThat(map(reads.get("readTime"))).containsEntry("p50Ms", null).containsEntry("p95Ms", null)
                .containsEntry("of", 0L);
    }

    @Test
    @DisplayName("the per-person limit's hits: noted in On and in Watch only, this tenant and window only, other "
            + "reasons not counted")
    void limitHits() {
        runs.noteNoTask(run(tenant, SUB, now.minusSeconds(60)), tenant, "too-many-messages", "ON", now);
        runs.noteNoTask(run(tenant, "sub-2", now.minusSeconds(60)), tenant, "too-many-messages", "ON", now);
        runs.noteNoTask(run(tenant, SUB, now.minusSeconds(60)), tenant, "too-many-messages", "WATCH", now);
        runs.noteNoTask(run(tenant, SUB, now.minusSeconds(60)), tenant, "checks-off", "ON", now);
        runs.noteNoTask(run(tenant, SUB, now.minus(Duration.ofDays(2))), tenant, "too-many-messages", "ON", now);
        runs.noteNoTask(run(tenant + "-other", SUB, now.minusSeconds(60)), tenant + "-other", "too-many-messages",
                "ON", now);

        IntentProperties props = new IntentProperties();
        props.getCapture().setMaxNewTasksPerPersonPerMinute(6);
        Map<String, Object> limit = map(report(checkedJustNow(now), props).report(tenant, 1).get("limit"));
        assertThat(limit).containsEntry("perMinute", 6).containsEntry("hits", 3L);
        assertThat(map(report(checkedJustNow(now), props).report(tenant, 7).get("limit")).get("hits")).isEqualTo(4L);
    }

    @Test
    @DisplayName("a run keeps the first reason; another tenant, an unknown reason or no run writes nothing")
    void firstNoteWins() {
        UUID id = run(tenant, SUB, now);
        assertThat(runs.noteNoTask(id, tenant, "too-many-messages", "ON", now)).isTrue();
        assertThat(runs.noteNoTask(id, tenant, "not-saved", "ON", now)).isFalse();
        assertThat(runs.noteNoTask(id, tenant + "-other", "checks-off", "ON", now)).isFalse();
        assertThat(runs.noteNoTask(run(tenant, SUB, now), tenant, "made-up", "ON", now)).isFalse();
        assertThat(runs.noteNoTask(null, tenant, "not-saved", "ON", now)).isFalse();
        assertThat(jdbc.queryForObject("select no_task_cause || '/' || no_task_mode from ws_agentic_security.intent_run "
                + "where id = ?", String.class, id)).isEqualTo("too-many-messages/ON");
    }

    @Test
    @DisplayName("the person is told an On step's reason for their own message only; a Watch only step's stays off "
            + "their screens")
    void personSeesOnNotesOnly() {
        RunKey on = new RunKey(tenant, SUB, "agent-console", "turn-on");
        runs.noteNoTask(runs.findOrCreate(on, RunOrigin.CONSOLE, "person", "ON", now).id(), tenant,
                "too-many-messages", "ON", now);
        RunKey watch = new RunKey(tenant, SUB, "agent-console", "turn-watch");
        runs.noteNoTask(runs.findOrCreate(watch, RunOrigin.CONSOLE, "person", "WATCH", now).id(), tenant,
                "too-many-messages", "WATCH", now);
        RunKey quiet = new RunKey(tenant, SUB, "agent-console", "turn-quiet");
        runs.findOrCreate(quiet, RunOrigin.CONSOLE, "person", "ON", now);

        assertThat(runs.noTaskCause(on)).contains("too-many-messages");
        assertThat(runs.noTaskCause(watch)).isEmpty();
        assertThat(runs.noTaskCause(quiet)).isEmpty();
        assertThat(runs.noTaskCause(new RunKey(tenant, "someone-else", "agent-console", "turn-on"))).isEmpty();
        assertThat(runs.noTaskCause(new RunKey(tenant + "-other", SUB, "agent-console", "turn-on"))).isEmpty();
        assertThat(runs.noTaskCause(new RunKey(tenant, SUB, "agent-console", "turn-never"))).isEmpty();
    }

    @Test
    @DisplayName("the reader as last checked is shown as is when the check is recent; a stale one is checked now")
    void readerFreshness() {
        ReaderHealth recent = checkedJustNow(now);
        Map<String, Object> r = map(report(recent, new IntentProperties()).report(tenant, 1).get("reader"));
        assertThat(r).containsEntry("state", "up").containsEntry("checkEverySeconds", 20L);
        verify(recent, never()).check();

        ReaderHealth stale = checkedJustNow(now.minus(Duration.ofMinutes(5)));
        when(stale.check()).thenReturn(new ReaderHealth.Snapshot(ReaderHealth.State.DOWN, now, now,
                "It couldn't be reached.", "test-model", null, ReaderHealth.ModelCheck.UNKNOWN, null, null, null, null,
                20, 4000));
        Map<String, Object> s = map(report(stale, new IntentProperties()).report(tenant, 1).get("reader"));
        assertThat(s).containsEntry("state", "down").containsEntry("detail", "It couldn't be reached.");
        verify(stale).check();
    }
}
