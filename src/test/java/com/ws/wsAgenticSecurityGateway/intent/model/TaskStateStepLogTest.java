package com.ws.wsAgenticSecurityGateway.intent.model;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

/** The person's step list kept on a task (intent-authZ MVP, piece 13): merged repeats, a bounded list, fair drops. */
class TaskStateStepLogTest {

    private final TaskState state = new TaskState(true, Instant.now().plusSeconds(3600));
    private static final Instant T0 = Instant.parse("2026-11-30T10:00:00Z");

    private static TaskStep blocked(String action, String reason, int second) {
        return TaskStep.of(T0.plusSeconds(second), "tool", "broker", action, false, TaskStep.Status.BLOCKED, reason,
                null);
    }

    private static TaskStep done(String action, int second) {
        return TaskStep.of(T0.plusSeconds(second), "tool", "broker", action, false, TaskStep.Status.DONE, null, null);
    }

    @Test
    @DisplayName("identical steps share one row with a count and the latest time; different ones get their own rows")
    void mergesIdenticalSteps() {
        state.recordStep(done("quote", 1));
        state.recordStep(done("quote", 5));
        state.recordStep(blocked("quote", "the assistant tried to look up F; your request named TSLA", 6));
        state.recordStep(done("quote", 7));
        List<TaskStep> log = state.stepLog();
        assertThat(log).hasSize(2);
        assertThat(log.get(0).count()).isEqualTo(3);
        assertThat(log.get(0).at()).isEqualTo(T0.plusSeconds(1));
        assertThat(log.get(0).lastAt()).isEqualTo(T0.plusSeconds(7));
        assertThat(log.get(1).status()).isEqualTo(TaskStep.Status.BLOCKED);
        assertThat(state.stepRowsDropped()).isZero();
        state.recordStep(null);
        assertThat(state.stepLog()).hasSize(2);
    }

    @Test
    @DisplayName("500 identical refusals take one row, so they can't push a blocked send out")
    void floodOfIdenticalRefusals() {
        state.recordStep(blocked("send_report", "a recipient your request didn't name", 0));
        for (int i = 0; i < 500; i++) {
            state.recordStep(blocked("quote", "the assistant tried to look up X; your request named TSLA", i + 1));
        }
        List<TaskStep> log = state.stepLog();
        assertThat(log).hasSize(2);
        assertThat(log.get(0).action()).isEqualTo("send_report");
        assertThat(log.get(1).count()).isEqualTo(500);
        assertThat(state.stepRowsDropped()).isZero();
    }

    @Test
    @DisplayName("full: a flood drops its own oldest rows past the first ones; the first rows, the console's own and "
            + "approvals stay")
    void boundedWithFairDrops() {
        UUID hold = UUID.randomUUID();
        state.recordStep(TaskStep.of(T0, "agent", "advisor", "advisor.analyze", true, TaskStep.Status.DONE, null,
                null));
        state.recordStep(TaskStep.of(T0, "tool", "broker", "place_order", false, TaskStep.Status.WAITING, null, hold));
        state.recordStep(done("quote", 1));
        for (int i = 0; i < TaskState.MAX_STEP_ROWS + 50; i++) {
            state.recordStep(blocked("quote", "reason " + i, i + 2)); // all different: no merging
        }
        List<TaskStep> log = state.stepLog();
        assertThat(log).hasSize(TaskState.MAX_STEP_ROWS);
        assertThat(state.stepRowsDropped()).isEqualTo(53);
        assertThat(log).anySatisfy(s -> assertThat(s.fromYou()).isTrue());
        assertThat(log).anySatisfy(s -> assertThat(s.holdId()).isEqualTo(hold));
        assertThat(log).filteredOn(s -> s.status() == TaskStep.Status.DONE && !s.fromYou())
                .as("an early plain success stays: the flood drops its own rows").hasSize(1);
        List<String> reasons = new ArrayList<>();
        log.forEach(s -> reasons.add(s.reason()));
        // The first rows of the request stay: "reason 0" … "reason 46" were added among the first 50 rows; the
        // flood's next rows ("reason 47" …) went first.
        assertThat(reasons).contains("reason 0", "reason 46").doesNotContain("reason 47");
        // The newest rows are always there.
        assertThat(reasons).contains("reason " + (TaskState.MAX_STEP_ROWS + 49));
    }

    @Test
    @DisplayName("a flood of varied refusals of one tool can't push out a lone blocked send filed after the first rows")
    void floodOfVariedRefusals() {
        for (int i = 0; i < 59; i++) {
            state.recordStep(blocked("quote", "early " + i, i));
        }
        TaskStep send = TaskStep.of(T0.plusSeconds(60), "tool", "outbox", "send_report", false,
                TaskStep.Status.BLOCKED, "a recipient your request didn't name", null);
        state.recordStep(send);
        for (int i = 0; i < 250; i++) {
            state.recordStep(blocked("quote", "the assistant tried to look up X" + i + "; your request named TSLA",
                    100 + i));
        }
        List<TaskStep> log = state.stepLog();
        assertThat(log).hasSize(TaskState.MAX_STEP_ROWS);
        assertThat(log).contains(send);
        assertThat(state.stepRowsDropped()).isEqualTo(110);
    }

    @Test
    @DisplayName("parallel steps: every one is counted, none lost")
    void parallel() throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(8);
        CountDownLatch go = new CountDownLatch(1);
        for (int t = 0; t < 8; t++) {
            int thread = t;
            pool.submit(() -> {
                go.await();
                for (int i = 0; i < 100; i++) {
                    state.recordStep(done("quote", i));
                    state.recordStep(blocked("quote", "reason " + thread, i));
                }
                return null;
            });
        }
        go.countDown();
        pool.shutdown();
        assertThat(pool.awaitTermination(10, TimeUnit.SECONDS)).isTrue();
        List<TaskStep> log = state.stepLog();
        assertThat(log).hasSize(9);
        assertThat(log.stream().mapToInt(TaskStep::count).sum()).isEqualTo(1600);
    }
}
