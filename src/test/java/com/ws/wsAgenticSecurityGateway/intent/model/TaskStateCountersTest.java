package com.ws.wsAgenticSecurityGateway.intent.model;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.RepeatedTest;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The per-task counters piece 7 adds (steps, held room for companies, the "continue?" question), under parallel agents:
 * every count stays exact, the limit is never overshot, and given-back counts come back exactly.
 */
class TaskStateCountersTest {

    private static TaskState state() {
        return new TaskState(true, Instant.now().plusSeconds(900));
    }

    /** Runs the same job on many threads at once and returns their results. */
    private static <T> List<T> race(int threads, Callable<T> job) throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<T>> futures = new ArrayList<>();
        for (int i = 0; i < threads; i++) {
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

    @Test
    @DisplayName("build order step 115: a look-up left out once is known by its key, in its own request only")
    void leftOut() {
        TaskState s = state();
        assertThat(s.leftOutBefore("a")).isFalse();
        s.noteLeftOut("a");
        s.noteLeftOut(null);
        assertThat(s.leftOutBefore("a")).isTrue();
        assertThat(s.leftOutBefore("b")).isFalse();
        assertThat(s.leftOutBefore(null)).isFalse();
        assertThat(state().leftOutBefore("a")).isFalse();
    }

    @RepeatedTest(5)
    @DisplayName("steps: parallel reserve and release keep an exact count, never below zero")
    void steps() throws Exception {
        TaskState s = state();
        List<Integer> numbers = race(32, s::reserveStep);
        assertThat(numbers).doesNotHaveDuplicates().hasSize(32);
        assertThat(s.stepsUsed()).isEqualTo(32);
        race(32, () -> {
            s.releaseStep();
            return 0;
        });
        s.releaseStep();
        assertThat(s.stepsUsed()).isZero();
    }

    @RepeatedTest(5)
    @DisplayName("loop: with 4 sent, 10 parallel identical calls: exactly one gets a count within the limit of 5")
    void loopRace() throws Exception {
        TaskState s = state();
        for (int i = 0; i < 4; i++) {
            s.recordSent("k");
        }
        List<Integer> counts = race(10, () -> s.recordSent("k"));
        assertThat(counts.stream().filter(n -> n <= 5)).hasSize(1);
        for (int n : counts) {
            if (n > 5) {
                s.releaseSent("k"); // the looping ones are denied and give their count back
            }
        }
        assertThat(s.sentCount("k")).isEqualTo(5);
    }

    @Test
    @DisplayName("added values (build order step 69): each counted once, never taken back; blanks don't count")
    void addedValues() {
        TaskState s = state();
        assertThat(s.addedCount()).isZero();
        s.noteAdded(List.of("a1", "a2"));
        s.noteAdded(List.of("a2", " ", ""));
        s.noteAdded(null);
        java.util.ArrayList<String> withNull = new java.util.ArrayList<>();
        withNull.add(null);
        s.noteAdded(withNull);
        assertThat(s.addedCount()).isEqualTo(2);
    }

    @RepeatedTest(5)
    @DisplayName("added values: two answers noted at once each count once")
    void addedValuesRace() throws Exception {
        TaskState s = state();
        race(2, () -> {
            s.noteAdded(List.of("same", "own-" + Thread.currentThread().getId()));
            return Boolean.TRUE;
        });
        assertThat(s.addedCount()).isEqualTo(3);
    }

    @Test
    @DisplayName("the 'continue?' mirror names its question: a late close of an old question never clears a newer one")
    void budgetQuestion() {
        TaskState s = state();
        java.util.UUID q1 = java.util.UUID.randomUUID();
        java.util.UUID q2 = java.util.UUID.randomUUID();
        s.questionOpened(q1);
        assertThat(s.budgetQuestionPending()).isTrue();
        s.questionClosed(q1);
        assertThat(s.budgetQuestionPending()).isFalse();
        s.questionOpened(q2);
        s.questionClosed(q1); // the old question's late expiry
        assertThat(s.budgetQuestionPending()).as("the newer question still waits").isTrue();
        s.clearQuestion();
        assertThat(s.budgetQuestionPending()).isFalse();
        s.questionClosed(null);
        assertThat(s.isStopped()).isFalse();
        s.markStopped("loop");
        assertThat(s.isStopped()).isTrue();
        assertThat(s.grantAllowance()).isEqualTo(1);
        assertThat(s.grantAllowance()).isEqualTo(2);
        assertThat(s.allowanceGrants()).isEqualTo(2);
    }

    @Test
    @DisplayName("a question is closed by its id's value: the id from a fresh read of the hold is a different object")
    void budgetQuestionClosedByValue() {
        TaskState s = state();
        java.util.UUID opened = java.util.UUID.randomUUID();
        java.util.UUID readBack = java.util.UUID.fromString(opened.toString());
        assertThat(readBack).isEqualTo(opened).isNotSameAs(opened);
        s.questionOpened(opened);
        s.questionClosed(java.util.UUID.fromString(java.util.UUID.randomUUID().toString()));
        assertThat(s.budgetQuestionPending()).as("another question's id").isTrue();
        s.questionClosed(readBack);
        assertThat(s.budgetQuestionPending()).isFalse();
    }
}
