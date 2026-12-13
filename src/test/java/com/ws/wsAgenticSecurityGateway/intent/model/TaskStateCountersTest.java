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
    @DisplayName("held companies: shared by two steps, one released and one sent, it stays counted")
    void heldShared() {
        TaskState s = state();
        Set<String> a = s.reserveTargets(List.of("f"), 10);
        Set<String> b = s.reserveTargets(List.of(" F "), 10);
        assertThat(a).containsExactly("F");
        assertThat(b).containsExactly("F");
        assertThat(s.targetsInUse()).isEqualTo(1);
        s.releaseTargets(a);
        assertThat(s.targetsInUse()).as("still held by the other step").isEqualTo(1);
        s.commitTargets(b);
        assertThat(s.distinctTargetCount()).isEqualTo(1);
        assertThat(s.targetsInUse()).isEqualTo(1);
    }

    @Test
    @DisplayName("held companies: releasing gives the room back; committing an admitted one holds nothing")
    void heldReleaseAndAdmitted() {
        TaskState s = state();
        Set<String> held = s.reserveTargets(List.of("F", "GM"), 10);
        s.releaseTargets(held);
        assertThat(s.targetsInUse()).isZero();
        assertThat(s.admitTargets(List.of("F"), 10)).isTrue();
        assertThat(s.reserveTargets(List.of("F"), 10)).as("already counted for good").isEmpty();
        assertThat(s.reserveTargets(List.of(" ", ""), 10)).as("blanks name no one").isEmpty();
    }

    @RepeatedTest(5)
    @DisplayName("held companies: with 9 counted, two parallel steps each with a new company: exactly one fits")
    void heldLimitRace() throws Exception {
        TaskState s = state();
        for (int i = 0; i < 9; i++) {
            s.admitTargets(List.of("C" + i), 10);
        }
        List<Set<String>> results = race(2, () -> s.reserveTargets(List.of("NEW" + Thread.currentThread().getId()), 10));
        assertThat(results.stream().filter(r -> r != null)).hasSize(1);
        assertThat(s.targetsInUse()).isEqualTo(10);
    }

    @Test
    @DisplayName("admitTargets keeps its piece-3 behaviour: all or nothing, trimmed, upper case, blanks don't count")
    void admitUnchanged() {
        TaskState s = state();
        assertThat(s.admitTargets(List.of(" tsla ", "", "F"), 2)).isTrue();
        assertThat(s.distinctTargetCount()).isEqualTo(2);
        assertThat(s.admitTargets(List.of("TSLA", "GM"), 2)).isFalse();
        assertThat(s.distinctTargetCount()).isEqualTo(2);
        assertThat(s.admitTarget("tsla", 2)).isTrue();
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
