package com.ws.wsAgenticSecurityGateway.intent.model;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.RepeatedTest;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A request's stop and its refusal count (engine plan M1): the first stop's reason is the one kept, whoever stops it
 * later; refusals are counted per request and stay exact under parallel agents.
 */
class TaskStateStopAndRefusalsTest {

    private static TaskState state() {
        return new TaskState(true, Instant.now().plusSeconds(900));
    }

    @Test
    @DisplayName("the first stop wins: its code is kept, later stops report false and change nothing")
    void firstStopCodeKept() {
        TaskState s = state();
        assertThat(s.isStopped()).isFalse();
        assertThat(s.stopCode()).isNull();
        assertThat(s.markStopped("loop")).isTrue();
        assertThat(s.markStopped("stopped by the person")).isFalse();
        assertThat(s.isStopped()).isTrue();
        assertThat(s.stopCode()).isEqualTo("loop");

        TaskState noCode = state();
        assertThat(noCode.markStopped(null)).isTrue();
        assertThat(noCode.isStopped()).as("stopped, with no reason given").isTrue();
        assertThat(noCode.stopCode()).isNull();
        assertThat(noCode.markStopped("loop")).isFalse();
    }

    @Test
    @DisplayName("refusals belong to one request: another request's refusals don't add to it")
    void refusalCountIsPerRequest() {
        TaskState a = state();
        TaskState b = state();
        assertThat(a.recordRefusal()).isEqualTo(1);
        assertThat(a.recordRefusal()).isEqualTo(2);
        assertThat(b.recordRefusal()).isEqualTo(1);
        assertThat(a.refusals()).isEqualTo(2);
        assertThat(b.refusals()).isEqualTo(1);
    }

    @RepeatedTest(5)
    @DisplayName("parallel refusals: every one is counted once, and exactly one of them sees the limit reached")
    void refusalCountSafeAcrossThreads() throws Exception {
        TaskState s = state();
        int threads = 40;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<Integer>> futures = new ArrayList<>();
        for (int i = 0; i < threads; i++) {
            futures.add(pool.submit(() -> {
                start.await();
                return s.recordRefusal();
            }));
        }
        start.countDown();
        List<Integer> seen = new ArrayList<>();
        for (Future<Integer> f : futures) {
            seen.add(f.get());
        }
        pool.shutdown();
        assertThat(seen).doesNotHaveDuplicates().hasSize(threads);
        assertThat(s.refusals()).isEqualTo(threads);
        assertThat(seen.stream().filter(n -> n == 30)).as("the one that reached a limit of 30").hasSize(1);
    }
}
