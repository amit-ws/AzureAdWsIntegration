package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Per-task state kept in memory (intent-authZ MVP, piece 3): the outside-content flag, the per-call counters for the
 * loop rule, and the distinct targets of an open task. Agents call in parallel, so every update must be atomic, and a
 * missing value must never loosen a check.
 */
class TaskStateRegistryTest {

    private static final Instant NOW = Instant.parse("2026-11-28T10:00:00Z");

    private static IntentProperties props() {
        return new IntentProperties();
    }

    @Test
    @DisplayName("a registered task starts clean: known, no outside content, no counts, no targets")
    void registeredStartsClean() {
        TaskStateRegistry registry = new TaskStateRegistry(props());
        UUID id = UUID.randomUUID();
        TaskState s = registry.register(id, NOW.plusSeconds(900));
        assertThat(s.isKnown()).isTrue();
        assertThat(s.outsideContentRead()).isFalse();
        assertThat(s.sentCount("k")).isZero();
        assertThat(s.distinctTargetCount()).isZero();
        assertThat(registry.get(id, NOW.plusSeconds(900))).isSameAs(s);
    }

    @Test
    @DisplayName("registering twice keeps the existing state")
    void registerTwiceKeepsState() {
        TaskStateRegistry registry = new TaskStateRegistry(props());
        UUID id = UUID.randomUUID();
        TaskState s = registry.register(id, NOW.plusSeconds(900));
        s.recordSent("k");
        assertThat(registry.register(id, NOW.plusSeconds(900))).isSameAs(s);
        assertThat(s.sentCount("k")).isEqualTo(1);
    }

    @Test
    @DisplayName("state that was lost (e.g. after a restart) is unknown, and counts as outside content already read")
    void unknownStateFailsSafe() {
        TaskStateRegistry registry = new TaskStateRegistry(props());
        TaskState s = registry.get(UUID.randomUUID(), NOW.plusSeconds(900));
        assertThat(s.isKnown()).isFalse();
        assertThat(s.outsideContentRead()).isTrue();
        assertThat(s.sentCount("k")).isZero();
    }

    @Test
    @DisplayName("the outside-content flag can only be switched on, and keeps the first source")
    void outsideContentMonotone() {
        TaskState s = new TaskStateRegistry(props()).register(UUID.randomUUID(), NOW.plusSeconds(900));
        s.markOutsideContentRead("srv_news");
        s.markOutsideContentRead("srv_other");
        assertThat(s.outsideContentRead()).isTrue();
        assertThat(s.outsideContentSource()).contains("srv_news");
    }

    @Test
    @DisplayName("sent counters are per call and atomic under parallel calls")
    void sentCountersAtomic() throws InterruptedException {
        TaskState s = new TaskStateRegistry(props()).register(UUID.randomUUID(), NOW.plusSeconds(900));
        assertThat(s.recordSent("a")).isEqualTo(1);
        assertThat(s.recordSent("a")).isEqualTo(2);
        assertThat(s.recordSent("b")).isEqualTo(1);

        int threads = 8, perThread = 1000;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch start = new CountDownLatch(1);
        for (int t = 0; t < threads; t++) {
            pool.submit(() -> {
                start.await();
                for (int i = 0; i < perThread; i++) {
                    s.recordSent("c");
                }
                return null;
            });
        }
        start.countDown();
        pool.shutdown();
        assertThat(pool.awaitTermination(10, TimeUnit.SECONDS)).isTrue();
        assertThat(s.sentCount("c")).isEqualTo(threads * perThread);
        assertThat(s.sentCount("a")).isEqualTo(2);
    }

    @Test
    @DisplayName("a reserved count can be given back (a call held or denied after reserving), never below zero")
    void releaseSent() {
        TaskState s = new TaskStateRegistry(props()).register(UUID.randomUUID(), NOW.plusSeconds(900));
        assertThat(s.recordSent("a")).isEqualTo(1);
        assertThat(s.recordSent("a")).isEqualTo(2);
        s.releaseSent("a");
        assertThat(s.sentCount("a")).isEqualTo(1);
        s.releaseSent("a");
        s.releaseSent("a");
        s.releaseSent("never-sent");
        assertThat(s.sentCount("a")).isZero();
        assertThat(s.sentCount("never-sent")).isZero();
        assertThat(s.recordSent("a")).isEqualTo(1);
    }

    @Test
    @DisplayName("a list of targets is admitted all or nothing, so a refused list uses up no room")
    void admitTargetsAllOrNothing() {
        TaskState s = new TaskStateRegistry(props()).register(UUID.randomUUID(), NOW.plusSeconds(900));
        assertThat(s.admitTargets(java.util.List.of("AAA", "BBB"), 3)).isTrue();
        assertThat(s.admitTargets(java.util.List.of("CCC", "DDD"), 3)).as("would make 4").isFalse();
        assertThat(s.distinctTargetCount()).as("nothing from the refused list was kept").isEqualTo(2);
        assertThat(s.admitTargets(java.util.List.of("aaa", " CCC ", "CCC", ""), 3))
                .as("one new target, repeats and blanks don't count").isTrue();
        assertThat(s.distinctTargetCount()).isEqualTo(3);
        assertThat(s.admitTargets(java.util.List.of(), 3)).isTrue();
        assertThat(s.admitTargets(java.util.List.of("AAA", "BBB", "CCC"), 3)).as("all already admitted").isTrue();
    }

    @Test
    @DisplayName("open-task targets: admitted up to the limit; repeats, case and spacing don't count twice; blank counts 0")
    void admitTargets() {
        TaskState s = new TaskStateRegistry(props()).register(UUID.randomUUID(), NOW.plusSeconds(900));
        assertThat(s.admitTarget("AAA", 3)).isTrue();
        assertThat(s.admitTarget("BBB", 3)).isTrue();
        assertThat(s.admitTarget("CCC", 3)).isTrue();
        assertThat(s.admitTarget("DDD", 3)).as("the 4th distinct target is refused").isFalse();
        assertThat(s.admitTarget("AAA", 3)).as("already admitted").isTrue();
        assertThat(s.admitTarget("aaa", 3)).as("case doesn't make a new target").isTrue();
        assertThat(s.admitTarget(" BBB ", 3)).as("spacing doesn't make a new target").isTrue();
        assertThat(s.admitTarget("  ", 3)).as("a blank target names no one").isTrue();
        assertThat(s.distinctTargetCount()).isEqualTo(3);
    }

    @Test
    @DisplayName("parallel admissions never go over the limit")
    void admitTargetsAtomic() throws InterruptedException {
        TaskState s = new TaskStateRegistry(props()).register(UUID.randomUUID(), NOW.plusSeconds(900));
        int threads = 16;
        AtomicInteger admitted = new AtomicInteger();
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch start = new CountDownLatch(1);
        for (int t = 0; t < threads; t++) {
            String target = "T" + t;
            pool.submit(() -> {
                start.await();
                if (s.admitTarget(target, 10)) {
                    admitted.incrementAndGet();
                }
                return null;
            });
        }
        start.countDown();
        pool.shutdown();
        assertThat(pool.awaitTermination(10, TimeUnit.SECONDS)).isTrue();
        assertThat(admitted.get()).isEqualTo(10);
        assertThat(s.distinctTargetCount()).isEqualTo(10);
    }

    @Test
    @DisplayName("state is evicted only after the task expiry plus the approval window plus the token lifetime")
    void eviction() {
        IntentProperties p = props();
        TaskStateRegistry registry = new TaskStateRegistry(p);
        UUID id = UUID.randomUUID();
        Instant exp = NOW.plusSeconds(900);
        registry.register(id, exp);
        Instant keepUntil = exp.plus(p.getApprovalTtl()).plus(Duration.ofSeconds(com.ws.wsAgenticSecurityGateway.sts.service.StsService.TOKEN_SECONDS));

        assertThat(registry.evictExpired(keepUntil.minusSeconds(1))).isZero();
        assertThat(registry.size()).isEqualTo(1);
        assertThat(registry.evictExpired(keepUntil)).isEqualTo(1);
        assertThat(registry.size()).isZero();
    }

    @Test
    @DisplayName("the scheduled sweep does nothing while background jobs are off, whatever the intent state")
    void sweepOffDoesNothing() {
        IntentProperties p = props();
        p.setBackgroundJobs(false);
        TaskStateRegistry registry = new TaskStateRegistry(p);
        registry.register(UUID.randomUUID(), Instant.EPOCH);
        registry.sweep();
        assertThat(registry.size()).isEqualTo(1);
    }
}
