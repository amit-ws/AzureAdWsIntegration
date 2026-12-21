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
    @DisplayName("a registered task starts clean: known, no outside content, no counts, no values added")
    void registeredStartsClean() {
        TaskStateRegistry registry = new TaskStateRegistry(props());
        UUID id = UUID.randomUUID();
        TaskState s = registry.register(id, NOW.plusSeconds(900));
        assertThat(s.isKnown()).isTrue();
        assertThat(s.outsideContentRead()).isFalse();
        assertThat(s.sentCount("k")).isZero();
        assertThat(s.addedCount()).isZero();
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
    @DisplayName("values added to a request (build order step 69) are kept with its state, counted once each")
    void addedValuesKeptWithState() {
        TaskStateRegistry registry = new TaskStateRegistry(props());
        UUID id = UUID.randomUUID();
        TaskState s = registry.register(id, NOW.plusSeconds(900));
        s.noteAdded(java.util.List.of("AAA", "BBB", "AAA"));
        assertThat(registry.find(id)).containsSame(s);
        assertThat(registry.find(id).orElseThrow().addedCount()).isEqualTo(2);
    }

    @Test
    @DisplayName("parallel answers adding values never lose one")
    void addedValuesAtomic() throws InterruptedException {
        TaskState s = new TaskStateRegistry(props()).register(UUID.randomUUID(), NOW.plusSeconds(900));
        int threads = 16;
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch start = new CountDownLatch(1);
        for (int t = 0; t < threads; t++) {
            String value = "T" + t;
            pool.submit(() -> {
                start.await();
                s.noteAdded(java.util.List.of(value));
                return null;
            });
        }
        start.countDown();
        pool.shutdown();
        assertThat(pool.awaitTermination(10, TimeUnit.SECONDS)).isTrue();
        assertThat(s.addedCount()).isEqualTo(threads);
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
