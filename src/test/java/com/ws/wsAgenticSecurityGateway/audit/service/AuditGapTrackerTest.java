package com.ws.wsAgenticSecurityGateway.audit.service;

import com.ws.wsAgenticSecurityGateway.audit.config.AuditAsyncConfig;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.scheduling.concurrent.ThreadPoolTaskExecutor;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

/**
 * The records the gateway meant to write and couldn't are counted, with when and for which tenant, so a report covering
 * that time can say its records may be incomplete (M0b). The count is kept per minute, bounded in size and age.
 */
class AuditGapTrackerTest {

    private static final Instant T = Instant.parse("2026-12-12T10:15:30Z");

    @Test
    @DisplayName("losses in a window: one gap per reason and tenant, from the first minute to the last, oldest first")
    void gapsInAWindow() {
        AuditGapTracker gaps = new AuditGapTracker();
        gaps.noteDropped(AuditGapTracker.Reason.SAVE_FAILED, "acme", T);
        gaps.noteDropped(AuditGapTracker.Reason.SAVE_FAILED, "acme", T.plusSeconds(20));
        gaps.noteDropped(AuditGapTracker.Reason.SAVE_FAILED, "acme", T.plus(3, ChronoUnit.MINUTES));
        gaps.noteDropped(AuditGapTracker.Reason.QUEUE_FULL, "acme", T.minus(2, ChronoUnit.MINUTES));
        gaps.noteDropped(AuditGapTracker.Reason.SAVE_FAILED, "other", T);

        assertThat(gaps.total()).isEqualTo(5);
        assertThat(gaps.gapsBetween("acme", T.minus(1, ChronoUnit.HOURS), T.plus(1, ChronoUnit.HOURS)))
                .extracting(AuditGapTracker.Gap::reason, AuditGapTracker.Gap::count)
                .containsExactly(
                        org.assertj.core.groups.Tuple.tuple(AuditGapTracker.Reason.QUEUE_FULL, 1L),
                        org.assertj.core.groups.Tuple.tuple(AuditGapTracker.Reason.SAVE_FAILED, 3L));
        AuditGapTracker.Gap saves = gaps.gapsBetween("acme", T.minus(1, ChronoUnit.HOURS),
                T.plus(1, ChronoUnit.HOURS)).get(1);
        assertThat(saves.from()).isEqualTo(T.truncatedTo(ChronoUnit.MINUTES));
        assertThat(saves.to()).isEqualTo(T.plus(4, ChronoUnit.MINUTES).truncatedTo(ChronoUnit.MINUTES)
                .minusMillis(1));
    }

    @Test
    @DisplayName("only the window's minutes count, the partial first minute included; an empty or backwards window "
            + "has none")
    void windowEdges() {
        AuditGapTracker gaps = new AuditGapTracker();
        gaps.noteDropped(AuditGapTracker.Reason.SAVE_FAILED, "acme", T);
        assertThat(gaps.gapsBetween("acme", T.plusSeconds(10), T.plusSeconds(20))).hasSize(1);
        assertThat(gaps.gapsBetween("acme", T.plus(1, ChronoUnit.MINUTES), T.plus(2, ChronoUnit.MINUTES))).isEmpty();
        assertThat(gaps.gapsBetween("acme", T.minus(2, ChronoUnit.MINUTES), T.minus(1, ChronoUnit.MINUTES)))
                .isEmpty();
        assertThat(gaps.gapsBetween("acme", T, T.minusSeconds(1))).isEmpty();
        assertThat(gaps.gapsBetween("acme", null, T)).isEmpty();
    }

    @Test
    @DisplayName("a loss whose tenant isn't known counts for every tenant")
    void unknownTenant() {
        AuditGapTracker gaps = new AuditGapTracker();
        gaps.noteDropped(AuditGapTracker.Reason.QUEUE_FULL, null, T);
        gaps.noteDropped(AuditGapTracker.Reason.QUEUE_FULL, " ", T);
        assertThat(gaps.gapsBetween("acme", T, T.plusSeconds(1))).singleElement()
                .satisfies(g -> {
                    assertThat(g.tenant()).isEqualTo(AuditGapTracker.UNKNOWN_TENANT);
                    assertThat(g.count()).isEqualTo(2);
                });
        assertThat(gaps.gapsBetween("other", T, T.plusSeconds(1))).hasSize(1);
    }

    @Test
    @DisplayName("bounded: nothing older than the keep period, never more than the bucket cap; counting never throws")
    void bounded() {
        AuditGapTracker gaps = new AuditGapTracker();
        gaps.noteDropped(AuditGapTracker.Reason.SAVE_FAILED, "acme", T);
        gaps.noteDropped(AuditGapTracker.Reason.SAVE_FAILED, "acme", T.plus(AuditGapTracker.KEEP).plusSeconds(60));
        assertThat(gaps.gapsBetween("acme", T.minusSeconds(60), T.plusSeconds(60))).as("aged out").isEmpty();
        assertThat(gaps.total()).as("the total still counts it").isEqualTo(2);

        AuditGapTracker full = new AuditGapTracker();
        for (int i = 0; i <= AuditGapTracker.MAX_BUCKETS; i++) {
            full.noteDropped(AuditGapTracker.Reason.SAVE_FAILED, "t" + i, T);
        }
        assertThat(full.gapsBetween("t0", T, T.plusSeconds(1))).as("the oldest minute went first").isEmpty();
        assertThat(full.gapsBetween("t" + AuditGapTracker.MAX_BUCKETS, T, T.plusSeconds(1))).hasSize(1);
        assertThat(full.total()).isEqualTo(AuditGapTracker.MAX_BUCKETS + 1L);

        assertThatCode(() -> new AuditGapTracker().noteDropped(null, null, null)).doesNotThrowAnyException();
    }

    @Test
    @DisplayName("a record the full audit queue refuses is counted for the tenant it was submitted under")
    void fullQueue() throws Exception {
        AuditGapTracker gaps = new AuditGapTracker();
        ThreadPoolTaskExecutor executor = (ThreadPoolTaskExecutor) new AuditAsyncConfig().auditExecutor(gaps);
        CountDownLatch release = new CountDownLatch(1);
        Instant before = Instant.now();
        TenantContext.set("acme");
        try {
            int room = executor.getMaxPoolSize() + executor.getQueueCapacity();
            for (int i = 0; i < room; i++) {
                executor.execute(() -> {
                    try {
                        release.await(30, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                });
            }
            assertThat(gaps.total()).as("everything fit").isZero();
            executor.execute(() -> { });
            TenantContext.clear();
            MDC.put("wsTenant", "beta");
            executor.execute(() -> { });
        } finally {
            TenantContext.clear();
            MDC.remove("wsTenant");
            release.countDown();
            executor.shutdown();
        }
        Instant after = Instant.now().plus(Duration.ofMinutes(1));
        assertThat(gaps.total()).isEqualTo(2);
        assertThat(gaps.gapsBetween("acme", before, after)).singleElement().satisfies(g -> {
            assertThat(g.reason()).isEqualTo(AuditGapTracker.Reason.QUEUE_FULL);
            assertThat(g.tenant()).isEqualTo("acme");
        });
        assertThat(gaps.gapsBetween("beta", before, after)).singleElement()
                .satisfies(g -> assertThat(g.tenant()).as("the step's tenant, when no other is set").isEqualTo("beta"));
    }

    // ── Build order step 56: the counts are kept in the database ───────────────────────────────────────────

    /** The database's counts, in memory: added as they come, read back by tenant and minute. */
    static final class MemoryStore implements AuditGapTracker.Store {
        final java.util.List<AuditGapTracker.Count> rows = new java.util.ArrayList<>();
        volatile RuntimeException failAdd;
        volatile RuntimeException failRead;

        @Override
        public synchronized void add(AuditGapTracker.Count c) {
            if (failAdd != null) {
                throw failAdd;
            }
            rows.add(c);
        }

        @Override
        public synchronized java.util.List<AuditGapTracker.Count> between(java.util.Collection<String> tenants,
                                                                          Instant from, Instant to) {
            if (failRead != null) {
                throw failRead;
            }
            return rows.stream().filter(c -> tenants.contains(c.tenant()) && !c.minute().isBefore(from)
                    && !c.minute().isAfter(to)).toList();
        }
    }

    @Test
    @DisplayName("a flush moves the waiting counts to the database, once: reads then come from there, never twice")
    void flushStoresOnce() {
        AuditGapTracker gaps = new AuditGapTracker();
        MemoryStore store = new MemoryStore();
        gaps.setStore(store);
        gaps.noteDropped(AuditGapTracker.Reason.STEP_REFUSED, "acme", T);
        gaps.noteDropped(AuditGapTracker.Reason.STEP_REFUSED, "acme", T.plusSeconds(5));
        gaps.noteDropped(AuditGapTracker.Reason.ANSWER_REFUSED, null, T.plusSeconds(70));
        assertThat(gaps.waitingCount()).isEqualTo(3);

        assertThat(gaps.flush()).isEqualTo(2);
        assertThat(gaps.waitingCount()).isZero();
        assertThat(store.rows).extracting(AuditGapTracker.Count::reason, AuditGapTracker.Count::tenant,
                AuditGapTracker.Count::count).containsExactly(
                org.assertj.core.groups.Tuple.tuple(AuditGapTracker.Reason.STEP_REFUSED, "acme", 2L),
                org.assertj.core.groups.Tuple.tuple(AuditGapTracker.Reason.ANSWER_REFUSED,
                        AuditGapTracker.UNKNOWN_TENANT, 1L));
        assertThat(store.rows.get(0).firstAt()).isEqualTo(T);
        assertThat(store.rows.get(0).lastAt()).isEqualTo(T.plusSeconds(5));
        assertThat(gaps.flush()).as("nothing left to store").isZero();
        assertThat(store.rows).hasSize(2);

        gaps.noteDropped(AuditGapTracker.Reason.STEP_REFUSED, "acme", T.plusSeconds(10)); // the same minute as T
        assertThat(gaps.countsBetween("acme", T.minus(1, ChronoUnit.HOURS), T.plus(1, ChronoUnit.HOURS)))
                .as("stored and waiting added, per minute").extracting(AuditGapTracker.Count::reason,
                        AuditGapTracker.Count::count).containsExactly(
                        org.assertj.core.groups.Tuple.tuple(AuditGapTracker.Reason.STEP_REFUSED, 3L),
                        org.assertj.core.groups.Tuple.tuple(AuditGapTracker.Reason.ANSWER_REFUSED, 1L));
        assertThat(gaps.countsBetween("other", T.minus(1, ChronoUnit.HOURS), T.plus(1, ChronoUnit.HOURS)))
                .as("another tenant sees only the unknown one").extracting(AuditGapTracker.Count::tenant)
                .containsExactly(AuditGapTracker.UNKNOWN_TENANT);
    }

    @Test
    @DisplayName("a database that can't take the counts: they wait in memory, are still read, and go in later")
    void flushWaitsWhenDown() {
        AuditGapTracker gaps = new AuditGapTracker();
        MemoryStore store = new MemoryStore();
        gaps.setStore(store);
        gaps.noteDropped(AuditGapTracker.Reason.STEP_REFUSED, "acme", T);
        store.failAdd = new IllegalStateException("database down");
        assertThatCode(gaps::flush).doesNotThrowAnyException();
        assertThat(gaps.flush()).isZero();
        assertThat(gaps.waitingCount()).isEqualTo(1);
        store.failRead = new IllegalStateException("database down");
        assertThat(gaps.countsBetween("acme", T.minusSeconds(60), T.plusSeconds(60)))
                .extracting(AuditGapTracker.Count::count).containsExactly(1L);

        store.failAdd = null;
        store.failRead = null;
        assertThat(gaps.flush()).isEqualTo(1);
        assertThat(gaps.waitingCount()).isZero();
        assertThat(gaps.countsBetween("acme", T.minusSeconds(60), T.plusSeconds(60)))
                .extracting(AuditGapTracker.Count::count).containsExactly(1L);
        assertThat(gaps.total()).isEqualTo(1);
    }

    @Test
    @DisplayName("counts kept in the database outlive a restart; at shutdown the waiting ones are stored")
    void outlivesARestart() {
        MemoryStore store = new MemoryStore();
        AuditGapTracker before = new AuditGapTracker();
        before.setStore(store);
        before.noteDropped(AuditGapTracker.Reason.ANSWER_REFUSED, "acme", T);
        before.flushAtShutdown();
        assertThat(before.waitingCount()).isZero();

        AuditGapTracker after = new AuditGapTracker();
        after.setStore(store);
        assertThat(after.countsBetween("acme", T.minusSeconds(60), T.plusSeconds(60)))
                .extracting(AuditGapTracker.Count::reason, AuditGapTracker.Count::count)
                .containsExactly(org.assertj.core.groups.Tuple.tuple(AuditGapTracker.Reason.ANSWER_REFUSED, 1L));
        assertThat(after.gapsBetween("acme", T.minusSeconds(60), T.plusSeconds(60))).hasSize(1);
    }
}
