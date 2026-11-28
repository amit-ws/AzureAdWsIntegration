package com.ws.wsAgenticSecurityGateway.intent.service;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The per-person limit on new captures (intent-authZ MVP, piece 5 follow-up): one signed-in person can start at most
 * N new captures a minute, so nobody can keep the single local model busy and push other people into the fallback.
 */
class CaptureRateLimiterTest {

    @Test
    @DisplayName("up to the limit in a minute is allowed; one more is refused; a minute later it's allowed again")
    void slidingMinute() {
        CaptureRateLimiter limiter = new CaptureRateLimiter();
        long t0 = 1_000_000L;
        for (int i = 0; i < 3; i++) {
            assertThat(limiter.tryAcquire("p1", 3, t0 + i * 1000L)).as("capture %d", i + 1).isTrue();
        }
        assertThat(limiter.tryAcquire("p1", 3, t0 + 5000L)).as("4th within the minute").isFalse();
        assertThat(limiter.tryAcquire("p1", 3, t0 + 59_999L)).as("still within a minute of the first").isFalse();
        assertThat(limiter.tryAcquire("p1", 3, t0 + 60_000L)).as("the first has left the window").isTrue();
    }

    @Test
    @DisplayName("each person has their own allowance")
    void perPerson() {
        CaptureRateLimiter limiter = new CaptureRateLimiter();
        assertThat(limiter.tryAcquire("p1", 1, 0L)).isTrue();
        assertThat(limiter.tryAcquire("p1", 1, 1L)).isFalse();
        assertThat(limiter.tryAcquire("p2", 1, 2L)).isTrue();
    }

    @Test
    @DisplayName("a refused attempt doesn't use up allowance")
    void refusedDoesNotCount() {
        CaptureRateLimiter limiter = new CaptureRateLimiter();
        assertThat(limiter.tryAcquire("p1", 1, 0L)).isTrue();
        for (int i = 0; i < 50; i++) {
            limiter.tryAcquire("p1", 1, 1000L + i);
        }
        assertThat(limiter.tryAcquire("p1", 1, 60_000L)).isTrue();
    }

    @Test
    @DisplayName("parallel attempts never get past the limit")
    void parallel() throws InterruptedException {
        CaptureRateLimiter limiter = new CaptureRateLimiter();
        int threads = 32;
        AtomicInteger allowed = new AtomicInteger();
        ExecutorService pool = Executors.newFixedThreadPool(threads);
        CountDownLatch start = new CountDownLatch(1);
        for (int i = 0; i < threads; i++) {
            pool.submit(() -> {
                start.await();
                if (limiter.tryAcquire("p1", 10, 5000L)) {
                    allowed.incrementAndGet();
                }
                return null;
            });
        }
        start.countDown();
        pool.shutdown();
        assertThat(pool.awaitTermination(10, TimeUnit.SECONDS)).isTrue();
        assertThat(allowed.get()).isEqualTo(10);
    }

    @Test
    @DisplayName("a limit of zero or less means no limit")
    void zeroMeansNoLimit() {
        CaptureRateLimiter limiter = new CaptureRateLimiter();
        for (int i = 0; i < 100; i++) {
            assertThat(limiter.tryAcquire("p1", 0, i)).isTrue();
        }
    }
}
