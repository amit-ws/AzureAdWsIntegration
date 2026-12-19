package com.ws.wsAgenticSecurityGateway.protocol.a2a.capability;

import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Reading a card again after a failed read (engine plan Step 40): waits that double from the first to a cap, each a
 * random point between half of it and all of it ("equal jitter"), one pending try per agent, and none once stopped.
 */
class AgentCardRetrierTest {

    private static final Duration FIRST = Duration.ofSeconds(5);
    private static final Duration MOST = Duration.ofSeconds(300);

    @Test
    void waitsDoubleUpToTheCapWithEqualJitter() {
        assertThat(AgentCardRetrier.wait(1, FIRST, MOST, 1.0)).isEqualTo(Duration.ofSeconds(5));
        assertThat(AgentCardRetrier.wait(1, FIRST, MOST, 0.0)).isEqualTo(Duration.ofMillis(2500));
        assertThat(AgentCardRetrier.wait(2, FIRST, MOST, 1.0)).isEqualTo(Duration.ofSeconds(10));
        assertThat(AgentCardRetrier.wait(3, FIRST, MOST, 1.0)).isEqualTo(Duration.ofSeconds(20));
        assertThat(AgentCardRetrier.wait(7, FIRST, MOST, 1.0)).isEqualTo(Duration.ofSeconds(300));
        assertThat(AgentCardRetrier.wait(1000, FIRST, MOST, 1.0)).isEqualTo(Duration.ofSeconds(300));
        assertThat(AgentCardRetrier.wait(1000, FIRST, MOST, 0.0)).isEqualTo(Duration.ofSeconds(150));
        assertThat(AgentCardRetrier.wait(0, FIRST, MOST, 1.0)).isEqualTo(Duration.ofSeconds(5));
        for (int failures = 1; failures < 12; failures++) {
            for (double r : new double[]{0.0, 0.3, 0.7, 1.0, -1.0, 2.0}) {
                Duration w = AgentCardRetrier.wait(failures, FIRST, MOST, r);
                assertThat(w).isBetween(Duration.ofMillis(2500), MOST);
            }
        }
    }

    @Test
    void oneTryIsPendingPerAgentAndAStopCancelsIt() {
        ManualScheduler scheduler = new ManualScheduler();
        AgentCardRetrier retrier = new AgentCardRetrier(scheduler, FIRST, MOST, () -> 1.0);
        List<String> read = new ArrayList<>();
        retrier.reader(t -> read.add(t.agentName()));
        Instant now = Instant.parse("2026-12-20T10:00:00Z");
        AgentCardRetrier.Target news = new AgentCardRetrier.Target("t", "id", "news", "http://news");

        assertThat(retrier.schedule(news, 1, now)).isEqualTo(now.plusSeconds(5));
        assertThat(retrier.schedule(news, 2, now)).isEqualTo(now.plusSeconds(10));
        assertThat(scheduler.waiting()).hasSize(1);
        assertThat(scheduler.waiting().get(0).delayMs).isEqualTo(10_000);
        assertThat(retrier.scheduled("news")).isTrue();

        retrier.stop("news");
        assertThat(retrier.scheduled("news")).isFalse();
        assertThat(scheduler.runNext()).isFalse();
        assertThat(read).isEmpty();

        retrier.schedule(news, 1, now);
        assertThat(scheduler.runNext()).isTrue();
        assertThat(read).containsExactly("news");
    }

    @Test
    void aReaderThatFailsNeverStopsTheRetrier() {
        ManualScheduler scheduler = new ManualScheduler();
        AgentCardRetrier retrier = new AgentCardRetrier(scheduler, FIRST, MOST, () -> 1.0);
        retrier.reader(t -> {
            throw new IllegalStateException("broken");
        });
        retrier.schedule(new AgentCardRetrier.Target("t", "id", "news", "http://news"), 1, Instant.now());
        assertThat(scheduler.runNext()).isTrue();
        retrier.schedule(new AgentCardRetrier.Target("t", "id", "news", "http://news"), 2, Instant.now());
        assertThat(scheduler.waiting()).hasSize(1);
    }

    @Test
    void nothingIsScheduledOnceTheGatewayStops() {
        ManualScheduler scheduler = new ManualScheduler();
        AgentCardRetrier retrier = new AgentCardRetrier(scheduler, FIRST, MOST, () -> 1.0);
        retrier.shutdown();
        assertThat(retrier.schedule(new AgentCardRetrier.Target("t", "id", "news", "http://news"), 1, Instant.now()))
                .isNull();
    }

    @Test
    void aZeroOrNegativeFirstWaitBecomesOneSecond() {
        ManualScheduler scheduler = new ManualScheduler();
        AgentCardRetrier retrier = new AgentCardRetrier(scheduler, Duration.ZERO, Duration.ZERO, () -> 1.0);
        Instant now = Instant.parse("2026-12-20T10:00:00Z");
        assertThat(retrier.schedule(new AgentCardRetrier.Target("t", "id", "a", "http://a"), 5, now))
                .isEqualTo(now.plusSeconds(1));
    }
}
