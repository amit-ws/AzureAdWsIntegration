package com.ws.wsAgenticSecurityGateway.protocol.a2a.capability;

import lombok.extern.slf4j.Slf4j;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ThreadLocalRandom;
import java.util.concurrent.TimeUnit;
import java.util.function.DoubleSupplier;

/**
 * Reads again, by itself, an agent card whose read failed (engine plan section 19, Step 40), with growing waits: the
 * first after about {@code first}, each next one about twice as long, never more than {@code most}, each a random
 * time between half its wait and the whole of it so that agents that failed together don't come back together (Google
 * SRE, "Handling Overload": exponential backoff with jitter). It keeps trying until a read works, the agent is removed,
 * or the gateway stops. At most one try is scheduled per agent: scheduling another replaces it.
 */
@Slf4j
final class AgentCardRetrier {

    /** What one scheduled try reads. */
    record Target(String tenant, String agentId, String agentName, String baseUrl) {
    }

    /** Reads a card again; called on the retrier's own thread. */
    interface Reader {
        void retry(Target target);
    }

    private final ScheduledExecutorService scheduler;
    private final Duration first;
    private final Duration most;
    private final DoubleSupplier random;
    private final Map<String, ScheduledFuture<?>> pending = new ConcurrentHashMap<>();
    private volatile Reader reader;

    AgentCardRetrier(ScheduledExecutorService scheduler, Duration first, Duration most, DoubleSupplier random) {
        this.scheduler = scheduler;
        this.first = first.isNegative() || first.isZero() ? Duration.ofSeconds(1) : first;
        this.most = most.compareTo(this.first) < 0 ? this.first : most;
        this.random = random;
    }

    /** The retrier the gateway uses: one daemon thread for every agent. */
    static AgentCardRetrier onOwnThread(Duration first, Duration most) {
        ScheduledExecutorService thread = Executors.newSingleThreadScheduledExecutor(r -> {
            Thread t = new Thread(r, "a2a-card-retry");
            t.setDaemon(true);
            return t;
        });
        return new AgentCardRetrier(thread, first, most, () -> ThreadLocalRandom.current().nextDouble());
    }

    void reader(Reader reader) {
        this.reader = reader;
    }

    /**
     * Schedules the next try for an agent whose reads failed {@code failures} times in a row, replacing any try already
     * scheduled for it; returns when it runs, or null when it couldn't be scheduled (the gateway is stopping).
     */
    Instant schedule(Target target, int failures, Instant now) {
        Duration wait = wait(failures, first, most, random.getAsDouble());
        ScheduledFuture<?> next;
        try {
            next = scheduler.schedule(() -> run(target), wait.toMillis(), TimeUnit.MILLISECONDS);
        } catch (RejectedExecutionException e) {
            return null;
        }
        ScheduledFuture<?> before = pending.put(target.agentName(), next);
        if (before != null && before != next) {
            before.cancel(false);
        }
        return now.plus(wait);
    }

    /** No more tries for the agent (its card was read, or it was removed). */
    void stop(String agentName) {
        ScheduledFuture<?> before = agentName == null ? null : pending.remove(agentName);
        if (before != null) {
            before.cancel(false);
        }
    }

    boolean scheduled(String agentName) {
        ScheduledFuture<?> f = pending.get(agentName);
        return f != null && !f.isDone();
    }

    private void run(Target target) {
        Reader r = reader;
        if (r == null) {
            return;
        }
        try {
            r.retry(target);
        } catch (RuntimeException e) {
            log.warn("Reading agent '{}''s card again failed: {}", target.agentName(), e.getMessage());
        }
    }

    void shutdown() {
        scheduler.shutdownNow();
    }

    /**
     * The wait before the try that follows {@code failures} failed tries in a row (at least 1): {@code first} doubled
     * once per earlier failure, capped at {@code most}, then a random point between half of it and all of it.
     */
    static Duration wait(int failures, Duration first, Duration most, double random) {
        long firstMs = Math.max(1, first.toMillis());
        long mostMs = Math.max(firstMs, most.toMillis());
        int doublings = Math.max(0, Math.min(failures - 1, 40));
        long base = firstMs;
        for (int i = 0; i < doublings && base < mostMs; i++) {
            base = base * 2;
        }
        base = Math.min(base, mostMs);
        double r = Math.max(0.0, Math.min(1.0, random));
        long half = base / 2;
        return Duration.ofMillis(half + Math.round((base - half) * r));
    }
}
