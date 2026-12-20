package com.ws.wsAgenticSecurityGateway.audit.service;

import jakarta.annotation.PreDestroy;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Counts the audit records the gateway meant to write and couldn't, with when it happened, so a report covering that
 * time can say its records may be incomplete instead of reading as complete, and an administrator can see how many
 * (NIST SP 800-53 AU-5: a failed audit write must be visible).
 *
 * <p>The counts are kept in the database, per minute, tenant and reason, so they outlive a restart (build order step
 * 56). A loss is counted in memory first, at once and without touching the database, since the database may be what
 * failed. A flush every few seconds, and one at shutdown, adds those counts to the stored ones and forgets each only
 * once it is stored; a count that can't be stored yet waits and is tried again, and every read adds what still waits.
 * At most {@value #MAX_BUCKETS} minutes wait, and nothing older than {@link #KEEP}; the oldest go first (they still
 * count in {@link #total()}, and each loss has its own line in the log). A loss whose tenant isn't known is filed under
 * {@value #UNKNOWN_TENANT} and counts for every tenant.
 */
@Slf4j
@Component
public class AuditGapTracker {

    /** Why a record was lost. */
    public enum Reason {
        /** The audit queue was full, so the record was never handed to the database. */
        QUEUE_FULL,
        /** The database refused or failed the write. */
        SAVE_FAILED,
        /** A request's run couldn't be saved, so its records can't be joined into one run. */
        RUN_SAVE_FAILED,
        /** A step's decision record couldn't be saved before it ran, so the step was refused (build order step 56). */
        STEP_REFUSED,
        /** An approval answer's record couldn't be saved with it, so the answer wasn't used (build order step 56). */
        ANSWER_REFUSED
    }

    /** Lost records of one reason in one window: how many, from the first to the last. */
    public record Gap(Reason reason, String tenant, Instant from, Instant to, long count) {}

    /** The losses of one minute, one tenant and one reason, with the first and the last of them. */
    public record Count(String tenant, Instant minute, Reason reason, long count, Instant firstAt, Instant lastAt) {}

    /** Where the counts are kept: the database in the gateway (JpaAuditGapStore). */
    public interface Store {

        /** Adds this count to the stored one for its minute, tenant and reason (made when there's none). Throws. */
        void add(Count count);

        /** The stored counts of these tenants whose minute is from {@code from} to {@code to}, both included. Throws. */
        List<Count> between(Collection<String> tenants, Instant from, Instant to);
    }

    static final int MAX_BUCKETS = 50_000;
    static final Duration KEEP = Duration.ofDays(30);
    public static final String UNKNOWN_TENANT = "(unknown)";

    private record Key(Instant minute, String tenant, Reason reason) {}

    /** Losses of one minute, tenant and reason that aren't stored yet. Guarded by {@link #lock}. */
    private static final class Waiting {
        long count;
        Instant firstAt;
        Instant lastAt;
    }

    private static final Comparator<Key> ORDER = Comparator.comparing(Key::minute)
            .thenComparing(Key::tenant)
            .thenComparing(Key::reason);

    /** Guards {@link #waiting}; never held while the database is used, so counting never waits for it. */
    private final Object lock = new Object();
    /** Held while a count moves from memory to the database, and while a read adds the two, so none counts twice. */
    private final Object moving = new Object();
    private final TreeMap<Key, Waiting> waiting = new TreeMap<>(ORDER);
    /** Every record lost since the gateway started, kept apart so forgetting old minutes never lowers it. */
    private final AtomicLong lost = new AtomicLong();
    private volatile Store store;

    /** Where the counts are kept. Without one (tests), they are kept in memory only. */
    @Autowired(required = false)
    public void setStore(Store store) {
        this.store = store;
    }

    /** One record lost. Never throws, and never waits for the database. */
    public void noteDropped(Reason reason, String tenant, Instant at) {
        try {
            Instant when = at != null ? at : Instant.now();
            Key key = new Key(when.truncatedTo(ChronoUnit.MINUTES), tenantOrUnknown(tenant),
                    reason != null ? reason : Reason.SAVE_FAILED);
            synchronized (lock) {
                Waiting w = waiting.computeIfAbsent(key, k -> new Waiting());
                w.count++;
                w.firstAt = w.firstAt == null || when.isBefore(w.firstAt) ? when : w.firstAt;
                w.lastAt = w.lastAt == null || when.isAfter(w.lastAt) ? when : w.lastAt;
                trim(when);
            }
            lost.incrementAndGet();
        } catch (RuntimeException e) {
            // Counting must never add a failure to the one being counted.
        }
    }

    /** Every few seconds ({@code ws.gateway.audit.gap-flush-ms}): stores the counts waiting in memory. */
    @Scheduled(fixedDelayString = "${ws.gateway.audit.gap-flush-ms:10000}",
            initialDelayString = "${ws.gateway.audit.gap-flush-ms:10000}")
    void scheduledFlush() {
        flush();
    }

    /**
     * Stores the counts waiting in memory, oldest first; each is forgotten only once stored. Stops at the first that
     * can't be stored (the database is likely down): it and the rest are tried again next time. Returns how many
     * counts were stored. Never throws.
     */
    public int flush() {
        Store s = store;
        if (s == null) {
            return 0;
        }
        List<Count> todo = new ArrayList<>();
        synchronized (lock) {
            for (Map.Entry<Key, Waiting> e : waiting.entrySet()) {
                Waiting w = e.getValue();
                todo.add(new Count(e.getKey().tenant(), e.getKey().minute(), e.getKey().reason(), w.count, w.firstAt,
                        w.lastAt));
            }
        }
        int stored = 0;
        for (Count c : todo) {
            synchronized (moving) {
                try {
                    s.add(c);
                } catch (RuntimeException e) {
                    log.warn("Lost-record counts couldn't be stored yet ({}); {} minute(s) of them wait and will be "
                            + "tried again", e.getClass().getSimpleName(), todo.size() - stored);
                    return stored;
                }
                synchronized (lock) {
                    Key key = new Key(c.minute(), c.tenant(), c.reason());
                    Waiting w = waiting.get(key);
                    if (w != null) {
                        w.count -= c.count();
                        if (w.count <= 0) {
                            waiting.remove(key);
                        }
                    }
                }
            }
            stored++;
        }
        return stored;
    }

    @PreDestroy
    void flushAtShutdown() {
        int left = flush();
        long still = waitingCount();
        if (still > 0) {
            log.error("{} lost-record count(s) couldn't be stored before the gateway stopped; the log has a line for "
                    + "each loss", still);
        } else if (left > 0) {
            log.info("Lost-record counts stored before the gateway stopped");
        }
    }

    /**
     * The losses for this tenant (and those whose tenant isn't known) in the minutes from {@code from} to {@code to},
     * stored and waiting, one gap per reason and tenant, oldest first. Empty when nothing was lost.
     */
    public List<Gap> gapsBetween(String tenant, Instant from, Instant to) {
        Map<String, Gap> merged = new LinkedHashMap<>();
        for (Count c : countsBetween(tenant, from, to)) {
            Instant end = c.minute().plus(1, ChronoUnit.MINUTES).minusMillis(1);
            merged.merge(c.reason() + "|" + c.tenant(), new Gap(c.reason(), c.tenant(), c.minute(), end, c.count()),
                    (a, b) -> new Gap(a.reason(), a.tenant(), a.from().isBefore(b.from()) ? a.from() : b.from(),
                            a.to().isAfter(b.to()) ? a.to() : b.to(), a.count() + b.count()));
        }
        List<Gap> out = new ArrayList<>(merged.values());
        out.sort(Comparator.comparing(Gap::from).thenComparing(Gap::reason));
        return out;
    }

    /**
     * The losses for this tenant (and those whose tenant isn't known) in the minutes from {@code from} to {@code to},
     * one per minute, tenant and reason: what is stored plus what still waits. When the stored counts can't be read,
     * only the waiting ones (the database is likely what failed).
     */
    public List<Count> countsBetween(String tenant, Instant from, Instant to) {
        if (from == null || to == null || to.isBefore(from)) {
            return List.of();
        }
        Instant first = from.truncatedTo(ChronoUnit.MINUTES);
        List<String> tenants = tenant != null && !tenant.isBlank() && !UNKNOWN_TENANT.equals(tenant)
                ? List.of(tenant, UNKNOWN_TENANT) : List.of(UNKNOWN_TENANT);
        Map<Key, Count> merged = new TreeMap<>(ORDER);
        synchronized (moving) {
            Store s = store;
            if (s != null) {
                try {
                    for (Count c : s.between(tenants, first, to)) {
                        merged.merge(new Key(c.minute(), c.tenant(), c.reason()), c, AuditGapTracker::sum);
                    }
                } catch (RuntimeException e) {
                    log.warn("Stored lost-record counts couldn't be read ({}); showing those not yet stored",
                            e.getClass().getSimpleName());
                }
            }
            synchronized (lock) {
                for (Map.Entry<Key, Waiting> e : waiting.entrySet()) {
                    Key k = e.getKey();
                    if (k.minute().isBefore(first) || k.minute().isAfter(to) || !tenants.contains(k.tenant())) {
                        continue;
                    }
                    Waiting w = e.getValue();
                    merged.merge(k, new Count(k.tenant(), k.minute(), k.reason(), w.count, w.firstAt, w.lastAt),
                            AuditGapTracker::sum);
                }
            }
        }
        return new ArrayList<>(merged.values());
    }

    /** Every record lost since the gateway started, including those in minutes no longer kept. */
    public long total() {
        return lost.get();
    }

    /** How many lost records are counted in memory and not stored yet. */
    public long waitingCount() {
        synchronized (lock) {
            long n = 0;
            for (Waiting w : waiting.values()) {
                n += w.count;
            }
            return n;
        }
    }

    private static Count sum(Count a, Count b) {
        return new Count(a.tenant(), a.minute(), a.reason(), a.count() + b.count(), earlier(a.firstAt(), b.firstAt()),
                later(a.lastAt(), b.lastAt()));
    }

    private static Instant earlier(Instant a, Instant b) {
        return a == null ? b : b == null ? a : a.isBefore(b) ? a : b;
    }

    private static Instant later(Instant a, Instant b) {
        return a == null ? b : b == null ? a : a.isAfter(b) ? a : b;
    }

    private static String tenantOrUnknown(String tenant) {
        return tenant != null && !tenant.isBlank() ? tenant : UNKNOWN_TENANT;
    }

    /** Forgets the oldest waiting minutes first: those past the keep period, then any over the cap. Under the lock. */
    private void trim(Instant now) {
        Instant oldest = now.minus(KEEP);
        while (!waiting.isEmpty()) {
            Map.Entry<Key, Waiting> first = waiting.firstEntry();
            if (waiting.size() <= MAX_BUCKETS && !first.getKey().minute().isBefore(oldest)) {
                return;
            }
            waiting.pollFirstEntry();
            log.warn("{} lost-record count(s) of {} were forgotten before they could be stored", first.getValue().count,
                    first.getKey().minute());
        }
    }
}
