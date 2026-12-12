package com.ws.wsAgenticSecurityGateway.audit.service;

import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentSkipListMap;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Counts the audit records the gateway meant to write and couldn't, with when it happened, so a report covering that
 * time can say its records may be incomplete instead of reading as complete (NIST SP 800-53 AU-5: a failed audit write
 * must be visible).
 *
 * <p>Counts are kept per minute, tenant and reason, in memory only: a restart starts a fresh count, and the gateway's
 * startup line in its log marks that point. At most {@value #MAX_BUCKETS} minutes are kept, and nothing older than
 * {@link #KEEP}; the oldest go first. A drop whose tenant isn't known is filed under {@value #UNKNOWN_TENANT} and
 * counts for every tenant.
 */
@Component
public class AuditGapTracker {

    /** Why a record was lost. */
    public enum Reason {
        /** The audit queue was full, so the record was never handed to the database. */
        QUEUE_FULL,
        /** The database refused or failed the write. */
        SAVE_FAILED,
        /** A request's run couldn't be saved, so its records can't be joined into one run. */
        RUN_SAVE_FAILED
    }

    /** Lost records of one reason in one window: how many, from the first to the last. */
    public record Gap(Reason reason, String tenant, Instant from, Instant to, long count) {}

    static final int MAX_BUCKETS = 50_000;
    static final Duration KEEP = Duration.ofDays(30);
    static final String UNKNOWN_TENANT = "(unknown)";

    private record Key(Instant minute, String tenant, Reason reason) {}

    private static final Comparator<Key> ORDER = Comparator.comparing(Key::minute)
            .thenComparing(Key::tenant)
            .thenComparing(Key::reason);

    private final ConcurrentSkipListMap<Key, AtomicLong> buckets = new ConcurrentSkipListMap<>(ORDER);
    /** How many buckets there are (the map's own size() walks every entry). */
    private final AtomicInteger size = new AtomicInteger();
    /** Every record lost since the gateway started, kept apart so dropping old minutes never lowers it. */
    private final AtomicLong lost = new AtomicLong();

    /** One record lost. Never throws. */
    public void noteDropped(Reason reason, String tenant, Instant at) {
        try {
            Instant when = at != null ? at : Instant.now();
            Key key = new Key(when.truncatedTo(ChronoUnit.MINUTES),
                    tenant != null && !tenant.isBlank() ? tenant : UNKNOWN_TENANT,
                    reason != null ? reason : Reason.SAVE_FAILED);
            AtomicLong fresh = new AtomicLong();
            AtomicLong count = buckets.putIfAbsent(key, fresh);
            if (count == null) {
                size.incrementAndGet();
                count = fresh;
            }
            count.incrementAndGet();
            lost.incrementAndGet();
            trim(when);
        } catch (RuntimeException e) {
            // Counting must never add a failure to the one being counted.
        }
    }

    /**
     * The losses for this tenant (and those whose tenant isn't known) in the minutes from {@code from} to {@code to},
     * one gap per reason and tenant, oldest first. Empty when nothing was lost.
     */
    public List<Gap> gapsBetween(String tenant, Instant from, Instant to) {
        if (from == null || to == null || to.isBefore(from)) {
            return List.of();
        }
        Instant first = from.truncatedTo(ChronoUnit.MINUTES);
        Map<String, Gap> merged = new java.util.LinkedHashMap<>();
        for (Map.Entry<Key, AtomicLong> e : buckets.entrySet()) {
            Key k = e.getKey();
            if (k.minute().isBefore(first) || k.minute().isAfter(to)) {
                continue;
            }
            if (!Objects.equals(k.tenant(), tenant) && !UNKNOWN_TENANT.equals(k.tenant())) {
                continue;
            }
            long n = e.getValue().get();
            Instant end = k.minute().plus(1, ChronoUnit.MINUTES).minusMillis(1);
            merged.merge(k.reason() + "|" + k.tenant(), new Gap(k.reason(), k.tenant(), k.minute(), end, n),
                    (a, b) -> new Gap(a.reason(), a.tenant(), a.from(), b.to(), a.count() + b.count()));
        }
        List<Gap> out = new ArrayList<>(merged.values());
        out.sort(Comparator.comparing(Gap::from).thenComparing(Gap::reason));
        return out;
    }

    /** Every record lost since the gateway started, including those in minutes no longer kept. */
    public long total() {
        return lost.get();
    }

    /** Drops the oldest minutes first: those past the keep period, then any over the cap. */
    private void trim(Instant now) {
        Instant oldest = now.minus(KEEP);
        while (true) {
            Map.Entry<Key, AtomicLong> first = buckets.firstEntry();
            if (first == null || (size.get() <= MAX_BUCKETS && !first.getKey().minute().isBefore(oldest))) {
                return;
            }
            if (buckets.remove(first.getKey(), first.getValue())) {
                size.decrementAndGet();
            }
        }
    }
}
