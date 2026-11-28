package com.ws.wsAgenticSecurityGateway.intent.model;

import java.time.Instant;
import java.util.Collection;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * What has happened so far in one task, kept in memory while the task lives. Agents call in parallel, so every update
 * is atomic.
 *
 * <p>A missing value never loosens a check: state that was lost (for example after a gateway restart) is created as
 * <em>unknown</em>, and an unknown state counts as "outside content already read".
 */
public final class TaskState {

    private final boolean known;
    private final Instant evictAt;
    private final AtomicBoolean outsideContentRead;
    private final AtomicReference<String> outsideContentSource = new AtomicReference<>();
    private final ConcurrentHashMap<String, AtomicInteger> sentCounts = new ConcurrentHashMap<>();
    private final Set<String> distinctTargets = new HashSet<>();

    /**
     * @param known   true for a task created in this gateway's lifetime; false when its state was lost
     * @param evictAt when this state may be dropped from memory
     */
    public TaskState(boolean known, Instant evictAt) {
        this.known = known;
        this.evictAt = evictAt;
        this.outsideContentRead = new AtomicBoolean(!known);
    }

    /** False when this state was lost and recreated; its counts then start from zero. */
    public boolean isKnown() {
        return known;
    }

    /** When this state may be dropped from memory. */
    public Instant evictAt() {
        return evictAt;
    }

    /** True once any step of the task has read outside content (or when the state is unknown). */
    public boolean outsideContentRead() {
        return outsideContentRead.get();
    }

    /** The first capability that brought outside content into the task, if known. */
    public Optional<String> outsideContentSource() {
        return Optional.ofNullable(outsideContentSource.get());
    }

    /** Records that outside content was read. It can only be switched on; the first source is kept. */
    public void markOutsideContentRead(String source) {
        outsideContentRead.set(true);
        if (source != null) {
            outsideContentSource.compareAndSet(null, source);
        }
    }

    /**
     * Counts one more call under this key and returns the new count, in one atomic step. Reserve the count when the
     * decision is made (so parallel identical calls each see a different number and can't all slip under a limit),
     * and give it back with {@link #releaseSent} if the call then isn't sent.
     */
    public int recordSent(String callKey) {
        return sentCounts.computeIfAbsent(callKey, k -> new AtomicInteger()).incrementAndGet();
    }

    /** Gives back one reserved count for a call that wasn't sent after all (held or denied). Never goes below zero. */
    public void releaseSent(String callKey) {
        AtomicInteger n = sentCounts.get(callKey);
        if (n != null) {
            n.updateAndGet(v -> v > 0 ? v - 1 : 0);
        }
    }

    /** How many calls were sent under this key so far. */
    public int sentCount(String callKey) {
        AtomicInteger n = sentCounts.get(callKey);
        return n == null ? 0 : n.get();
    }

    /**
     * Admits a target for an open task, in one atomic step: true if it was already admitted or there is still room
     * under {@code limit}, false if it would be one too many. Targets are compared trimmed and in upper case; a blank
     * target names no one and is always admitted without counting.
     */
    public boolean admitTarget(String target, int limit) {
        return admitTargets(target == null ? List.of() : List.of(target), limit);
    }

    /**
     * Admits all of a call's targets for an open task, all or nothing, in one atomic step: true if every target was
     * already admitted or there is room for all the new ones under {@code limit}; false otherwise, and then nothing
     * is admitted, so a refused call uses up no room. Targets are compared trimmed and in upper case; blank targets
     * name no one and don't count.
     */
    public boolean admitTargets(Collection<String> targets, int limit) {
        Set<String> wanted = new HashSet<>();
        for (String target : targets) {
            String t = target == null ? "" : target.trim().toUpperCase(Locale.ROOT);
            if (!t.isEmpty()) {
                wanted.add(t);
            }
        }
        synchronized (distinctTargets) {
            Set<String> fresh = new HashSet<>(wanted);
            fresh.removeAll(distinctTargets);
            if (distinctTargets.size() + fresh.size() > limit) {
                return false;
            }
            distinctTargets.addAll(fresh);
            return true;
        }
    }

    /** How many distinct targets were admitted so far. */
    public int distinctTargetCount() {
        synchronized (distinctTargets) {
            return distinctTargets.size();
        }
    }
}
