package com.ws.wsAgenticSecurityGateway.intent.model;

import java.time.Instant;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.ReentrantLock;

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
    /** Targets held by steps still being decided or sent, with how many steps hold each. Guarded by distinctTargets. */
    private final Map<String, Integer> heldTargets = new HashMap<>();
    private final AtomicInteger stepsUsed = new AtomicInteger();
    private final AtomicInteger allowanceGrants = new AtomicInteger();
    /** The task's waiting "continue?" question, mirrored from the database (which decides). */
    private final AtomicReference<UUID> openQuestion = new AtomicReference<>();
    /** Set once the task is stopped, so a hold decision already under way refuses instead of holding. */
    private final AtomicBoolean stopped = new AtomicBoolean();
    /** Serialises this task's hold decisions in this gateway (the pending cap and the same-call check). */
    private final ReentrantLock holdLock = new ReentrantLock();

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
        Set<String> held = reserveTargets(targets, limit);
        if (held == null) {
            return false;
        }
        commitTargets(held);
        return true;
    }

    /**
     * Holds room for a step's targets while it is decided and sent, all or nothing (piece 7): returns the targets this
     * step now holds (those not yet counted for good; empty if every one already was), or null when they don't fit
     * under {@code limit}, in which case nothing is held. The count is the targets already admitted plus those held by
     * other steps in flight, so parallel steps can't all slip under the limit. A held target is later committed (the
     * step was sent) or released (it wasn't). Targets are compared trimmed and in upper case; blanks don't count.
     */
    public Set<String> reserveTargets(Collection<String> targets, int limit) {
        Set<String> wanted = normalise(targets);
        synchronized (distinctTargets) {
            Set<String> fresh = new HashSet<>(wanted);
            fresh.removeAll(distinctTargets);
            Set<String> taken = new HashSet<>(distinctTargets);
            taken.addAll(heldTargets.keySet());
            Set<String> added = new HashSet<>(fresh);
            added.removeAll(taken);
            if (taken.size() + added.size() > limit) {
                return null;
            }
            for (String t : fresh) {
                heldTargets.merge(t, 1, Integer::sum);
            }
            return Set.copyOf(fresh);
        }
    }

    /** The step that held these targets was sent: they now count for good. */
    public void commitTargets(Collection<String> held) {
        synchronized (distinctTargets) {
            for (String t : held) {
                distinctTargets.add(t);
                unhold(t);
            }
        }
    }

    /** The step that held these targets wasn't sent: give the room back (another step may still hold them). */
    public void releaseTargets(Collection<String> held) {
        synchronized (distinctTargets) {
            for (String t : held) {
                unhold(t);
            }
        }
    }

    /** How many distinct targets were admitted so far. */
    public int distinctTargetCount() {
        synchronized (distinctTargets) {
            return distinctTargets.size();
        }
    }

    /** How many distinct targets are counted now: admitted plus held by steps in flight. */
    public int targetsInUse() {
        synchronized (distinctTargets) {
            Set<String> all = new HashSet<>(distinctTargets);
            all.addAll(heldTargets.keySet());
            return all.size();
        }
    }

    // ── Steps and the allowance (piece 7; Continue and the question belong to pieces 8 and 9) ──────────────

    /** Takes one step of the task's allowance and returns this step's number. */
    public int reserveStep() {
        return stepsUsed.incrementAndGet();
    }

    /** Gives a step back (it wasn't sent); never below zero. */
    public void releaseStep() {
        stepsUsed.updateAndGet(v -> v > 0 ? v - 1 : 0);
    }

    /** Steps used so far. */
    public int stepsUsed() {
        return stepsUsed.get();
    }

    /** The person chose Continue: the task gets one more allowance. Returns how many extra allowances it has. */
    public int grantAllowance() {
        return allowanceGrants.incrementAndGet();
    }

    /** How many extra allowances the person has granted. */
    public int allowanceGrants() {
        return allowanceGrants.get();
    }

    /**
     * The task's "continue?" question is waiting (piece 8). The database decides whether one waits; this only mirrors
     * it for the step facts, so it is set under the task's hold lock from what the database says.
     */
    public void questionOpened(UUID questionId) {
        openQuestion.set(questionId);
    }

    /**
     * This particular question was answered or expired. Clears the mirror only if it still names that question, so a
     * late expiry of an old question never clears a newer one (safe outside the lock). Ids are compared by value: the
     * id usually comes from a fresh read of the hold, not the object the question was opened with.
     */
    public void questionClosed(UUID questionId) {
        if (questionId != null) {
            openQuestion.updateAndGet(open -> questionId.equals(open) ? null : open);
        }
    }

    /** The database has no waiting question for this task (called under the task's hold lock). */
    public void clearQuestion() {
        openQuestion.set(null);
    }

    /** The task was stopped: no new hold may be created for it. */
    public void markStopped() {
        stopped.set(true);
    }

    /** Whether the task was stopped while this state was in memory. */
    public boolean isStopped() {
        return stopped.get();
    }

    /** The lock that serialises this task's hold decisions (piece 8). */
    public ReentrantLock holdLock() {
        return holdLock;
    }

    /** Whether a "continue?" question is waiting for the person (as last seen in the database). */
    public boolean budgetQuestionPending() {
        return openQuestion.get() != null;
    }

    private void unhold(String t) {
        heldTargets.computeIfPresent(t, (k, n) -> n > 1 ? n - 1 : null);
    }

    private static Set<String> normalise(Collection<String> targets) {
        Set<String> wanted = new HashSet<>();
        if (targets != null) {
            for (String target : targets) {
                String t = target == null ? "" : target.trim().toUpperCase(Locale.ROOT);
                if (!t.isEmpty()) {
                    wanted.add(t);
                }
            }
        }
        return wanted;
    }
}
