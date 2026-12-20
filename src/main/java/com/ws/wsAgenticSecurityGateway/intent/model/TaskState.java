package com.ws.wsAgenticSecurityGateway.intent.model;

import java.time.Instant;
import java.util.ArrayList;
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
    /**
     * Why the task was stopped (its first stop's code), or null while it runs. Set once: a hold decision already under
     * way then refuses instead of holding, and every later step of the request is refused (M1).
     */
    private final AtomicReference<String> stopCode = new AtomicReference<>();
    /** How many of the task's steps were refused by a decision (M1); waits and faults aren't counted. */
    private final AtomicInteger refusals = new AtomicInteger();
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

    /**
     * Whether {@link #reserveTargets} would admit these targets now, without holding anything: for a label in preview
     * (build order step 42), which is only worked out, never reserved.
     */
    public boolean wouldFitTargets(Collection<String> targets, int limit) {
        Set<String> wanted = normalise(targets);
        synchronized (distinctTargets) {
            Set<String> taken = new HashSet<>(distinctTargets);
            taken.addAll(heldTargets.keySet());
            Set<String> added = new HashSet<>(wanted);
            added.removeAll(taken);
            return taken.size() + added.size() <= limit;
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

    /**
     * The task was stopped: no new hold may be created for it, and its later steps are refused. Only the first stop's
     * code is kept. Returns true when this call stopped it, false when it was already stopped.
     *
     * @param code why it was stopped (one of {@code TaskStore}'s stop codes)
     */
    public boolean markStopped(String code) {
        return stopCode.compareAndSet(null, code != null ? code : "");
    }

    /** Whether the task was stopped while this state was in memory. */
    public boolean isStopped() {
        return stopCode.get() != null;
    }

    /** Why the task was stopped (the first stop's code), or null while it runs or when no code was given. */
    public String stopCode() {
        String code = stopCode.get();
        return code == null || code.isEmpty() ? null : code;
    }

    /**
     * Counts one more step of the task refused by a decision (a rule, an admin policy, no matching permit, or a card
     * that was declined, expired, withdrawn or couldn't be made) and returns the new count, in one atomic step. Waits
     * for the person and faults are never counted.
     */
    public int recordRefusal() {
        return refusals.incrementAndGet();
    }

    /** How many of the task's steps were refused by a decision so far. */
    public int refusals() {
        return refusals.get();
    }

    /** The lock that serialises this task's hold decisions (piece 8). */
    public ReentrantLock holdLock() {
        return holdLock;
    }

    // ── Watch only (M0b) ─────────────────────────────────────────────────────────────────────────────────────

    /**
     * At most this many Watch only calls are kept per task, so one runaway request can't grow the gateway's memory
     * without end. The state itself is dropped soon after the task ends (its lifetime plus the approval window).
     */
    public static final int MAX_WATCH_SENT = 10_000;

    /** The identities (as a hold keys them) of the calls this task's Watch only steps sent, for the task's life. */
    private final Set<String> watchSent = ConcurrentHashMap.newKeySet();
    /** Set once a Watch only call couldn't be kept because {@link #MAX_WATCH_SENT} were already kept. */
    private final AtomicBoolean watchSentOverflow = new AtomicBoolean();
    /** Whether a Watch only step already withdrew the task's waiting cards (since the last card was made). */
    private final AtomicBoolean watchWithdrawDone = new AtomicBoolean();

    /**
     * A Watch only step is about to send this call (keyed as a hold keys it). On's hold decisions check it under the
     * hold lock, so the same action can't also run through a card. Returns false when it couldn't be kept: the task
     * already keeps {@link #MAX_WATCH_SENT} calls.
     */
    public boolean noteWatchSent(String callId) {
        if (callId == null || watchSent.contains(callId)) {
            return true;
        }
        if (watchSent.size() >= MAX_WATCH_SENT) {
            return false;
        }
        watchSent.add(callId);
        return true;
    }

    /** True for exactly one caller: the first Watch only call this task couldn't keep (so it is logged once). */
    public boolean firstWatchSentOverflow() {
        return watchSentOverflow.compareAndSet(false, true);
    }

    /** Whether a Watch only step of this task already sent this exact call. */
    public boolean watchSent(String callId) {
        return callId != null && watchSent.contains(callId);
    }

    /**
     * True for exactly one caller: the first Watch only step of this task since its last card was made, which
     * withdraws the task's waiting cards.
     */
    public boolean firstWatchWithdraw() {
        return watchWithdrawDone.compareAndSet(false, true);
    }

    /**
     * A card or "continue?" question was just made for this task (On): the next Watch only step withdraws it again, so
     * that, as in Off, no card of a request stays waiting across a Watch only step of that request.
     */
    public void rearmWatchWithdraw() {
        watchWithdrawDone.set(false);
    }

    /** Whether this gateway already noted in the store that an On step uses this task. */
    private final AtomicBoolean enforcedNoted = new AtomicBoolean();

    /**
     * True for exactly one caller: the first On step of this task in this gateway, which clears the task's Watch only
     * mark in the store (a task this gateway created in On is marked as noted when it is created).
     */
    public boolean firstEnforcedUse() {
        return enforcedNoted.compareAndSet(false, true);
    }

    /** Whether a "continue?" question is waiting for the person (as last seen in the database). */
    public boolean budgetQuestionPending() {
        return openQuestion.get() != null;
    }

    // ── The person's step list (piece 13) ────────────────────────────────────────────────────────────────

    /** At most this many rows are kept for one task; identical steps share one row. */
    public static final int MAX_STEP_ROWS = 200;
    /** The first rows of a task tell how it began: they are dropped only after every later ordinary row. */
    static final int KEEP_FIRST_ROWS = 50;

    /** Guarded by itself. */
    private final List<TaskStep> stepLog = new ArrayList<>();
    /** How many rows were dropped to keep the list bounded. Guarded by stepLog. */
    private int stepRowsDropped;
    /** How many rows were ever added (merges don't count); rows remember their place. Guarded by stepLog. */
    private int stepRowsAdded;
    /** Each row's place in the order rows were first added, parallel to stepLog. Guarded by stepLog. */
    private final List<Integer> stepRowPlace = new ArrayList<>();

    /**
     * Files one finished step for the person's screens. An identical step (same kind, service, action, origin, status,
     * reason and approval) adds to the existing row's count, so a step repeated by an agent can't push other rows out.
     * When the list is full, one row is dropped: among the rows past the first {@value #KEEP_FIRST_ROWS} that are
     * neither the console's own nor tied to an approval, the oldest row of the biggest group of like rows (same kind,
     * service, action and status). So an agent flooding the list with varied refusals of one tool drops its own rows,
     * never a lone row such as a blocked send (and since M1 such refusals also end the request at the refusal limit).
     * With no such row, the oldest row that isn't the console's own or tied to an approval goes, then the oldest row.
     * Memory only, like the counts.
     */
    public void recordStep(TaskStep step) {
        if (step == null) {
            return;
        }
        synchronized (stepLog) {
            String key = step.mergeKey();
            for (int i = 0; i < stepLog.size(); i++) {
                TaskStep row = stepLog.get(i);
                if (row.mergeKey().equals(key)) {
                    stepLog.set(i, row.again(step.lastAt()));
                    return;
                }
            }
            if (stepLog.size() >= MAX_STEP_ROWS) {
                int victim = indexToDrop();
                stepLog.remove(victim);
                stepRowPlace.remove(victim);
                stepRowsDropped++;
            }
            stepLog.add(step);
            stepRowPlace.add(stepRowsAdded++);
        }
    }

    private int indexToDrop() {
        // Group the droppable rows past the first ones by what they were (kind, service, action, status), oldest first.
        Map<String, List<Integer>> groups = new HashMap<>();
        for (int i = 0; i < stepLog.size(); i++) {
            TaskStep row = stepLog.get(i);
            if (stepRowPlace.get(i) >= KEEP_FIRST_ROWS && !row.fromYou() && row.holdId() == null) {
                groups.computeIfAbsent(row.kind() + '\u0000' + row.service() + '\u0000' + row.action() + '\u0000'
                        + row.status(), k -> new ArrayList<>()).add(i);
            }
        }
        int best = -1;
        int bestSize = 0;
        for (List<Integer> group : groups.values()) {
            int oldest = group.get(0);
            if (group.size() > bestSize || (group.size() == bestSize && oldest < best)) {
                best = oldest;
                bestSize = group.size();
            }
        }
        if (best >= 0) {
            return best;
        }
        for (int i = 0; i < stepLog.size(); i++) {
            TaskStep row = stepLog.get(i);
            if (!row.fromYou() && row.holdId() == null) {
                return i;
            }
        }
        return 0;
    }

    /** The step list, oldest first. */
    public List<TaskStep> stepLog() {
        synchronized (stepLog) {
            return List.copyOf(stepLog);
        }
    }

    /** How many rows were dropped from the step list to keep it bounded. */
    public int stepRowsDropped() {
        synchronized (stepLog) {
            return stepRowsDropped;
        }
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
