package com.ws.wsAgenticSecurityGateway.intent.model;

import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * What a step reserved in its task's counters when it was decided (intent-authZ MVP, piece 7): its place in the
 * repeat count, one step of the allowance, and room for any companies the person didn't name. Once the step is over
 * the reservation is settled exactly once: committed (it was sent: everything is kept), refused (a decision refused
 * it: it keeps its place in the repeat count, so retrying a refused call still ends in a loop, and gives back its step
 * and the room it held), or released (it waited for the person, or failed before the send: everything is given back).
 * A second settle does nothing.
 */
public final class IntentReservation {

    private final UUID taskId;
    private final TaskState state;
    private final String loopKey;
    private final boolean stepReserved;
    private final Set<String> heldTargets;
    private final boolean loop;
    private final boolean marksOutsideContent;
    private final String source;
    private final TaskEnvelope envelope;
    private final AtomicBoolean settled = new AtomicBoolean();

    /**
     * @param taskId              the task
     * @param state               the task's in-memory state
     * @param loopKey             the repeat-count key this step took a place in, or null
     * @param stepReserved        whether this step took one step of the allowance
     * @param heldTargets         companies the person didn't name that this step holds room for (may be empty)
     * @param loop                whether this step's repeat count was over the limit
     * @param marksOutsideContent whether a successful result counts as having read outside content
     * @param source              the step's capability name, recorded as the source of outside content
     * @param envelope            the task exactly as this step verified it (owner, tenant, expiry), for a hold
     */
    public IntentReservation(UUID taskId, TaskState state, String loopKey, boolean stepReserved,
                             Set<String> heldTargets, boolean loop, boolean marksOutsideContent, String source,
                             TaskEnvelope envelope) {
        this.taskId = taskId;
        this.state = state;
        this.loopKey = loopKey;
        this.stepReserved = stepReserved;
        this.heldTargets = heldTargets == null ? Set.of() : Set.copyOf(heldTargets);
        this.loop = loop;
        this.marksOutsideContent = marksOutsideContent;
        this.source = source;
        this.envelope = envelope;
    }

    public UUID taskId() {
        return taskId;
    }

    /** The task exactly as this step verified it, or null. */
    public TaskEnvelope envelope() {
        return envelope;
    }

    /** The repeat-count key this step took a place in, or null. */
    public String loopKey() {
        return loopKey;
    }

    /** Companies the person didn't name that this step holds room for. */
    public Set<String> heldTargets() {
        return heldTargets;
    }

    public TaskState state() {
        return state;
    }

    public boolean loop() {
        return loop;
    }

    public boolean marksOutsideContent() {
        return marksOutsideContent;
    }

    public String source() {
        return source;
    }

    /** The step was sent: keep its counts, and the companies it held room for become counted. False if settled. */
    public boolean commit() {
        if (!settled.compareAndSet(false, true)) {
            return false;
        }
        if (!heldTargets.isEmpty()) {
            state.commitTargets(heldTargets);
        }
        return true;
    }

    /**
     * A decision refused the step (M1): it keeps its place in the repeat count, and gives back its step of the
     * allowance and any room it held for targets. False if already settled.
     */
    public boolean refused() {
        if (!settled.compareAndSet(false, true)) {
            return false;
        }
        if (stepReserved) {
            state.releaseStep();
        }
        if (!heldTargets.isEmpty()) {
            state.releaseTargets(heldTargets);
        }
        return true;
    }

    /** The step waited for the person or failed before the send: give back everything it reserved. False if settled. */
    public boolean release() {
        if (!settled.compareAndSet(false, true)) {
            return false;
        }
        if (loopKey != null) {
            state.releaseSent(loopKey);
        }
        if (stepReserved) {
            state.releaseStep();
        }
        if (!heldTargets.isEmpty()) {
            state.releaseTargets(heldTargets);
        }
        return true;
    }
}
