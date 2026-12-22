package com.ws.wsAgenticSecurityGateway.intent.model;

import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * What a step reserved in its task's counters when it was decided (intent-authZ MVP, piece 7): its place in the
 * repeat count and one step of the allowance. It also carries what the step's checks found for a hold: the values it
 * reads that the request doesn't name, for the person to add (build order step 69; nothing is reserved for them, as
 * only the person's answer adds a value). Once the step is over the reservation is settled exactly once: committed (it
 * was sent: everything is kept), refused (a decision refused it: it keeps its place in the repeat count, so retrying a
 * refused call still ends in a loop, and gives back its step), or released (it waited for the person, or failed before
 * the send: everything is given back). A second settle does nothing.
 */
public final class IntentReservation {

    private final UUID taskId;
    private final TaskState state;
    private final String loopKey;
    private final boolean stepReserved;
    private final Map<String, String> toAdd;
    private final int addLimit;
    private final boolean loop;
    private final boolean marksOutsideContent;
    private final String source;
    private final TaskEnvelope envelope;
    private final AtomicBoolean settled = new AtomicBoolean();
    // Build order step 101: what the step counts against its request's money limits, and whether those are its card's
    // (taken for the card's approved run) rather than its own.
    private volatile List<UUID> money = List.of();
    private volatile boolean moneyFromCard;

    /**
     * @param taskId              the task
     * @param state               the task's in-memory state
     * @param loopKey             the repeat-count key this step took a place in, or null
     * @param stepReserved        whether this step took one step of the allowance
     * @param toAdd               the values this step reads that the request doesn't name and the person may add, by
     *                            their key in the door's kind, with how the kind shows each (may be empty)
     * @param loop                whether this step's repeat count was over the limit
     * @param marksOutsideContent whether a successful result counts as having read outside content
     * @param source              the step's capability name, recorded as the source of outside content
     * @param envelope            the task exactly as this step verified it (owner, tenant, expiry), for a hold
     * @param addLimit            the most values the request may ask the person to add, as its door's limits say
     */
    public IntentReservation(UUID taskId, TaskState state, String loopKey, boolean stepReserved,
                             Map<String, String> toAdd, boolean loop, boolean marksOutsideContent, String source,
                             TaskEnvelope envelope, int addLimit) {
        this.taskId = taskId;
        this.state = state;
        this.loopKey = loopKey;
        this.stepReserved = stepReserved;
        this.toAdd = toAdd == null ? Map.of() : Collections.unmodifiableMap(new TreeMap<>(toAdd));
        this.addLimit = Math.max(0, addLimit);
        this.loop = loop;
        this.marksOutsideContent = marksOutsideContent;
        this.source = source;
        this.envelope = envelope;
    }

    /** A reservation whose step may ask to add no value (a step decided before any limit applied). */
    public IntentReservation(UUID taskId, TaskState state, String loopKey, boolean stepReserved,
                             Map<String, String> toAdd, boolean loop, boolean marksOutsideContent, String source,
                             TaskEnvelope envelope) {
        this(taskId, state, loopKey, stepReserved, toAdd, loop, marksOutsideContent, source, envelope, 0);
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

    /** The values this step reads that the request doesn't name, by key, sorted, with how each is shown. */
    public Map<String, String> toAdd() {
        return toAdd;
    }

    /** The most values the request may ask the person to add, all asks counted, whatever became of them. */
    public int addLimit() {
        return addLimit;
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

    /**
     * Build order step 101: the money this step counts against its request's limits, as reserved when it was checked,
     * or as its card kept it for this approved run ({@code fromCard}).
     */
    public void setMoney(List<UUID> ids, boolean fromCard) {
        this.money = ids == null ? List.of() : List.copyOf(ids);
        this.moneyFromCard = fromCard;
    }

    /** The money reservations this step counts (build order step 101); empty when it moves none. */
    public List<UUID> money() {
        return money;
    }

    /** Whether this step's money reservations are its card's, taken for the card's approved run (step 101). */
    public boolean moneyFromCard() {
        return moneyFromCard;
    }

    /** The step was sent: keep its counts. False if settled. */
    public boolean commit() {
        return settled.compareAndSet(false, true);
    }

    /**
     * A decision refused the step (M1): it keeps its place in the repeat count, and gives back its step of the
     * allowance. False if already settled.
     */
    public boolean refused() {
        if (!settled.compareAndSet(false, true)) {
            return false;
        }
        if (stepReserved) {
            state.releaseStep();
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
        return true;
    }
}
