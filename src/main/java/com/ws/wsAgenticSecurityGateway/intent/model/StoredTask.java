package com.ws.wsAgenticSecurityGateway.intent.model;

import java.util.UUID;

/**
 * A task as read back from the store after its bytes were verified.
 *
 * @param id          the task id
 * @param envelope    the verified, fingerprinted content
 * @param status      ACTIVE, STOPPED, REVOKED or SUPERSEDED (build order step 72)
 * @param traceIdHint the trace id it was created under, for linking screens only
 * @param stopCode    why a stopped task was stopped ({@code loop}, {@code person} or {@code intent-off}; older rows
 *                    may hold a phrase), or null
 * @param watchOnly   captured by a Watch only step and not yet used by an On step (M0b): the person's screens answer
 *                    as Off does
 * @param plan        where its plan stands (build order step 114): once the person confirmed it, {@code envelope} is the
 *                    request as they confirmed it; until then it is the request as they asked it, and runs nothing
 */
public record StoredTask(UUID id, TaskEnvelope envelope, String status, String traceIdHint, String stopCode,
                         boolean watchOnly, PlanState plan) {

    public StoredTask {
        plan = plan == null ? PlanState.NONE : plan;
    }

    /** A task with no plan to confirm. */
    public StoredTask(UUID id, TaskEnvelope envelope, String status, String traceIdHint, String stopCode,
                      boolean watchOnly) {
        this(id, envelope, status, traceIdHint, stopCode, watchOnly, null);
    }

    /** A task whose stop reason isn't known (or doesn't matter to the caller). */
    public StoredTask(UUID id, TaskEnvelope envelope, String status, String traceIdHint) {
        this(id, envelope, status, traceIdHint, null, false);
    }

    /** A task that wasn't captured in Watch only (or where that doesn't matter to the caller). */
    public StoredTask(UUID id, TaskEnvelope envelope, String status, String traceIdHint, String stopCode) {
        this(id, envelope, status, traceIdHint, stopCode, false);
    }

    /** The same task with its plan standing here, read as this (build order step 114). */
    public StoredTask with(PlanState state, TaskEnvelope read) {
        return new StoredTask(id, read, status, traceIdHint, stopCode, watchOnly, state);
    }

    /** Build order step 72: whether the person's newer message in the same conversation ended the task. */
    public boolean superseded() {
        return "SUPERSEDED".equals(status);
    }

    /** Whether the task was stopped because one of its request's steps ran while task checks were off (M0b). */
    public boolean stoppedForIntentOff() {
        return "STOPPED".equals(status) && "intent-off".equals(stopCode);
    }
}
