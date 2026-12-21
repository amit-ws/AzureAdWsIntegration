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
 */
public record StoredTask(UUID id, TaskEnvelope envelope, String status, String traceIdHint, String stopCode,
                         boolean watchOnly) {

    /** A task whose stop reason isn't known (or doesn't matter to the caller). */
    public StoredTask(UUID id, TaskEnvelope envelope, String status, String traceIdHint) {
        this(id, envelope, status, traceIdHint, null, false);
    }

    /** A task that wasn't captured in Watch only (or where that doesn't matter to the caller). */
    public StoredTask(UUID id, TaskEnvelope envelope, String status, String traceIdHint, String stopCode) {
        this(id, envelope, status, traceIdHint, stopCode, false);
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
