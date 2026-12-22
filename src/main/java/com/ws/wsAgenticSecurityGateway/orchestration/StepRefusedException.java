package com.ws.wsAgenticSecurityGateway.orchestration;

import java.util.UUID;

/**
 * A prompt or resource step the gateway refused on purpose: a rule refused it, it waits for a person's approval, or the
 * permission check couldn't be completed. Its message is what the caller is told, already in the form
 * {@code [code] text}, so it never carries an internal error's own text. A step that waits for the person (build order
 * step 88) also names the hold it waits on, so the door can hand the caller its reference.
 */
public class StepRefusedException extends RuntimeException {

    private final transient UUID waitingOn;

    public StepRefusedException(String message) {
        this(message, null);
    }

    /** Build order step 88: a step waiting for the person on the hold given. */
    public StepRefusedException(String message, UUID waitingOn) {
        super(message);
        this.waitingOn = waitingOn;
    }

    /** The hold the step waits on for the person, or null when it isn't waiting. */
    public UUID waitingOn() {
        return waitingOn;
    }
}
