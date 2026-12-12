package com.ws.wsAgenticSecurityGateway.orchestration;

/**
 * A prompt or resource step the gateway refused on purpose: a rule refused it, it waits for a person's approval, or the
 * permission check couldn't be completed. Its message is what the caller is told, already in the form
 * {@code [code] text}, so it never carries an internal error's own text.
 */
public class StepRefusedException extends RuntimeException {

    public StepRefusedException(String message) {
        super(message);
    }
}
