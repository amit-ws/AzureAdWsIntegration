package com.ws.wsAgenticSecurityGateway.common.crypto;

/**
 * The gateway can't start because its keys aren't set up: no root key, a root key that can't be read or doesn't open
 * the stored keys, or a stored key sealed by a root that isn't configured. Startup shows the description and the
 * action in plain words ({@link KeySetupFailureAnalyzer}), not a stack trace.
 */
public class KeySetupException extends IllegalStateException {

    private final String action;

    public KeySetupException(String description, String action) {
        super(description);
        this.action = action;
    }

    public KeySetupException(String description, String action, Throwable cause) {
        super(description, cause);
        this.action = action;
    }

    /** What the operator does about it. */
    public String action() {
        return action;
    }
}
