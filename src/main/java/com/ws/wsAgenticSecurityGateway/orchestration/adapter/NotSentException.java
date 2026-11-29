package com.ws.wsAgenticSecurityGateway.orchestration.adapter;

/**
 * The call was never handed to the downstream service (for example, the server wasn't connected), so it certainly
 * didn't run. Thrown only by {@link ProtocolAdapter#callApprovedTool}, before anything is sent; any other failure of a
 * call means it may have run (intent-authZ MVP, piece 9).
 */
public class NotSentException extends RuntimeException {

    public NotSentException(String message) {
        super(message);
    }
}
