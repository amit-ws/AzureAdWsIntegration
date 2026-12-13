package com.ws.wsAgenticSecurityGateway.orchestration.adapter;

/**
 * The other agent answered the call with an error reply (engine plan M1). The call was sent and the other side ran
 * it, so its counts are kept and, like any answer, it may carry outside content. An {@link IllegalStateException},
 * so every existing catch still sees it as before; only the person's step list reads it as "reported a problem".
 */
public class PeerErrorReplyException extends IllegalStateException {

    public PeerErrorReplyException(String message) {
        super(message);
    }
}
