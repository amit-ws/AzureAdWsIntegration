package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config;

/**
 * There is no live session for the server, so the call was certainly not sent (intent-authZ MVP, piece 13: the
 * person's step list then says "not run", never "sent"). Still an {@link IllegalArgumentException}, so every caller
 * that already handles a missing session answers exactly as before.
 */
public class SessionMissingException extends IllegalArgumentException {

    public SessionMissingException(String message) {
        super(message);
    }
}
