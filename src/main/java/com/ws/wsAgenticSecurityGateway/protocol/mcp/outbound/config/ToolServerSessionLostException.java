package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config;

/**
 * The tool server answered "session not found" (HTTP 404) to a request carrying the gateway's session (engine plan
 * section 19, Step 50). The MCP specification has the server refuse every request on a session it ended this way,
 * without running it, and has the client open a new session; so the request was certainly not run, and the gateway
 * may send it once more on the new session.
 */
public class ToolServerSessionLostException extends RuntimeException {

    public ToolServerSessionLostException(String message) {
        super(message);
    }

    /** Whether an error, read through its causes, is a session the server no longer knows. */
    public static boolean in(Throwable error) {
        int depth = 0;
        for (Throwable t = error; t != null && depth < 16; t = t.getCause(), depth++) {
            if (t instanceof ToolServerSessionLostException) {
                return true;
            }
            if (t.getCause() == t) {
                break;
            }
        }
        return false;
    }
}
