package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config;

/**
 * A tool server's saved settings aren't valid, so the gateway can't connect it (engine plan section 19, Step 50). Trying
 * again can't help until an admin fixes them, so the gateway doesn't reconnect such a server by itself.
 */
public class ToolServerSettingsInvalidException extends RuntimeException {

    public ToolServerSettingsInvalidException(String message, Throwable cause) {
        super(message, cause);
    }
}
