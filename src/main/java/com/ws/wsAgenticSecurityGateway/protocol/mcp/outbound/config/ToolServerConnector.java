package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config;

/**
 * Connects a tool server with the settings saved for it now, for the gateway's own reconnects (engine plan section 19,
 * Step 50). Implemented where the settings live, so a key an admin changed is used by the next try.
 */
public interface ToolServerConnector {

    /**
     * Connects the server as the gateway's own reconnect. False, without trying, when nobody wants it connected any
     * more: its settings were removed or it was disabled. Throws when the try failed.
     */
    boolean reconnect(String tenant, String serverName) throws Exception;
}
