package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config;

/**
 * What happened to the gateway's connection to a tool server (engine plan section 19, Step 50), published by the
 * session manager so the reconnector can keep every server that should be connected, connected.
 *
 * @param kind       what happened
 * @param serverName the server's configured name
 * @param tenant     the tenant the server belongs to; null when released
 * @param problem    why it was lost or couldn't connect; null when up or released
 * @param how        who asked for the connect (UP and CONNECT_FAILED); null otherwise
 */
public record ToolServerLinkEvent(Kind kind, String serverName, String tenant, LinkProblem problem,
                                  McpSessionManager.ConnectKind how) {

    public enum Kind {
        /** A connect, or the gateway's own reconnect, succeeded. */
        UP,
        /** A connect someone asked for (an admin, or the start) failed. The gateway's own reconnects report themselves. */
        CONNECT_FAILED,
        /** The connection was lost after it was set up. */
        LOST,
        /** An admin, or the stop, ended the connection on purpose: nobody wants it connected now. */
        RELEASED
    }

    static ToolServerLinkEvent up(String serverName, String tenant, McpSessionManager.ConnectKind how) {
        return new ToolServerLinkEvent(Kind.UP, serverName, tenant, null, how);
    }

    static ToolServerLinkEvent connectFailed(String serverName, String tenant, LinkProblem problem,
                                             McpSessionManager.ConnectKind how) {
        return new ToolServerLinkEvent(Kind.CONNECT_FAILED, serverName, tenant, problem, how);
    }

    static ToolServerLinkEvent lost(String serverName, String tenant, LinkProblem problem) {
        return new ToolServerLinkEvent(Kind.LOST, serverName, tenant, problem, null);
    }

    static ToolServerLinkEvent released(String serverName) {
        return new ToolServerLinkEvent(Kind.RELEASED, serverName, null, null, null);
    }
}
