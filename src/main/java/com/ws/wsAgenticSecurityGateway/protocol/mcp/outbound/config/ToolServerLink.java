package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config;

import java.time.Instant;

/**
 * What MCP Servers shows about the gateway's connection to one tool server (engine plan section 19, Step 50): whether
 * the gateway is reconnecting it by itself or waits for an admin, and its last reconnect.
 *
 * @param state              {@link #RECONNECTING}, {@link #NEEDS_ATTENTION}, or null when nothing is wrong
 * @param failedTries        tries that failed since the server was lost
 * @param nextTryAt          when the next try starts; null when none is planned
 * @param problem            the last problem in plain words; null when nothing is wrong
 * @param lostAt             when the gateway lost the server, or first failed to connect it
 * @param lastReconnectAt    when the connection was last made again after it was lost; null if never
 * @param lastReconnectBy    {@link #BY_GATEWAY} or {@link #BY_ADMIN}
 * @param lastReconnectTries how many tries the gateway's own last reconnect took; null when an admin connected it
 */
public record ToolServerLink(String state, int failedTries, Instant nextTryAt, String problem, Instant lostAt,
                             Instant lastReconnectAt, String lastReconnectBy, Integer lastReconnectTries) {

    /** The gateway is trying to connect the server again by itself. */
    public static final String RECONNECTING = "RECONNECTING";
    /** The gateway stopped trying: an admin has to fix the problem and connect the server. */
    public static final String NEEDS_ATTENTION = "NEEDS_ATTENTION";
    /** The gateway reconnected the server by itself. */
    public static final String BY_GATEWAY = "automatic";
    /** An admin connected the server again. */
    public static final String BY_ADMIN = "admin";

    /** Nothing to show. */
    public static final ToolServerLink NONE = new ToolServerLink(null, 0, null, null, null, null, null, null);
}
