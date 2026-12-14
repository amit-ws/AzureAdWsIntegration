package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.service;

import io.modelcontextprotocol.spec.McpSchema;

/**
 * Learns of every tool answer the gateway receives from a tool server (engine M2, design 5.9): governed, approved and
 * direct calls alike, since they all pass through {@link McpClientService#callToolResult}. Told only of answers that
 * arrived; a call that threw is never passed on. It runs on the caller's thread, so an implementation only hands the
 * answer to its own worker, returns at once and never throws.
 */
@FunctionalInterface
public interface ToolResultObserver {

    /** Hears nothing: the default until a real observer is set. */
    ToolResultObserver NONE = (tenant, serverName, tool, answer) -> {
    };

    /**
     * One answer.
     *
     * @param tenant     the tenant whose session made the call
     * @param serverName the tool server's name in the gateway
     * @param tool       the tool as the server currently lists it, or null when the session doesn't list it
     * @param answer     the server's whole answer, never null
     */
    void toolAnswered(String tenant, String serverName, McpSchema.Tool tool, McpSchema.CallToolResult answer);
}
