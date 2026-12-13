package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;

/**
 * What a list reply showed the agent: how many entries, or, when it showed none because the list failed or was refused,
 * why. The record of the list is written from this, never from the size of the whole catalogue. Both MCP doors use it.
 */
record ListOutcome(int shown, String failure) {

    static ListOutcome shown(int n) {
        return new ListOutcome(n, null);
    }

    static ListOutcome failed(String why) {
        return new ListOutcome(0, why);
    }
}
