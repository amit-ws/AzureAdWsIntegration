package com.ws.wsAgenticSecurityGateway.protocol.mcp.session;

/**
 * The gateway ended an MCP session on its own (today: closed after a period of inactivity). Whatever keeps
 * per-session state at the door forgets the session, as on a client's own disconnect, so a later request carrying
 * its id is refused as ended and the client opens a new session, instead of going on with no agent behind it.
 */
public record McpSessionEndedEvent(String sessionId) {
}
