package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;

import com.ws.wsAgenticSecurityGateway.protocol.mcp.session.McpSessionEndedEvent;
import org.springframework.context.event.EventListener;

/**
 * When the gateway ends a session on its own (closed after a period of inactivity), the session door forgets it as
 * on a client's own disconnect, so a later request with that id is refused as ended and the client opens a new one.
 */
public class HttpSessionEndListener {

    private final HttpMcpAuditFilter door;

    public HttpSessionEndListener(HttpMcpAuditFilter door) {
        this.door = door;
    }

    @EventListener
    public void onSessionEnded(McpSessionEndedEvent event) {
        door.forgetSession(event.sessionId());
    }
}
