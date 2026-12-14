package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;

import com.ws.wsAgenticSecurityGateway.protocol.mcp.session.McpSessionEndedEvent;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.session.SessionLifecycleProperties;
import org.springframework.context.event.ContextClosedEvent;
import org.springframework.context.event.EventListener;
import org.springframework.scheduling.annotation.Scheduled;

import java.time.Duration;

/**
 * When the gateway ends a session on its own (closed after a period of inactivity), the session door forgets it as
 * on a client's own disconnect, so a later request with that id is refused as ended and the client opens a new one.
 * On the session reaper's schedule and with its idle limit, the door also forgets the sessions the gateway never
 * registered, which the reaper can't see (see {@link HttpMcpAuditFilter#forgetIdleUnregistered}).
 */
public class HttpSessionEndListener {

    private final HttpMcpAuditFilter door;
    private final SessionLifecycleProperties sessions;

    public HttpSessionEndListener(HttpMcpAuditFilter door, SessionLifecycleProperties sessions) {
        this.door = door;
        this.sessions = sessions;
    }

    @EventListener
    public void onSessionEnded(McpSessionEndedEvent event) {
        door.forgetSession(event.sessionId());
    }

    /** Once the gateway is shutting down, the library lets every session go: none of them was dropped (Step 50). */
    @EventListener(ContextClosedEvent.class)
    public void onShutdown() {
        door.stopping();
    }

    /**
     * Ends the door's record of each session the MCP library behind it dropped by itself (engine plan section 19,
     * Step 50), so the gateway's own records don't show it open until it is closed after a period of inactivity.
     */
    @Scheduled(fixedDelayString = "${ws.gateway.session.library-check-seconds:5}000")
    public void endSessionsTheLibraryDropped() {
        door.forgetSessionsTheLibraryDropped();
    }

    /** Runs as often as the session reaper does, and not at all when the reaper is turned off. */
    @Scheduled(fixedDelayString = "${ws.gateway.session.reaper-interval-seconds:60}000")
    public void forgetIdleUnregisteredSessions() {
        if (!sessions.isReaperEnabled()) {
            return;
        }
        door.forgetIdleUnregistered(Duration.ofMinutes(sessions.getIdleTimeoutMinutes()));
    }
}
