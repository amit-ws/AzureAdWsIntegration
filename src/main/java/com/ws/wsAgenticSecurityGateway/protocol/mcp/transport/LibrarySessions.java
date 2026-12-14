package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;

import io.modelcontextprotocol.server.transport.HttpServletStreamableServerTransportProvider;
import io.modelcontextprotocol.spec.McpStreamableServerSession;
import lombok.extern.slf4j.Slf4j;

import java.lang.reflect.Field;
import java.util.Map;

/**
 * The MCP library's own copy of each session on the session door, so the gateway can end the copy of a session it let
 * go (engine plan section 19, Step 49; brought forward from Step 50, "A forgotten session stays in the tool library").
 *
 * <p>When the gateway ends a session on its own (closed after a period of inactivity, replaced by a reconnect of the
 * same sign-in and agent, never registered and unused, or opened while sign-in was off), the door forgets it and
 * refuses anything sent on it. The library behind the door kept its copy, with the client's open event stream, until
 * the client ended it, which a client need never do. With the session keep-alive, the library would go on pinging
 * every such session for good. Ending the copy does what the session's own DELETE does in the library: it closes the
 * session's event stream and drops the session, so the client's stream ends and nothing more is sent to it. A call
 * still running on the session isn't cut off: its answer goes back on the call's own connection.
 *
 * <p>The library (0.12.1) offers no way to end one session other than its client's DELETE, so its own list of sessions
 * is reached directly. The gateway doesn't start if that list can't be found (a library upgrade that moved it), and a
 * test pins it to the library's real behavior.
 */
@Slf4j
final class LibrarySessions {

    private final Map<String, McpStreamableServerSession> sessions;

    @SuppressWarnings("unchecked")
    LibrarySessions(HttpServletStreamableServerTransportProvider library) {
        try {
            Field field = HttpServletStreamableServerTransportProvider.class.getDeclaredField("sessions");
            field.setAccessible(true);
            this.sessions = (Map<String, McpStreamableServerSession>) field.get(library);
        } catch (ReflectiveOperationException | RuntimeException e) {
            throw new IllegalStateException("The session door can't reach the MCP library's sessions, so it couldn't "
                    + "end a session the gateway lets go; check the library version", e);
        }
        if (sessions == null) {
            throw new IllegalStateException("The MCP library's session list is missing");
        }
    }

    /**
     * Ends the library's copy of a session, as the session's own DELETE does: drops it, so the library refuses anything
     * more on it and stops sending to it, and closes its event stream. Returns whether the library still had it.
     */
    boolean end(String sessionId) {
        if (sessionId == null) {
            return false;
        }
        McpStreamableServerSession session = sessions.remove(sessionId);
        if (session == null) {
            return false;
        }
        session.delete().subscribe(null, e -> log.debug("Closing the event stream of session {} failed: {}",
                sessionId, e.getMessage()));
        log.debug("Ended the MCP library's copy of session {}", sessionId);
        return true;
    }

    /** Whether the library still holds the session (Step 50: a session it dropped by itself is missing). */
    boolean has(String sessionId) {
        return sessionId != null && sessions.containsKey(sessionId);
    }

    /** How many sessions the library holds. */
    int count() {
        return sessions.size();
    }
}
