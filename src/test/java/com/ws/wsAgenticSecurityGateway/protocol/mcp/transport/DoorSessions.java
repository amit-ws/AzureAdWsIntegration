package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;

import org.springframework.test.util.ReflectionTestUtils;

import java.util.Map;
import java.util.Set;

/** Plants a session in a door as the door's own opening leaves it, for tests that start on an opened session. */
final class DoorSessions {

    private DoorSessions() {
    }

    /**
     * {@code session}, opened under {@code tenant} by the sign-in ({@code issuer}, {@code subject}, {@code clientId})
     * and registered, so it may run things. {@code agentName}: the agent the door noted for it (none when
     * {@code null}). A {@code null} subject: opened while sign-in was off, so no sign-in owns it.
     */
    @SuppressWarnings("unchecked")
    static void opened(HttpMcpAuditFilter door, String session, String tenant, String issuer, String subject,
                       String clientId, String agentName) {
        known(door, session, tenant);
        ((Map<String, Boolean>) ReflectionTestUtils.getField(door, "registeredSessions")).put(session, true);
        if (subject != null) {
            owners(door).put(session, new HttpMcpAuditFilter.SessionOwner(issuer, subject, clientId));
        }
        governed(door).add(session);
        if (agentName != null) {
            ((Map<String, String>) ReflectionTestUtils.getField(door, "sessionAgentNames")).put(session, agentName);
        }
    }

    /** {@code session}, known at the door under {@code tenant} and nothing more. */
    @SuppressWarnings("unchecked")
    static void known(HttpMcpAuditFilter door, String session, String tenant) {
        ((Set<String>) ReflectionTestUtils.getField(door, "knownSessionIds")).add(session);
        ((Map<String, String>) ReflectionTestUtils.getField(door, "sessionToTenant")).put(session, tenant);
    }

    @SuppressWarnings("unchecked")
    static Map<String, HttpMcpAuditFilter.SessionOwner> owners(HttpMcpAuditFilter door) {
        return (Map<String, HttpMcpAuditFilter.SessionOwner>) ReflectionTestUtils.getField(door, "sessionOwners");
    }

    @SuppressWarnings("unchecked")
    static Set<String> governed(HttpMcpAuditFilter door) {
        return (Set<String>) ReflectionTestUtils.getField(door, "governedSessions");
    }
}
