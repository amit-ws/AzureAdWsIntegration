package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.EndpointFingerprint;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.outbound.A2aAgentDirectory;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSession;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSessionManager;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.ObjectProvider;
import org.springframework.stereotype.Component;

import java.util.Optional;

/**
 * Where a step's server or agent is reached right now, as the address fingerprint labels are bound to (build order
 * step 35): a tool server's live session, or the address the gateway sends an agent's messages to. Only the digest is
 * ever read, never the address, which can hold a key.
 *
 * <p>A tool server with no live session isn't reached at all: no step can be sent to it, so the caller answers with
 * where it was last kept instead, and the step is decided as before and then refused as not connected. When the lookup
 * itself fails, the answer is "reached, at an unknown address", so no label applies (the stricter answer).
 */
@Slf4j
@Component
public class ServerAddresses {

    /**
     * What the gateway knows about where a server or agent is reached now.
     *
     * @param reached whether it is reached now (a live session, or an agent the gateway sends to)
     * @param address the fingerprint of the address it is reached at; null when reached at an address that can't be
     *                read, or when not reached
     */
    public record Live(boolean reached, String address) {
        public static final Live NOT_REACHED = new Live(false, null);
    }

    private final ObjectProvider<McpSessionManager> sessions;
    private final ObjectProvider<A2aAgentDirectory> agents;

    public ServerAddresses(ObjectProvider<McpSessionManager> sessions, ObjectProvider<A2aAgentDirectory> agents) {
        this.sessions = sessions;
        this.agents = agents;
    }

    /**
     * Where this server (MCP) or agent (A2A) of the tenant is reached now. A session that belongs to another tenant
     * doesn't count as reaching this tenant's server.
     */
    public Live live(String tenant, String protocol, String owner) {
        if (protocol == null || owner == null) {
            return Live.NOT_REACHED;
        }
        try {
            if ("MCP".equals(protocol)) {
                McpSessionManager manager = sessions.getIfAvailable();
                McpSession session = manager == null ? null : manager.findSession(owner).orElse(null);
                if (session == null || !session.isActive()) {
                    return Live.NOT_REACHED;
                }
                if (tenant != null && session.getWsTenantName() != null
                        && !tenant.equals(session.getWsTenantName())) {
                    return Live.NOT_REACHED;
                }
                return new Live(true, session.getEndpointS256());
            }
            if ("A2A".equals(protocol)) {
                A2aAgentDirectory directory = agents.getIfAvailable();
                Optional<String> url = directory == null ? Optional.empty() : directory.resolve(owner);
                if (url.isEmpty()) {
                    return Live.NOT_REACHED;
                }
                return new Live(true, fingerprint(url.get()));
            }
            return Live.NOT_REACHED;
        } catch (RuntimeException e) {
            log.warn("Where '{}' is reached now couldn't be read ({}); no label applies to its steps until it can",
                    owner, e.getClass().getSimpleName());
            return new Live(true, null);
        }
    }

    private static String fingerprint(String url) {
        try {
            return EndpointFingerprint.of(url).s256();
        } catch (RuntimeException e) {
            return null; // an address that can't be read binds no label
        }
    }
}
