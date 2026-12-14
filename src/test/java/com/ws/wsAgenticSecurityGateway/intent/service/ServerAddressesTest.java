package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.EndpointFingerprint;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.outbound.A2aAgentDirectory;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSession;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSessionManager;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.ObjectProvider;

import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Where a server or agent is reached now (build order step 35): an MCP server by its live session's address, an agent
 * by the address the gateway reaches it at; not reached when neither is known; and an address that can't be read
 * applies no label rather than the last one seen.
 */
class ServerAddressesTest {

    private final McpSessionManager sessions = mock(McpSessionManager.class);
    private final A2aAgentDirectory agents = mock(A2aAgentDirectory.class);

    @SuppressWarnings("unchecked")
    private ServerAddresses addresses() {
        ObjectProvider<McpSessionManager> s = mock(ObjectProvider.class);
        when(s.getIfAvailable()).thenReturn(sessions);
        ObjectProvider<A2aAgentDirectory> a = mock(ObjectProvider.class);
        when(a.getIfAvailable()).thenReturn(agents);
        return new ServerAddresses(s, a);
    }

    private static McpSession session(String tenant, boolean active, String endpoint) {
        McpSession session = mock(McpSession.class);
        when(session.getWsTenantName()).thenReturn(tenant);
        when(session.isActive()).thenReturn(active);
        when(session.getEndpointS256()).thenReturn(endpoint);
        return session;
    }

    @Test
    @DisplayName("an MCP server is where its live session of the same tenant is; no session, an inactive one or "
            + "another tenant's is not reached")
    void mcp() {
        McpSession broker = session("acme", true, "e-broker");
        when(sessions.findSession("broker")).thenReturn(Optional.of(broker));
        assertThat(addresses().live("acme", "MCP", "broker")).isEqualTo(new ServerAddresses.Live(true, "e-broker"));
        assertThat(addresses().live("other", "MCP", "broker")).isEqualTo(ServerAddresses.Live.NOT_REACHED);
        McpSession idle = session("acme", false, "e-idle");
        when(sessions.findSession("idle")).thenReturn(Optional.of(idle));
        assertThat(addresses().live("acme", "MCP", "idle")).isEqualTo(ServerAddresses.Live.NOT_REACHED);
        when(sessions.findSession("gone")).thenReturn(Optional.empty());
        assertThat(addresses().live("acme", "MCP", "gone")).isEqualTo(ServerAddresses.Live.NOT_REACHED);
        assertThat(addresses().live("acme", null, "broker")).isEqualTo(ServerAddresses.Live.NOT_REACHED);
        assertThat(addresses().live("acme", "SMTP", "broker")).isEqualTo(ServerAddresses.Live.NOT_REACHED);
    }

    @Test
    @DisplayName("an agent is at the address the gateway reaches it at, fingerprinted the way its card was kept")
    void a2a() {
        when(agents.resolve("advisor")).thenReturn(Optional.of("https://advisor.example:11001/a2a?x=1"));
        assertThat(addresses().live("acme", "A2A", "advisor")).isEqualTo(new ServerAddresses.Live(true,
                EndpointFingerprint.of("https://advisor.example:11001/a2a").s256()));
        when(agents.resolve("nobody")).thenReturn(Optional.empty());
        assertThat(addresses().live("acme", "A2A", "nobody")).isEqualTo(ServerAddresses.Live.NOT_REACHED);
    }

    @Test
    @DisplayName("an address that can't be read counts as reached with none, so no label applies")
    void failsClosed() {
        when(sessions.findSession("broker")).thenThrow(new IllegalStateException("boom"));
        assertThat(addresses().live("acme", "MCP", "broker")).isEqualTo(new ServerAddresses.Live(true, null));
        when(agents.resolve("advisor")).thenReturn(Optional.of("not a url"));
        assertThat(addresses().live("acme", "A2A", "advisor")).isEqualTo(new ServerAddresses.Live(true, null));
    }
}
