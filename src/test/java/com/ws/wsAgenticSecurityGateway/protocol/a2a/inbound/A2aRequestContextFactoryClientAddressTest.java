package com.ws.wsAgenticSecurityGateway.protocol.a2a.inbound;

import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestAttributeKeys;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestContext;
import com.ws.wsAgenticSecurityGateway.security.ClientAddress;
import com.ws.wsAgenticSecurityGateway.security.workload.WorkloadIdentity;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The address the rules see as an agent-to-agent request's source (M1 final review): read by the gateway's own rule for
 * forwarded addresses ({@link ClientAddress}), as on the MCP doors, not taken as whatever connected.
 */
class A2aRequestContextFactoryClientAddressTest {

    /** A gateway behind an ingress in 10.244.0.0/16, listed as a trusted proxy. */
    private final ClientAddress addresses = new ClientAddress("127.0.0.1,::1,10.244.0.0/16");

    @Test
    @DisplayName("through a trusted proxy, the rules see the address the proxy forwarded for")
    void throughATrustedProxy() {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/a2a");
        req.setRemoteAddr("10.244.1.7");
        req.addHeader("X-Forwarded-For", "203.0.113.9");

        RequestContext rc = A2aRequestContextFactory.from(req, addresses, null, WorkloadIdentity.ANONYMOUS);

        assertThat(rc.attributes().get(RequestAttributeKeys.CLIENT_IP)).isEqualTo("203.0.113.9");
    }

    @Test
    @DisplayName("on a direct connection, an address the caller wrote is ignored")
    void directConnectionIgnoresWhatTheCallerWrote() {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/a2a");
        req.setRemoteAddr("198.51.100.4");
        req.addHeader("X-Forwarded-For", "10.244.9.9");

        RequestContext rc = A2aRequestContextFactory.from(req, addresses, null, WorkloadIdentity.ANONYMOUS);

        assertThat(rc.attributes().get(RequestAttributeKeys.CLIENT_IP)).isEqualTo("198.51.100.4");
    }
}
