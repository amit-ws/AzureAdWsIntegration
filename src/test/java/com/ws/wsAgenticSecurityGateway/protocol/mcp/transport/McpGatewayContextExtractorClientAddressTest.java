package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;

import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestAttributeKeys;
import com.ws.wsAgenticSecurityGateway.security.ClientAddress;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The address the rules see as a request's source, and the stateless door's records carry, on both MCP doors (M1 final
 * review): read by the gateway's own rule for forwarded addresses ({@link ClientAddress}), not taken as whatever
 * connected. With Tomcat's own reading of forwarded addresses switched off, a gateway behind an ingress otherwise gave
 * every rule the ingress's address.
 */
class McpGatewayContextExtractorClientAddressTest {

    /** A gateway behind an ingress in 10.244.0.0/16, listed as a trusted proxy. */
    private final McpGatewayContextExtractor extractor =
            new McpGatewayContextExtractor(new ClientAddress("127.0.0.1,::1,10.244.0.0/16"));

    @Test
    @DisplayName("through a trusted proxy, the rules see the address the proxy forwarded for")
    void throughATrustedProxy() {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/mcp");
        req.setRemoteAddr("10.244.1.7");
        req.addHeader("X-Forwarded-For", "203.0.113.9");

        assertThat(extractor.extract(req).get(RequestAttributeKeys.CLIENT_IP)).isEqualTo("203.0.113.9");
    }

    @Test
    @DisplayName("on a direct connection, an address the caller wrote is ignored")
    void directConnectionIgnoresWhatTheCallerWrote() {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/mcp");
        req.setRemoteAddr("198.51.100.4");
        req.addHeader("X-Forwarded-For", "10.244.9.9");

        assertThat(extractor.extract(req).get(RequestAttributeKeys.CLIENT_IP)).isEqualTo("198.51.100.4");
    }

    @Test
    @DisplayName("forwarding headers never reach the rules as headers: the caller's address comes only from the "
            + "gateway's rule")
    void addressHeadersStayOutOfTheHeaderBag() {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/mcp");
        req.setRemoteAddr("198.51.100.4");
        req.addHeader("X-Forwarded-For", "10.20.0.5");
        req.addHeader("X-Real-IP", "10.20.0.5");
        req.addHeader("Forwarded", "for=10.20.0.5");
        req.addHeader("X-Request-Id", "r-1");

        @SuppressWarnings("unchecked")
        Map<String, String> headers = (Map<String, String>) extractor.extract(req).get(RequestAttributeKeys.HTTP_HEADERS);

        assertThat(headers).containsKey("X-Request-Id").doesNotContainKeys("X-Forwarded-For", "X-Real-IP", "Forwarded");
    }
}

