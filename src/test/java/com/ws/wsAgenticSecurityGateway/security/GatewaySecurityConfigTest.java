package com.ws.wsAgenticSecurityGateway.security;

import com.ws.wsAgenticSecurityGateway.authConfig.service.AuthConfigService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.web.util.matcher.RequestMatcher;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Which requests the sign-in check (the data-plane security chain) takes: every request the server routes to a
 * protocol door while sign-in is on, whatever its address looked like as sent (found by the M1 review).
 */
class GatewaySecurityConfigTest {

    private final ProtocolRouteRegistry routes = new ProtocolRouteRegistry();
    private final AuthConfigService auth = mock(AuthConfigService.class);
    private final RequestMatcher dataPlane = GatewaySecurityConfig.dataPlane(routes, auth);

    private static MockHttpServletRequest routed(String sent, String servletPath, String pathInfo) {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", sent);
        request.setServletPath(servletPath);
        request.setPathInfo(pathInfo);
        return request;
    }

    @Test
    @DisplayName("with sign-in on, the doors' requests are checked, an encoded letter in the address included")
    void signInOn_everyDoorRequestIsChecked() {
        routes.registerProtectedPrefix("/mcp");
        routes.registerProtectedPrefix("/stateless/mcp");
        routes.registerProtectedPrefix("/a2a");
        when(auth.getEffectiveMode()).thenReturn("oauth2");

        assertThat(dataPlane.matches(routed("/stateless/mcp", "/stateless/mcp", null))).isTrue();
        assertThat(dataPlane.matches(routed("/stateless/%6Dcp/stateless/mcp", "/stateless/mcp", "/stateless/mcp")))
                .isTrue();
        assertThat(dataPlane.matches(routed("/%6Dcp", "/mcp", null))).isTrue();
        assertThat(dataPlane.matches(routed("/%61%32a", "/a2a", null))).isTrue();
        assertThat(dataPlane.matches(routed("/api/admin/agents", "/api/admin/agents", null))).isFalse();
    }

    @Test
    @DisplayName("with sign-in off, no request is taken by the sign-in check, as before")
    void signInOff_nothingIsChecked() {
        routes.registerProtectedPrefix("/mcp");
        when(auth.getEffectiveMode()).thenReturn("none");

        assertThat(dataPlane.matches(routed("/mcp", "/mcp", null))).isFalse();
        assertThat(dataPlane.matches(routed("/%6Dcp", "/mcp", null))).isFalse();
    }
}
