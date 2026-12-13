package com.ws.wsAgenticSecurityGateway.security;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.authConfig.service.AuthConfigService;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.A2aTransportConfig;
import jakarta.servlet.Filter;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Import;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockServletContext;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.web.context.support.AnnotationConfigWebApplicationContext;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The sign-in check in the real Spring Security chain (M1): while sign-in is on, a request routed to a protocol door
 * needs a sign-in however its address was spelled. Found by the M1 re-review: only the matcher was tested, so putting
 * the old matcher back in the chain (the address as sent) passed every test while the chain let an encoded address
 * through again.
 */
class DataPlaneChainTest {

    @Configuration
    @EnableWebSecurity
    @Import(GatewaySecurityConfig.class)
    static class Chain {
        @Bean
        AuthConfigService authConfigService() {
            AuthConfigService auth = mock(AuthConfigService.class);
            when(auth.getEffectiveMode()).thenReturn("oauth2");
            return auth;
        }

        @Bean
        MultiIssuerJwtDecoder multiIssuerJwtDecoder() {
            return mock(MultiIssuerJwtDecoder.class);
        }

        @Bean
        ProtocolRouteRegistry protocolRouteRegistry() {
            ProtocolRouteRegistry routes = new ProtocolRouteRegistry();
            routes.registerProtectedPrefix("/mcp");
            routes.registerProtectedPrefix("/stateless/mcp");
            routes.registerProtectedPrefix(A2aTransportConfig.A2A_DATA_PLANE_PREFIX);
            return routes;
        }
    }

    private static AnnotationConfigWebApplicationContext context;
    private static Filter chain;

    @BeforeAll
    static void start() {
        context = new AnnotationConfigWebApplicationContext();
        context.setServletContext(new MockServletContext());
        context.register(Chain.class);
        context.refresh();
        chain = context.getBean("springSecurityFilterChain", Filter.class);
    }

    @AfterAll
    static void stop() {
        context.close();
    }

    /** A request as the server routes it: the address as sent, and the path it's routed by. */
    private static MockHttpServletRequest routed(String httpMethod, String sent, String servletPath, String pathInfo) {
        MockHttpServletRequest request = new MockHttpServletRequest(httpMethod, sent);
        request.setServletPath(servletPath);
        request.setPathInfo(pathInfo);
        return request;
    }

    @Test
    @DisplayName("an unsigned request to any door is refused by the chain itself (HTTP 401), an encoded letter in its "
            + "address included, and reaches nothing behind it")
    void anUnsignedRequestToADoorIsRefusedHoweverItsAddressIsSpelled() throws Exception {
        String[][] requests = {
                {"POST", "/mcp", "/mcp", null},
                {"POST", "/%6Dcp", "/mcp", null},
                {"DELETE", "/%6Dcp/mcp", "/mcp", "/mcp"},
                {"GET", "/%6Dcp", "/mcp", null},
                {"POST", "/stateless/mcp", "/stateless/mcp", null},
                {"POST", "/stateless/%6Dcp/stateless/mcp", "/stateless/mcp", "/stateless/mcp"},
                {"POST", "/%61%32a", "/a2a", null}};
        for (String[] r : requests) {
            MockHttpServletResponse response = new MockHttpServletResponse();
            MockFilterChain behind = new MockFilterChain();

            chain.doFilter(routed(r[0], r[1], r[2], r[3]), response, behind);

            assertThat(response.getStatus()).as(r[0] + " " + r[1]).isEqualTo(401);
            assertThat(behind.getRequest()).as(r[0] + " " + r[1] + " reaches nothing behind the check").isNull();
        }
    }

    @Test
    @DisplayName("a request to any other address goes on as before")
    void otherAddressesGoOnAsBefore() throws Exception {
        MockFilterChain behind = new MockFilterChain();

        chain.doFilter(routed("GET", "/.well-known/agent-card.json", "/.well-known/agent-card.json", null),
                new MockHttpServletResponse(), behind);

        assertThat(behind.getRequest()).isNotNull();
    }

    @Test
    @DisplayName("the agent door's sign-in reader runs at exactly the address the door is served at, first")
    void theAgentDoorsSignInReaderIsRegisteredAtItsAddress() {
        FilterRegistrationBean<GatewayOAuth2Filter> registration =
                new A2aTransportConfig(new ProtocolRouteRegistry()).a2aOAuth2FilterRegistration(
                        mock(GatewayAuditService.class), mock(TokenClassificationService.class),
                        mock(AuthConfigService.class), mock(TenantResolver.class), ClientAddress.loopbackOnly());

        assertThat(registration.getUrlPatterns()).containsExactly("/a2a");
        assertThat(registration.getOrder()).isEqualTo(1);
        assertThat(registration.getFilter()).isInstanceOf(GatewayOAuth2Filter.class);
    }
}
