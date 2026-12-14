package com.ws.wsAgenticSecurityGateway.protocol.readiness;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.security.ProtocolRouteRegistry;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequestWrapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.boot.autoconfigure.security.SecurityProperties;
import org.springframework.boot.availability.AvailabilityChangeEvent;
import org.springframework.boot.availability.ReadinessState;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.io.BufferedReader;
import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Every protocol door turns a request away while the gateway is starting (engine plan section 19, Step 49), before the
 * sign-in check, with the answer a server gives when it can't take a request for now: 503, Retry-After, and the
 * gateway's own JSON-RPC error saying it is starting. Found live: a request that reached a door during startup got
 * "couldn't handle this request", or ran before the policies had loaded.
 */
class DoorReadinessFilterTest {

    private final ObjectMapper json = new ObjectMapper();
    private final ProtocolRouteRegistry doors = new ProtocolRouteRegistry();
    private final DoorReadiness readiness = new DoorReadiness();
    private DoorReadinessFilter filter;

    @BeforeEach
    void setUp() {
        // as the adapters register them: the session door, the stateless door and the A2A door
        doors.registerProtectedPrefix("/mcp");
        doors.registerProtectedPrefix("/stateless/mcp");
        doors.registerProtectedPrefix("/a2a");
        filter = new DoorReadinessFilter(readiness, doors);
    }

    private static MockHttpServletRequest post(String uri) {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", uri);
        request.setContentType("application/json");
        request.setContent("{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{}}"
                .getBytes(StandardCharsets.UTF_8));
        return request;
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"/mcp", "/stateless/mcp", "/a2a", "/mcp/", "/stateless/mcp/extra"})
    @DisplayName("while starting, every door answers 503 with Retry-After and the gateway's 'still starting' error, "
            + "and nothing behind it runs")
    void startingTurnsEveryDoorsRequestAway(String uri) throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(post(uri), response, chain);

        assertThat(chain.getRequest()).as("nothing behind the check ran").isNull();
        assertThat(response.getStatus()).isEqualTo(503);
        assertThat(response.getHeader("Retry-After")).isEqualTo("5");
        assertThat(response.getContentType()).startsWith("application/json");
        JsonNode body = json.readTree(response.getContentAsString());
        assertThat(body.path("jsonrpc").asText()).isEqualTo("2.0");
        assertThat(body.path("error").path("code").asInt()).isEqualTo(GatewayErrorCode.GATEWAY_NOT_READY.getCode())
                .isEqualTo(-33021);
        assertThat(body.path("error").path("message").asText())
                .isEqualTo("The gateway is still starting. Please try again in a moment.");
        assertThat(body.path("error").path("data").path("state").asText()).isEqualTo("starting");
        assertThat(body.path("error").path("data").path("retryAfterSeconds").asInt()).isEqualTo(5);
        assertThat(body.path("id").isNull()).as("the request wasn't read").isTrue();
        assertThat(readiness.describe()).containsEntry("turnedAway", 1L);
    }

    @Test
    @DisplayName("an event stream or a session's end is turned away the same way")
    void streamsAndEndsToo() throws Exception {
        for (String method : new String[] {"GET", "DELETE"}) {
            MockHttpServletResponse response = new MockHttpServletResponse();
            MockFilterChain chain = new MockFilterChain();

            filter.doFilter(new MockHttpServletRequest(method, "/mcp"), response, chain);

            assertThat(chain.getRequest()).as(method).isNull();
            assertThat(response.getStatus()).as(method).isEqualTo(503);
        }
    }

    @Test
    @DisplayName("the request's body is never read: it is turned away before anything looks at it")
    void theBodyIsNeverRead() throws Exception {
        MockHttpServletRequest request = post("/mcp");
        HttpServletRequestWrapper unreadable = new HttpServletRequestWrapper(request) {
            @Override
            public ServletInputStream getInputStream() {
                throw new AssertionError("the body was read");
            }

            @Override
            public BufferedReader getReader() {
                throw new AssertionError("the body was read");
            }

            @Override
            public String getParameter(String name) {
                throw new AssertionError("the body was read for a parameter");
            }
        };
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(unreadable, response, new MockFilterChain());

        assertThat(response.getStatus()).isEqualTo(503);
    }

    @Test
    @DisplayName("an address spelled with an encoded letter that the server routes to a door is turned away too")
    void anEncodedAddressRoutedToADoor() throws Exception {
        MockHttpServletRequest request = post("/stateless/%6Dcp");
        request.setServletPath("/stateless/mcp");
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, response, chain);

        assertThat(chain.getRequest()).isNull();
        assertThat(response.getStatus()).isEqualTo(503);
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"/api/admin/dashboard/health", "/.well-known/agent-card.json", "/api/tasks/turn/t-1",
            "/x", "/"})
    @DisplayName("everything that isn't a door goes on as before, the dashboard's Health included")
    void otherRoutesGoOn(String uri) throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(post(uri), response, chain);

        assertThat(chain.getRequest()).isNotNull();
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(readiness.describe()).containsEntry("turnedAway", 0L);
    }

    @Test
    @DisplayName("a browser's preflight goes on, so its own answer isn't hidden")
    void preflightGoesOn() throws Exception {
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(new MockHttpServletRequest("OPTIONS", "/mcp"), new MockHttpServletResponse(), chain);

        assertThat(chain.getRequest()).isNotNull();
    }

    @Test
    @DisplayName("once ready, every door's request goes on")
    void readyLetsEverythingThrough() throws Exception {
        readiness.onReadiness(new AvailabilityChangeEvent<>(this, ReadinessState.ACCEPTING_TRAFFIC));

        for (String uri : new String[] {"/mcp", "/stateless/mcp", "/a2a"}) {
            MockFilterChain chain = new MockFilterChain();
            MockHttpServletResponse response = new MockHttpServletResponse();

            filter.doFilter(post(uri), response, chain);

            assertThat(chain.getRequest()).as(uri).isNotNull();
            assertThat(response.getStatus()).as(uri).isEqualTo(200);
        }
    }

    @Test
    @DisplayName("after the gateway stops taking traffic, the doors say so in words that don't say it's starting")
    void notTakingRequestsAfterReady() throws Exception {
        readiness.onReadiness(new AvailabilityChangeEvent<>(this, ReadinessState.ACCEPTING_TRAFFIC));
        readiness.onReadiness(new AvailabilityChangeEvent<>(this, ReadinessState.REFUSING_TRAFFIC));
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(post("/mcp"), response, new MockFilterChain());

        assertThat(response.getStatus()).isEqualTo(503);
        JsonNode error = json.readTree(response.getContentAsString()).path("error");
        assertThat(error.path("message").asText())
                .isEqualTo("The gateway isn't taking requests right now. Please try again in a moment.");
        assertThat(error.path("data").path("state").asText()).isEqualTo("not-ready");
    }

    @Test
    @DisplayName("a door registered later is covered the moment it registers")
    void aLaterDoorIsCovered() throws Exception {
        MockFilterChain before = new MockFilterChain();
        filter.doFilter(post("/future-door"), new MockHttpServletResponse(), before);
        assertThat(before.getRequest()).isNotNull();

        doors.registerProtectedPrefix("/future-door");
        MockHttpServletResponse response = new MockHttpServletResponse();
        filter.doFilter(post("/future-door"), response, new MockFilterChain());

        assertThat(response.getStatus()).isEqualTo(503);
    }

    @Test
    @DisplayName("the check runs on every request, ahead of the sign-in check and of every door's own filters")
    void runsAheadOfTheSignInCheck() {
        FilterRegistrationBean<DoorReadinessFilter> registration =
                new DoorReadinessConfig().doorReadinessFilterRegistration(readiness, doors);

        assertThat(registration.getUrlPatterns()).containsExactly("/*");
        assertThat(registration.getOrder()).isLessThan(SecurityProperties.DEFAULT_FILTER_ORDER)
                .as("before the token step (1), the run tag (2) and the doors' filters (3)").isLessThan(1);
        assertThat(registration.getFilter()).isInstanceOf(DoorReadinessFilter.class);
    }
}
