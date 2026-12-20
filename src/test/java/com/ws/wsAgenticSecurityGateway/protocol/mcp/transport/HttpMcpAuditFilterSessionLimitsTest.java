package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.event.BlockedSessionEvent;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.authConfig.service.AuthConfigService;
import com.ws.wsAgenticSecurityGateway.security.AgentAssertionVerifier;
import com.ws.wsAgenticSecurityGateway.security.ClientAddress;
import com.ws.wsAgenticSecurityGateway.security.GatewayOAuth2Filter;
import com.ws.wsAgenticSecurityGateway.security.IssuerTenants;
import com.ws.wsAgenticSecurityGateway.security.StsJwtDecoder;
import com.ws.wsAgenticSecurityGateway.security.TenantResolver;
import com.ws.wsAgenticSecurityGateway.security.TokenClassificationService;
import com.ws.wsAgenticSecurityGateway.sts.service.StsRevocationService;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicLong;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Sessions at the session door are cleaned up (engine plan section 19, Step 50). One sign-in can't pile up sessions:
 * past the most allowed, its least recently used session is closed, never the new one, and other sign-ins (another
 * person, or the same person through another client) are counted apart. Only requests the door lets through count as
 * use of a session, so one that only refused requests name is still let go when idle. A session the MCP library behind
 * the door dropped by itself is ended at the door too, once it is missing on two checks in a row, and never while the
 * gateway shuts down.
 */
class HttpMcpAuditFilterSessionLimitsTest {

    private static final String KC = "http://localhost:8180/realms/ws-gateway";
    private static final String OWNER = "alice-sub";
    private static final String OTHER = "bob-sub";
    private static final String AGENT = "market-data";
    private static final String PING = "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"ping\"}";

    private final ObjectMapper json = new ObjectMapper();
    private final AuthConfigService authConfig = mock(AuthConfigService.class);
    private final IssuerTenants issuerTenants = mock(IssuerTenants.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final AgentRegistryService registry = mock(AgentRegistryService.class);
    private final AtomicLong now = new AtomicLong(1_000);
    private final List<String> endedInLibrary = new ArrayList<>();
    private HttpMcpAuditFilter filter;

    @BeforeEach
    void setUp() {
        when(authConfig.getEffectiveMode()).thenReturn("oauth2");
        when(issuerTenants.lookup(any())).thenReturn(new IssuerTenants.Lookup(null, IssuerTenants.Outcome.NONE));
        when(issuerTenants.lookup(KC)).thenReturn(new IssuerTenants.Lookup("amitdev.local", IssuerTenants.Outcome.ONE));
        TenantResolver tenants = new TenantResolver(authConfig, issuerTenants, mock(StsJwtDecoder.class));
        filter = new HttpMcpAuditFilter(registry, mock(AgentCapabilityFilterService.class), audit, json,
                mock(TokenClassificationService.class), mock(StsRevocationService.class), tenants,
                mock(AgentAssertionVerifier.class), ClientAddress.loopbackOnly());
        filter.useClock(now::get);
        filter.endLibrarySessionsWith(endedInLibrary::add);
        GatewayAgentEntity agent = mock(GatewayAgentEntity.class);
        when(agent.getId()).thenReturn(UUID.randomUUID());
        when(registry.discoverAgent(any(), any(), any(), any(), any(), any(), any())).thenReturn(agent);
    }

    @SuppressWarnings("unchecked")
    private boolean known(String session) {
        return ((Set<String>) ReflectionTestUtils.getField(filter, "knownSessionIds")).contains(session);
    }

    @SuppressWarnings("unchecked")
    private Map<String, Long> lastSeen() {
        return (Map<String, Long>) ReflectionTestUtils.getField(filter, "lastSeen");
    }

    /** A message on {@code session} (none: no header), signed in as {@code subject} through {@code client}. */
    private static MockHttpServletRequest on(String httpMethod, String body, String session, String subject,
                                             String client) {
        MockHttpServletRequest request = new MockHttpServletRequest(httpMethod, "/mcp");
        if (body != null) {
            request.setContentType("application/json");
            request.setContent(body.getBytes(StandardCharsets.UTF_8));
        }
        request.setAttribute(GatewayOAuth2Filter.ATTR_ISSUER, KC);
        request.setAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS, new HashMap<>(Map.of("iss", KC)));
        request.setAttribute(GatewayOAuth2Filter.ATTR_SUBJECT, subject);
        request.setAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID, client);
        if (session != null) {
            request.addHeader("Mcp-Session-Id", session);
        }
        return request;
    }

    /** Opens {@code session} through the door as the library does, signed in as {@code subject} through {@code client}. */
    private void open(String session, String subject, String client) throws Exception {
        String initialize = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":"
                + "\"2025-03-26\",\"capabilities\":{},\"clientInfo\":{\"name\":\"" + client + "\",\"version\":\"1\"}}}";
        filter.doFilter(on("POST", initialize, null, subject, client), new MockHttpServletResponse(),
                new MockFilterChain(new HttpServlet() {
                    @Override
                    protected void service(HttpServletRequest req, HttpServletResponse res) throws IOException {
                        res.setHeader("Mcp-Session-Id", session);
                        res.setContentType("application/json");
                        res.getWriter().write("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}");
                    }
                }));
        assertThat(known(session)).as(session + " opened").isTrue();
    }

    private static MockFilterChain library() {
        return new MockFilterChain(new HttpServlet() {
            @Override
            protected void service(HttpServletRequest req, HttpServletResponse res) throws IOException {
                res.setContentType("application/json");
                res.getWriter().write("{\"jsonrpc\":\"2.0\",\"id\":6,\"result\":{}}");
            }
        });
    }

    @Test
    @DisplayName("a sign-in past the most sessions allowed has its least recently used session closed, never the new one")
    void aSignInCantPileUpSessions() throws Exception {
        filter.capSessionsPerSignIn(2);
        now.set(1_000);
        open("s-1", OWNER, AGENT);
        now.set(2_000);
        open("s-2", OWNER, AGENT);
        now.set(3_000);
        filter.doFilter(on("POST", PING, "s-1", OWNER, AGENT), new MockHttpServletResponse(), library());
        now.set(4_000);
        open("s-3", OWNER, AGENT);

        assertThat(known("s-1")).as("used more recently, so kept").isTrue();
        assertThat(known("s-2")).as("the least recently used is closed").isFalse();
        assertThat(known("s-3")).as("the new session is never the one closed").isTrue();
        assertThat(endedInLibrary).containsExactly("s-2");
        verify(registry).disconnectSession("s-2");
        verify(audit).auditServerSessionClosedByGateway(eq("s-2"), eq(AGENT), contains("more than 2 sessions"));

        MockHttpServletResponse after = new MockHttpServletResponse();
        filter.doFilter(on("POST", PING, "s-2", OWNER, AGENT), after, library());
        assertThat(after.getStatus()).as("anything sent on it is told it has ended").isEqualTo(404);
    }

    @Test
    @DisplayName("another person, and the same person through another client, are counted apart")
    void eachSignInIsCountedApart() throws Exception {
        filter.capSessionsPerSignIn(1);
        open("s-1", OWNER, AGENT);
        open("s-2", OTHER, AGENT);
        open("s-3", OWNER, "agentic-console");

        assertThat(known("s-1")).isTrue();
        assertThat(known("s-2")).isTrue();
        assertThat(known("s-3")).isTrue();
        verify(registry, never()).disconnectSession(anyString());
    }

    @Test
    @DisplayName("with no most set, a sign-in's sessions are never closed for their number")
    void noLimit() throws Exception {
        filter.capSessionsPerSignIn(0);
        open("s-1", OWNER, AGENT);
        open("s-2", OWNER, AGENT);
        open("s-3", OWNER, AGENT);
        assertThat(known("s-1")).isTrue();
        assertThat(known("s-2")).isTrue();
        verify(registry, never()).disconnectSession(anyString());
    }

    @Test
    @DisplayName("a request the door refuses isn't use of the session; one it lets through is")
    void refusedRequestsAreNotUse() throws Exception {
        now.set(1_000);
        open("s-1", OWNER, AGENT);

        now.set(5_000);
        filter.doFilter(on("POST", PING, "s-1", OTHER, AGENT), new MockHttpServletResponse(), library());
        filter.doFilter(on("GET", null, "s-1", OTHER, AGENT), new MockHttpServletResponse(), library());
        assertThat(lastSeen().get("s-1")).as("another sign-in's refused requests").isEqualTo(1_000L);

        now.set(6_000);
        filter.doFilter(on("POST", PING, "s-1", OWNER, AGENT), new MockHttpServletResponse(), library());
        assertThat(lastSeen().get("s-1")).isEqualTo(6_000L);
        now.set(7_000);
        filter.doFilter(on("GET", null, "s-1", OWNER, AGENT), new MockHttpServletResponse(), library());
        assertThat(lastSeen().get("s-1")).as("its own event stream").isEqualTo(7_000L);
    }

    @Test
    @DisplayName("a session the library dropped is ended at the door once it is missing on two checks in a row")
    void sessionsTheLibraryDroppedAreEnded() {
        DoorSessions.opened(filter, "s-1", "amitdev.local", KC, OWNER, AGENT, AGENT);
        DoorSessions.opened(filter, "s-2", "amitdev.local", KC, OWNER, AGENT, AGENT);
        Set<String> dropped = ConcurrentHashMap.newKeySet();
        filter.libraryHoldsWith(id -> !dropped.contains(id));
        dropped.add("s-2");

        assertThat(filter.forgetSessionsTheLibraryDropped()).as("missing once: its client may be ending it now")
                .isZero();
        assertThat(known("s-2")).isTrue();
        assertThat(filter.forgetSessionsTheLibraryDropped()).isEqualTo(1);
        assertThat(known("s-2")).isFalse();
        assertThat(known("s-1")).isTrue();
        verify(registry).disconnectSession("s-2");
        verify(audit).auditServerSessionClosedByGateway(eq("s-2"), eq(AGENT), contains("dropped"));
        assertThat(filter.forgetSessionsTheLibraryDropped()).as("safe to run again").isZero();
    }

    @Test
    @DisplayName("a session ended by a block leaves the library at once and is then forgotten with no second record: "
            + "its end was recorded with the block, and the client is told it has ended (Step 48)")
    void aBlockedSessionIsForgottenQuietly() throws Exception {
        DoorSessions.opened(filter, "s-1", "amitdev.local", KC, OWNER, AGENT, AGENT);
        Set<String> dropped = ConcurrentHashMap.newKeySet();
        filter.libraryHoldsWith(id -> !dropped.contains(id));
        filter.endLibrarySessionsWith(id -> {
            endedInLibrary.add(id);
            return dropped.add(id);
        });

        filter.onBlockedSessionEvent(new BlockedSessionEvent("s-1", "HUMAN", "alice"));
        assertThat(endedInLibrary).containsExactly("s-1");
        filter.forgetSessionsTheLibraryDropped();
        assertThat(known("s-1")).as("missing once: answered with the block's reason a moment longer").isTrue();
        assertThat(filter.forgetSessionsTheLibraryDropped()).isEqualTo(1);

        assertThat(known("s-1")).isFalse();
        verify(audit, never()).auditServerSessionClosedByGateway(anyString(), any(), any());
        verify(registry, never()).disconnectSession(anyString());
        MockHttpServletResponse response = new MockHttpServletResponse();
        filter.doFilter(on("POST", PING, "s-1", OWNER, AGENT), response, new MockFilterChain());
        assertThat(response.getStatus()).as("told it has ended, so the client opens a new session").isEqualTo(404);
    }

    @Test
    @DisplayName("a session missing once and then back in the library starts over")
    void aSessionBackInTheLibraryStartsOver() {
        DoorSessions.opened(filter, "s-1", "amitdev.local", KC, OWNER, AGENT, AGENT);
        Set<String> dropped = ConcurrentHashMap.newKeySet();
        filter.libraryHoldsWith(id -> !dropped.contains(id));

        dropped.add("s-1");
        filter.forgetSessionsTheLibraryDropped();
        dropped.clear();
        filter.forgetSessionsTheLibraryDropped();
        dropped.add("s-1");
        assertThat(filter.forgetSessionsTheLibraryDropped()).isZero();
        assertThat(known("s-1")).isTrue();
    }

    @Test
    @DisplayName("while the gateway shuts down, sessions missing from the library aren't taken as dropped")
    void notWhileShuttingDown() {
        DoorSessions.opened(filter, "s-1", "amitdev.local", KC, OWNER, AGENT, AGENT);
        filter.libraryHoldsWith(id -> false);
        filter.stopping();

        filter.forgetSessionsTheLibraryDropped();
        assertThat(filter.forgetSessionsTheLibraryDropped()).isZero();
        assertThat(known("s-1")).isTrue();
        verify(registry, never()).disconnectSession(anyString());
    }
}
