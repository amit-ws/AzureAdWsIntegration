package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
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
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.mockito.ArgumentCaptor;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Opening a session at the session door (M1, fifth review). An initialize request opens a new session whatever session
 * its header names, so nothing about the named session is checked, told or recorded for it (its checks ran, the answer
 * told its state, and the refusal was recorded as its owner's). With sign-in on, a sign-in that doesn't say who it is
 * can't open a session (the session opened, then nothing sent on it could be used), and a session opened while sign-in
 * was off has ended for every sign-in. Only a session the gateway has finished registering can run anything (one whose
 * registration failed, or a test client's, ran tools with no approval or profile applied), and the library's answer to
 * an initialize is held until the session it names is registered (a request sent the moment the answer arrived could
 * run first). The session's records are filed under its tenant and opener from its opening, and the address recorded
 * for it is one the gateway can vouch for (the first forwarded address was taken as written, and a long one stopped
 * the session being registered).
 */
class HttpMcpAuditFilterOpeningTest {

    private static final String KC = "http://localhost:8180/realms/ws-gateway";
    private static final String SESSION = "s-alice";
    private static final String OWNER = "alice-sub";
    private static final String INTRUDER = "mallory-sub";
    private static final String AGENT = "market-data";
    private static final String CALL =
            "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"quote\",\"arguments\":{}}}";
    private static final String PING = "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"ping\"}";
    private static final String LIST = "{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"tools/list\"}";
    private static final String OPENED = "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}";

    private final ObjectMapper json = new ObjectMapper();
    private final AuthConfigService authConfig = mock(AuthConfigService.class);
    private final IssuerTenants issuerTenants = mock(IssuerTenants.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final AgentRegistryService registry = mock(AgentRegistryService.class);
    private final StsRevocationService revocations = mock(StsRevocationService.class);
    private final AtomicInteger served = new AtomicInteger();
    private HttpMcpAuditFilter filter;

    @BeforeEach
    void setUp() {
        when(authConfig.getEffectiveMode()).thenReturn("oauth2");
        when(issuerTenants.lookup(any())).thenReturn(new IssuerTenants.Lookup(null, IssuerTenants.Outcome.NONE));
        when(issuerTenants.lookup(KC)).thenReturn(new IssuerTenants.Lookup("amitdev.local", IssuerTenants.Outcome.ONE));
        TenantResolver tenants = new TenantResolver(authConfig, issuerTenants, mock(StsJwtDecoder.class));
        filter = new HttpMcpAuditFilter(registry, mock(AgentCapabilityFilterService.class), audit, json,
                mock(TokenClassificationService.class), revocations, tenants, mock(AgentAssertionVerifier.class),
                ClientAddress.loopbackOnly());
        DoorSessions.opened(filter, SESSION, "amitdev.local", KC, OWNER, AGENT, AGENT);
    }

    @SuppressWarnings("unchecked")
    private Set<String> blocked() {
        return (Set<String>) ReflectionTestUtils.getField(filter, "blockedSessionIds");
    }

    @SuppressWarnings("unchecked")
    private boolean known(String session) {
        return ((Set<String>) ReflectionTestUtils.getField(filter, "knownSessionIds")).contains(session);
    }

    /** A message on {@code session} (none: no header), signed in at Keycloak as {@code subject}, the agent market-data. */
    private static MockHttpServletRequest on(String httpMethod, String body, String session, String subject) {
        MockHttpServletRequest request = new MockHttpServletRequest(httpMethod, "/mcp");
        if (body != null) {
            request.setContentType("application/json");
            request.setContent(body.getBytes(StandardCharsets.UTF_8));
        }
        request.setAttribute(GatewayOAuth2Filter.ATTR_ISSUER, KC);
        request.setAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS, new HashMap<>(Map.of("iss", KC)));
        request.setAttribute(GatewayOAuth2Filter.ATTR_SUBJECT, subject);
        request.setAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID, AGENT);
        request.setAttribute(GatewayOAuth2Filter.ATTR_JTI, "jti-" + subject);
        if (session != null) {
            request.addHeader("Mcp-Session-Id", session);
        }
        return request;
    }

    /** An initialize request signed in as {@code subject}, from a client that calls itself {@code clientName}. */
    private static MockHttpServletRequest initialize(String subject, String clientName) {
        return on("POST", "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":"
                + "\"2025-03-26\",\"capabilities\":{},\"clientInfo\":{\"name\":\"" + clientName + "\",\"version\":"
                + "\"1.0.0\"}}}", null, subject);
    }

    /** The library: counts what it's handed and answers with a result. */
    private MockFilterChain library() {
        return new MockFilterChain(new HttpServlet() {
            @Override
            protected void service(HttpServletRequest req, HttpServletResponse res) throws IOException {
                served.incrementAndGet();
                res.setContentType("application/json");
                res.getWriter().write("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"tools\":[]}}");
            }
        });
    }

    /**
     * The library opening a session as it does: it names the new session, writes its answer and sends it at once
     * (it flushes before it returns).
     */
    private MockFilterChain opening(String newSession) {
        return new MockFilterChain(new HttpServlet() {
            @Override
            protected void service(HttpServletRequest req, HttpServletResponse res) throws IOException {
                served.incrementAndGet();
                res.setHeader("Mcp-Session-Id", newSession);
                res.setContentType("application/json");
                res.setStatus(200);
                res.getWriter().write(OPENED);
                res.getWriter().flush();
                res.flushBuffer();
            }
        });
    }

    /** The agent registers as it does in the gateway: a session whose registration fails is closed (Step 50). */
    private void agentRegisters() {
        GatewayAgentEntity agent = mock(GatewayAgentEntity.class);
        when(agent.getId()).thenReturn(UUID.randomUUID());
        when(registry.discoverAgent(any(), any(), any(), any(), any(), any(), any())).thenReturn(agent);
    }

    private JsonNode body(MockHttpServletResponse response) throws Exception {
        return json.readTree(response.getContentAsString());
    }

    private void assertNotRegisteredRefusal(MockHttpServletResponse response) throws Exception {
        JsonNode error = body(response).path("error");
        assertThat(error.path("code").asInt()).isEqualTo(GatewayErrorCode.REGISTRY_ERROR.getCode());
        assertThat(error.path("message").asText()).isEqualTo(HttpMcpAuditFilter.NOT_REGISTERED);
    }

    /** A state of the session an initialize names, each of which refuses the session's own requests. */
    private record State(String name, Consumer<HttpMcpAuditFilterOpeningTest> arrange) {
        @Override
        public String toString() {
            return name;
        }
    }

    static Stream<State> namedSessionStates() {
        return Stream.of(
                new State("a session an administrator blocked", t -> t.blocked().add(SESSION)),
                new State("a session an administrator revoked",
                        t -> when(t.revocations.isSessionRevoked(SESSION)).thenReturn(true)),
                new State("the session's agent blocked",
                        t -> when(t.registry.getAgentStatusForSession(SESSION)).thenReturn("BLOCKED")),
                new State("the session's agent removed",
                        t -> when(t.registry.getAgentLifecycleStatusForSession(SESSION)).thenReturn("DEPROVISIONED")),
                new State("the session's agent waiting for approval",
                        t -> when(t.registry.getAgentStatusForSession(SESSION)).thenReturn("PENDING")));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("namedSessionStates")
    @DisplayName("an initialize opens a new session whatever session its header names: nothing about the named session "
            + "is checked, told or recorded for it")
    void anInitializeNamingAnotherSessionOpensANewOne(State state) throws Exception {
        agentRegisters();
        state.arrange().accept(this);
        MockHttpServletRequest opening = initialize(INTRUDER, AGENT);
        opening.addHeader("Mcp-Session-Id", SESSION);
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(opening, response, opening("s-mallory"));

        assertThat(served.get()).as("the library opens a new session").isEqualTo(1);
        assertThat(response.getHeader("Mcp-Session-Id")).isEqualTo("s-mallory");
        assertThat(body(response).path("error").isMissingNode()).as("no refusal, so nothing of the named session")
                .isTrue();
        assertThat(DoorSessions.owners(filter).get("s-mallory"))
                .isEqualTo(new HttpMcpAuditFilter.SessionOwner(KC, INTRUDER, AGENT));
        assertThat(DoorSessions.owners(filter).get(SESSION)).as("the named session stays its owner's")
                .isEqualTo(new HttpMcpAuditFilter.SessionOwner(KC, OWNER, AGENT));
        verify(audit, never()).auditAgentConnectionRejected(eq(SESSION), any(), any(), any(), any(), any(), any(),
                any(), any());
        verify(audit, never()).auditAgentConnectionRejected(eq(SESSION), any(), any(), any(), any(), any(), any(),
                any());
        verify(audit, never()).auditSessionIdentityMismatch(eq(SESSION), any(), any(), any(), any(), any(), any(),
                any(), any(), any(), any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("a blocked sender whose initialize names another's session is refused as itself: nothing about the "
            + "named session is told or recorded")
    void aBlockedSenderNamingAnotherSessionIsRefusedAsItself() throws Exception {
        when(registry.getHumanStatus(INTRUDER)).thenReturn("BLOCKED");
        MockHttpServletRequest opening = initialize(INTRUDER, AGENT);
        opening.addHeader("Mcp-Session-Id", SESSION);
        opening.setAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID, "mallory-app");
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(opening, response, opening("s-mallory"));

        assertThat(body(response).path("error").path("code").asInt())
                .isEqualTo(GatewayErrorCode.HUMAN_BLOCKED.getCode());
        assertThat(response.getContentAsString()).doesNotContain(AGENT).doesNotContain("mallory-app");
        assertThat(served.get()).isZero();
        // Recorded as the sender's own refusal (Step 51): its code, and the sign-in that sent it, not the session's.
        // It names the app the sender's own sign-in proves, as its session would have been registered under, not
        // "unknown" (Step 48), and never the named session's agent.
        verify(audit).auditHumanConnectionRejected(isNull(), eq("1"), any(), eq(INTRUDER), eq("mallory-app"),
                eq("initialize"), anyString(), eq(GatewayErrorCode.HUMAN_BLOCKED),
                org.mockito.ArgumentMatchers.argThat(sender -> sender != null
                        && INTRUDER.equals(sender.authIdentity())));
        verify(audit, never()).auditHumanConnectionRejected(eq(SESSION), any(), any(), any(), any(), any(), any(),
                any(), any());
    }

    @Test
    @DisplayName("with sign-in on, a sign-in that doesn't say who it is can't open a session: refused with a Bearer "
            + "challenge (HTTP 401) and a plain reason, never reaching the library, recorded once for its client")
    void aSignInThatNamesNoOneCantOpenASession() throws Exception {
        for (int attempt = 0; attempt < 2; attempt++) {
            MockHttpServletResponse response = new MockHttpServletResponse();

            filter.doFilter(initialize(null, AGENT), response, opening("s-nobody"));

            assertThat(response.getStatus()).isEqualTo(401);
            assertThat(response.getHeader("WWW-Authenticate")).startsWith("Bearer error=\"invalid_token\"");
            JsonNode body = body(response);
            assertThat(body.path("error").path("code").asInt())
                    .isEqualTo(GatewayErrorCode.SIGN_IN_NAMES_NO_ONE.getCode());
            assertThat(body.path("error").path("message").asText()).isEqualTo(HttpMcpAuditFilter.NAMELESS_SIGN_IN);
            assertThat(body.path("id").asInt()).isEqualTo(1);
        }
        assertThat(served.get()).as("no session is opened").isZero();
        assertThat(known("s-nobody")).isFalse();
        ArgumentCaptor<GatewayAuditService.AuditIdentityContext> sender =
                ArgumentCaptor.forClass(GatewayAuditService.AuditIdentityContext.class);
        verify(audit, times(1)).auditSignInRefused(isNull(), eq("1"), isNull(), eq("initialize"), eq("HTTP"),
                eq(GatewayErrorCode.SIGN_IN_NAMES_NO_ONE), anyString(), sender.capture());
        assertThat(sender.getValue().wsTenantName()).isEqualTo("amitdev.local");
        assertThat(sender.getValue().agentClientId()).isEqualTo(AGENT);
        assertThat(sender.getValue().authIdentity()).isNull();
    }

    @Test
    @DisplayName("with sign-in off, a session opens with no one's sign-in, as before")
    void withSignInOffASessionOpensAsBefore() throws Exception {
        agentRegisters();
        when(authConfig.getEffectiveMode()).thenReturn("none");
        MockHttpServletRequest opening = initialize(null, AGENT);
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(opening, response, opening("s-open"));

        assertThat(served.get()).isEqualTo(1);
        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(known("s-open")).isTrue();
        assertThat(DoorSessions.owners(filter)).doesNotContainKey("s-open");
    }

    @Test
    @DisplayName("with sign-in on, a session opened while it was off has ended for every sign-in: each is told so and "
            + "recorded once, and the session can still be ended")
    void aSessionOpenedWhileSignInWasOffHasEnded() throws Exception {
        DoorSessions.opened(filter, "s-open", "amitdev.local", null, null, null, AGENT);

        for (MockHttpServletRequest request : List.of(on("POST", CALL, "s-open", OWNER),
                on("POST", PING, "s-open", OWNER), on("GET", null, "s-open", INTRUDER))) {
            MockHttpServletResponse response = new MockHttpServletResponse();
            filter.doFilter(request, response, library());
            assertThat(body(response).path("error").path("message").asText()).as(request.getMethod())
                    .isEqualTo(HttpMcpAuditFilter.SESSION_ENDED);
        }
        assertThat(served.get()).as("nothing sent on it is served").isZero();
        assertThat(known("s-open")).as("the door forgets it").isFalse();
        ArgumentCaptor<GatewayAuditService.AuditIdentityContext> senders =
                ArgumentCaptor.forClass(GatewayAuditService.AuditIdentityContext.class);
        verify(audit, times(2)).auditServerRequestRejected(eq("s-open"), any(), any(),
                eq(HttpMcpAuditFilter.SESSION_ENDED), senders.capture());
        assertThat(senders.getAllValues()).extracting(GatewayAuditService.AuditIdentityContext::authIdentity)
                .containsExactly(OWNER, INTRUDER);

        MockHttpServletResponse end = new MockHttpServletResponse();
        filter.doFilter(on("DELETE", null, "s-open", OWNER), end, library());
        assertThat(served.get()).as("its ending reaches the library").isEqualTo(1);
    }

    @Test
    @DisplayName("a session whose registration failed is closed at once: its opening is answered with an error instead "
            + "of the session, its record is closed, and anything sent on it is told it has ended (Step 50)")
    void aSessionWhoseRegistrationFailedIsClosed() throws Exception {
        when(registry.discoverAgent(any(), any(), any(), any(), any(), any(), any()))
                .thenThrow(new IllegalStateException("database unavailable"));
        List<String> endedInLibrary = new java.util.ArrayList<>();
        filter.endLibrarySessionsWith(endedInLibrary::add);
        MockHttpServletResponse opened = new MockHttpServletResponse();
        filter.doFilter(initialize(OWNER, AGENT), opened, opening("s-new"));

        assertThat(opened.getStatus()).isEqualTo(200);
        assertThat(opened.getHeader("Mcp-Session-Id")).as("no session is handed out").isNull();
        JsonNode error = body(opened).path("error");
        assertThat(error.path("code").asInt()).isEqualTo(GatewayErrorCode.SESSION_NOT_OPENED.getCode());
        assertThat(error.path("message").asText()).isEqualTo(HttpMcpAuditFilter.NOT_OPENED);
        assertThat(body(opened).path("id").asInt()).as("the answer names the opening request").isEqualTo(1);
        assertThat(body(opened).has("result")).isFalse();
        assertThat(known("s-new")).isFalse();
        assertThat(DoorSessions.governed(filter)).doesNotContain("s-new");
        assertThat(endedInLibrary).as("the library's copy is ended too").containsExactly("s-new");
        verify(registry).disconnectSession("s-new");
        verify(audit).auditServerSessionClosedByGateway(eq("s-new"), eq(AGENT),
                org.mockito.ArgumentMatchers.contains("couldn't register"));
        served.set(0);

        MockHttpServletResponse call = new MockHttpServletResponse();
        filter.doFilter(on("POST", CALL, "s-new", OWNER), call, library());
        assertThat(call.getStatus()).as("anything sent on it is told it has ended").isEqualTo(404);
        assertThat(served.get()).isZero();
    }

    @Test
    @DisplayName("a test client's session belongs to the sign-in that opened it and isn't registered: the opener can "
            + "ping it but can't run anything on it, and another sign-in can't use it")
    void aTestClientsSessionRunsNothing() throws Exception {
        MockHttpServletRequest opening = initialize(OWNER, "mcp-remote-fallback-test");
        opening.removeAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID); // the client's own name stands
        filter.doFilter(opening, new MockHttpServletResponse(), opening("s-test"));
        assertThat(known("s-test")).isTrue();
        assertThat(DoorSessions.governed(filter)).doesNotContain("s-test");
        served.set(0);

        MockHttpServletRequest ping = on("POST", PING, "s-test", OWNER);
        ping.removeAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID);
        filter.doFilter(ping, new MockHttpServletResponse(), library());
        assertThat(served.get()).as("the opener's ping reaches the library").isEqualTo(1);

        MockHttpServletRequest call = on("POST", CALL, "s-test", OWNER);
        call.removeAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID);
        MockHttpServletResponse refused = new MockHttpServletResponse();
        filter.doFilter(call, refused, library());
        assertNotRegisteredRefusal(refused);

        MockHttpServletResponse another = new MockHttpServletResponse();
        filter.doFilter(on("POST", CALL, "s-test", INTRUDER), another, library());
        assertThat(body(another).path("error").path("message").asText()).isEqualTo(HttpMcpAuditFilter.OTHER_SIGN_IN);
        assertThat(served.get()).isEqualTo(1);
    }

    @Test
    @DisplayName("the library's answer to an initialize is held until the session it names is registered, so nothing "
            + "can be sent on it before")
    void theAnswerIsHeldUntilTheSessionIsRegistered() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        AtomicReference<String> sentWhileRegistering = new AtomicReference<>();
        AtomicReference<Boolean> committedWhileRegistering = new AtomicReference<>();
        GatewayAgentEntity agent = mock(GatewayAgentEntity.class);
        when(agent.getId()).thenReturn(UUID.randomUUID());
        when(registry.discoverAgent(any(), any(), any(), any(), any(), any(), any())).thenAnswer(invocation -> {
            sentWhileRegistering.set(response.getContentAsString());
            committedWhileRegistering.set(response.isCommitted());
            return agent;
        });

        filter.doFilter(initialize(OWNER, AGENT), response, opening("s-new"));

        assertThat(committedWhileRegistering.get()).as("nothing sent while registering").isFalse();
        assertThat(sentWhileRegistering.get()).isEmpty();
        assertThat(response.getContentAsString()).as("sent once registered").isEqualTo(OPENED);
        assertThat(response.getHeader("Mcp-Session-Id")).isEqualTo("s-new");
        assertThat(DoorSessions.governed(filter)).contains("s-new");
    }

    @Test
    @DisplayName("a session's records are filed under its tenant and opener from its opening, even when registering it "
            + "fails")
    void aSessionsRecordsHaveItsTenantFromItsOpening() throws Exception {
        when(registry.discoverAgent(any(), any(), any(), any(), any(), any(), any()))
                .thenThrow(new IllegalStateException("database unavailable"));

        filter.doFilter(initialize(OWNER, AGENT), new MockHttpServletResponse(), opening("s-new"));

        ArgumentCaptor<GatewayAuditService.AuditIdentityContext> identity =
                ArgumentCaptor.forClass(GatewayAuditService.AuditIdentityContext.class);
        verify(audit).registerSessionIdentity(eq("s-new"), identity.capture());
        assertThat(identity.getValue().wsTenantName()).isEqualTo("amitdev.local");
        assertThat(identity.getValue().authIdentity()).isEqualTo(OWNER);
        assertThat(identity.getValue().agentClientId()).isEqualTo(AGENT);
        assertThat(identity.getValue().sourceIp()).isEqualTo("127.0.0.1");
    }

    @Test
    @DisplayName("a forwarded address a client writes itself is never recorded: a direct connection's own address is")
    void aForwardedAddressAClientWritesIsIgnored() throws Exception {
        MockHttpServletRequest opening = initialize(OWNER, AGENT);
        opening.setRemoteAddr("198.51.100.7");
        opening.addHeader("X-Forwarded-For", "10.0.0.5");

        filter.doFilter(opening, new MockHttpServletResponse(), opening("s-new"));

        ArgumentCaptor<GatewayAuditService.AuditIdentityContext> identity =
                ArgumentCaptor.forClass(GatewayAuditService.AuditIdentityContext.class);
        verify(audit, atLeastOnce()).registerSessionIdentity(eq("s-new"), identity.capture());
        assertThat(identity.getAllValues()).extracting(GatewayAuditService.AuditIdentityContext::sourceIp)
                .containsOnly("198.51.100.7");
    }

    @Test
    @DisplayName("a long or garbled forwarded address from the gateway's own proxy doesn't stop the session being "
            + "registered: the proxy's address is recorded")
    void aGarbledForwardedAddressDoesntStopRegistration() throws Exception {
        GatewayAgentEntity agent = mock(GatewayAgentEntity.class);
        when(agent.getId()).thenReturn(UUID.randomUUID());
        when(registry.discoverAgent(any(), any(), any(), any(), any(), any(), any())).thenReturn(agent);
        MockHttpServletRequest opening = initialize(OWNER, AGENT);   // from this machine, the trusted proxy
        opening.addHeader("X-Forwarded-For", "9".repeat(500));

        filter.doFilter(opening, new MockHttpServletResponse(), opening("s-new"));

        assertThat(DoorSessions.governed(filter)).contains("s-new");
        verify(registry).registerSession(any(), eq("s-new"), any(), eq(OWNER), any(), any(), any(), eq("127.0.0.1"),
                eq("amitdev.local"));
    }

    @Test
    @DisplayName("a session forgotten while its request is being checked (its owner ended it a moment before) has "
            + "ended: the request is told so, not refused as never registered, and the door keeps nothing of it")
    void aSessionForgottenMidCheckHasEnded() throws Exception {
        AgentAssertionVerifier verifier =
                (AgentAssertionVerifier) ReflectionTestUtils.getField(filter, "assertionVerifier");
        when(verifier.verify(any())).thenAnswer(invocation -> {
            filter.forgetSession(SESSION);   // its owner's DELETE lands while this call is checked
            return null;
        });
        when(registry.getAgentNameBySessionId(SESSION)).thenReturn(AGENT);
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(on("POST", CALL, SESSION, OWNER), response, library());

        JsonNode error = body(response).path("error");
        assertThat(error.path("message").asText()).isEqualTo(HttpMcpAuditFilter.SESSION_ENDED);
        assertThat(error.path("code").asInt()).isNotEqualTo(GatewayErrorCode.REGISTRY_ERROR.getCode());
        assertThat(served.get()).isZero();
        verify(audit, never()).auditAgentConnectionRejected(any(), any(), any(), any(), any(), any(), any(),
                eq(GatewayErrorCode.REGISTRY_ERROR));
        verify(audit).auditServerRequestRejected(eq(SESSION), any(), any(), eq(HttpMcpAuditFilter.SESSION_ENDED),
                any());
        @SuppressWarnings("unchecked")
        Map<String, String> names = (Map<String, String>) ReflectionTestUtils.getField(filter, "sessionAgentNames");
        assertThat(names).as("nothing kept for a forgotten session").doesNotContainKey(SESSION);
        assertThat(known(SESSION)).isFalse();
    }

    @Test
    @DisplayName("a session forgotten a moment later, after its ending was checked but before its registration was, has "
            + "ended too: the request is told so, not refused as never registered (M1 fixes check)")
    void aSessionForgottenJustBeforeItsRegistrationIsCheckedHasEnded() throws Exception {
        when(revocations.isSessionRevoked(SESSION)).thenAnswer(invocation -> {
            filter.forgetSession(SESSION);   // its owner's DELETE lands between the two checks
            return false;
        });
        when(registry.getAgentNameBySessionId(SESSION)).thenReturn(AGENT);
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(on("POST", CALL, SESSION, OWNER), response, library());

        JsonNode error = body(response).path("error");
        assertThat(error.path("message").asText()).isEqualTo(HttpMcpAuditFilter.SESSION_ENDED);
        assertThat(error.path("code").asInt()).isNotEqualTo(GatewayErrorCode.REGISTRY_ERROR.getCode());
        assertThat(served.get()).isZero();
        verify(audit, never()).auditAgentConnectionRejected(any(), any(), any(), any(), any(), any(), any(),
                eq(GatewayErrorCode.REGISTRY_ERROR));
        verify(audit).auditServerRequestRejected(eq(SESSION), any(), any(), eq(HttpMcpAuditFilter.SESSION_ENDED),
                any());
    }

    @Test
    @DisplayName("a session replaced by another reconnect while it is still being registered is forgotten: the door "
            + "keeps nothing of it, and it can't run anything")
    void aSessionReplacedWhileRegisteringIsForgotten() throws Exception {
        GatewayAgentEntity agent = mock(GatewayAgentEntity.class);
        when(agent.getId()).thenReturn(UUID.randomUUID());
        when(registry.discoverAgent(any(), any(), any(), any(), any(), any(), any())).thenReturn(agent);
        when(registry.disconnectExistingSessionsForIdentity(any(), any(), any(), any(), eq("s-new")))
                .thenAnswer(invocation -> {
                    filter.forgetSession("s-new");   // the same person's reconnect, a moment later, replaces it
                    return List.of();
                });

        filter.doFilter(initialize(OWNER, AGENT), new MockHttpServletResponse(), opening("s-new"));

        assertThat(known("s-new")).isFalse();
        assertThat(DoorSessions.governed(filter)).as("not left governed after it was forgotten")
                .doesNotContain("s-new");
        @SuppressWarnings("unchecked")
        Map<String, String> names = (Map<String, String>) ReflectionTestUtils.getField(filter, "sessionAgentNames");
        assertThat(names).doesNotContainKey("s-new");
        assertThat(DoorSessions.owners(filter)).doesNotContainKey("s-new");
    }

    @Test
    @DisplayName("a session forgotten while the library answers its request isn't remembered again when the answer is "
            + "recorded")
    void aSessionForgottenWhileServedIsntRemembered() throws Exception {
        when(registry.getAgentNameBySessionId(SESSION)).thenReturn(AGENT);
        MockFilterChain endedMeanwhile = new MockFilterChain(new HttpServlet() {
            @Override
            protected void service(HttpServletRequest req, HttpServletResponse res) throws IOException {
                filter.forgetSession(SESSION);   // its owner's DELETE lands while the list is answered
                res.setContentType("application/json");
                res.getWriter().write("{\"jsonrpc\":\"2.0\",\"id\":8,\"result\":{\"tools\":[]}}");
            }
        });

        filter.doFilter(on("POST", LIST, SESSION, OWNER), new MockHttpServletResponse(), endedMeanwhile);

        @SuppressWarnings("unchecked")
        Map<String, String> names = (Map<String, String>) ReflectionTestUtils.getField(filter, "sessionAgentNames");
        assertThat(names).as("nothing kept for a forgotten session").doesNotContainKey(SESSION);
        verify(audit).auditServerToolsListRequested(eq(SESSION), anyInt(), anyLong(), eq("8"), eq(AGENT));
    }

    static Stream<String> realClientNames() {
        return Stream.of("local-agent-mode-gateway", "orders-fallback-test-bot");
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("realClientNames")
    @DisplayName("only the exact name of a known test client marks a test client: a real client whose name merely "
            + "looks like one is registered and governed like any other")
    void aRealClientWithATestLikeNameIsGoverned(String clientName) throws Exception {
        GatewayAgentEntity agent = mock(GatewayAgentEntity.class);
        when(agent.getId()).thenReturn(UUID.randomUUID());
        when(registry.discoverAgent(any(), any(), any(), any(), any(), any(), any())).thenReturn(agent);
        MockHttpServletRequest opening = initialize(OWNER, clientName);
        opening.removeAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID); // the client's own name stands

        filter.doFilter(opening, new MockHttpServletResponse(), opening("s-real"));

        verify(registry).discoverAgent(eq(clientName), any(), any(), any(), any(), any(), any());
        assertThat(DoorSessions.governed(filter)).contains("s-real");
    }

    @Test
    @DisplayName("a session the gateway never registered is forgotten once no request the door let through has named "
            + "it for the idle limit, with its identity for the records; one still in use, and a registered one, are "
            + "kept")
    void anUnregisteredSessionIsForgottenOnceIdle() throws Exception {
        AtomicLong now = new AtomicLong(0);
        filter.useClock(now::get);
        GatewayAgentEntity agent = mock(GatewayAgentEntity.class);
        when(agent.getId()).thenReturn(UUID.randomUUID());
        when(registry.discoverAgent(any(), any(), any(), any(), any(), any(), any()))
                .thenThrow(new AgentRegistryService.AgentBlockedException("Agent 'market-data' is blocked"))
                .thenReturn(agent);
        filter.doFilter(initialize(OWNER, AGENT), new MockHttpServletResponse(), opening("s-blocked"));
        filter.doFilter(initialize(OWNER, AGENT), new MockHttpServletResponse(), opening("s-governed"));
        MockHttpServletRequest testOpening = initialize(OWNER, "mcp-remote-fallback-test");
        testOpening.removeAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID);
        filter.doFilter(testOpening, new MockHttpServletResponse(), opening("s-test"));
        assertThat(blocked()).contains("s-blocked");
        assertThat(DoorSessions.governed(filter)).contains("s-governed");
        assertThat(known("s-test")).isTrue();

        now.set(Duration.ofMinutes(9).toMillis());
        // The blocked session's call is refused, which isn't use of it (Step 50); the test client's ping is.
        filter.doFilter(on("POST", CALL, "s-blocked", OWNER), new MockHttpServletResponse(), library());
        MockHttpServletRequest ping = on("POST", PING, "s-test", OWNER);
        ping.removeAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID);
        filter.doFilter(ping, new MockHttpServletResponse(), library());

        now.set(Duration.ofMinutes(18).toMillis());
        assertThat(filter.forgetIdleUnregistered(Duration.ofMinutes(10))).isEqualTo(1);
        assertThat(known("s-blocked")).as("only a refused request named it since it opened").isFalse();
        assertThat(known("s-test")).as("last used 9 minutes ago").isTrue();
        assertThat(blocked()).doesNotContain("s-blocked");
        assertThat(DoorSessions.owners(filter)).doesNotContainKey("s-blocked");
        verify(audit).evictSessionIdentityLater("s-blocked");

        now.set(Duration.ofMinutes(20).toMillis());
        assertThat(filter.forgetIdleUnregistered(Duration.ofMinutes(10))).isEqualTo(1);
        assertThat(known("s-test")).as("idle for 11 minutes").isFalse();
        assertThat(known("s-governed")).as("registered: left to the session reaper").isTrue();
        assertThat(known(SESSION)).isTrue();
        @SuppressWarnings("unchecked")
        Map<String, Long> seen = (Map<String, Long>) ReflectionTestUtils.getField(filter, "lastSeen");
        assertThat(seen).doesNotContainKey("s-blocked").doesNotContainKey("s-test");
    }
}
