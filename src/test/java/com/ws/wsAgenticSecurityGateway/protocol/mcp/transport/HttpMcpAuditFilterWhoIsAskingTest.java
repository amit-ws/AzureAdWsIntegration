package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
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
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.mockito.ArgumentCaptor;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Who is asking comes first on a session (M1, found when the third review's fixes were checked). A request on a
 * session from a sign-in other than the one that opened it, or from another tenant's sign-in, is refused as that
 * before anything about the session is checked or told, and recorded as that request. The session's event stream and
 * ending had started to meet the session's checks in the order its messages always had, so such a request was told
 * the session's state (blocked, revoked, its agent's name) and recorded as the owner's own refusal. Its owner can
 * always end a session they may no longer use, and the door then forgets it (it stayed until a restart). A session
 * belongs to the sign-in that opened it from the moment the door knows it, even when registering it fails (any
 * sign-in could then use it). A request on a session the door has forgotten is recorded as its sender's, once for each
 * sign-in (it named no one, was filed under no tenant, and only the first sign-in's was recorded). Fifth review: the
 * sign-in that owns a session is its issuer, subject and client, so another agent acting for the same person can't
 * use it; a session the door forgets while a request on it is being checked has ended for that request, not been
 * taken over by another sign-in; and the record of a request on an ended session names that session's agent only to
 * the session's own tenant.
 */
class HttpMcpAuditFilterWhoIsAskingTest {

    private static final String KC = "http://localhost:8180/realms/ws-gateway";
    private static final String OTHER_KC = "http://localhost:8180/realms/tenant-b";
    private static final String SESSION = "s-alice";
    private static final String OWNER = "alice-sub";
    private static final String INTRUDER = "mallory-sub";
    private static final String AGENT = "market-data";
    private static final String INTRUDER_ADDRESS = "10.9.9.9";
    private static final String CALL =
            "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"quote\",\"arguments\":{}}}";
    private static final String PING = "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"ping\"}";

    private final ObjectMapper json = new ObjectMapper();
    private final AuthConfigService authConfig = mock(AuthConfigService.class);
    private final IssuerTenants issuerTenants = mock(IssuerTenants.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final AgentRegistryService registry = mock(AgentRegistryService.class);
    private final StsRevocationService revocations = mock(StsRevocationService.class);
    private final AgentAssertionVerifier assertions = mock(AgentAssertionVerifier.class);
    private final AtomicInteger served = new AtomicInteger();
    private HttpMcpAuditFilter filter;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        when(authConfig.getEffectiveMode()).thenReturn("oauth2");
        when(issuerTenants.lookup(any())).thenReturn(new IssuerTenants.Lookup(null, IssuerTenants.Outcome.NONE));
        when(issuerTenants.lookup(KC)).thenReturn(new IssuerTenants.Lookup("amitdev.local", IssuerTenants.Outcome.ONE));
        when(issuerTenants.lookup(OTHER_KC)).thenReturn(new IssuerTenants.Lookup("tenant.b", IssuerTenants.Outcome.ONE));
        TenantResolver tenants = new TenantResolver(authConfig, issuerTenants, mock(StsJwtDecoder.class));
        filter = new HttpMcpAuditFilter(registry, mock(AgentCapabilityFilterService.class), audit, json,
                mock(TokenClassificationService.class), revocations, tenants, assertions, ClientAddress.loopbackOnly());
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

    /**
     * A request on {@code session} (none: no session header), signed in at {@code issuer} as {@code subject}, the
     * agent market-data, its token's id {@code jti}; {@code boundToAgent}: the token is bound to market-data and is
     * sent without market-data's own credential. Another sign-in's requests come from {@value #INTRUDER_ADDRESS},
     * claiming in X-Forwarded-For to come from the owner's address: what's recorded is where they came from.
     */
    private static MockHttpServletRequest on(String httpMethod, String body, String session, String issuer,
                                             String subject, String jti, boolean boundToAgent) {
        MockHttpServletRequest request = new MockHttpServletRequest(httpMethod, "/mcp");
        if (body != null) {
            request.setContentType("application/json");
            request.setContent(body.getBytes(StandardCharsets.UTF_8));
        }
        Map<String, Object> claims = new HashMap<>(Map.of("iss", issuer));
        if (boundToAgent) {
            claims.put("cnf", Map.of("workload_id", AGENT));
        }
        request.setAttribute(GatewayOAuth2Filter.ATTR_ISSUER, issuer);
        request.setAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS, claims);
        request.setAttribute(GatewayOAuth2Filter.ATTR_SUBJECT, subject);
        request.setAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID, AGENT);
        request.setAttribute(GatewayOAuth2Filter.ATTR_JTI, jti);
        if (session != null) {
            request.addHeader("Mcp-Session-Id", session);
        }
        if (!OWNER.equals(subject)) {
            request.setRemoteAddr(INTRUDER_ADDRESS);
            request.addHeader("X-Forwarded-For", "10.0.0.5");   // the owner's address, written by the sender
        }
        return request;
    }

    /** An initialize request, signed in as {@code subject}, from a client that calls itself {@code clientName}. */
    private static MockHttpServletRequest initialize(String subject, String clientName) {
        return on("POST", "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":"
                + "\"2025-03-26\",\"capabilities\":{},\"clientInfo\":{\"name\":\"" + clientName + "\",\"version\":"
                + "\"1.0.0\"}}}", null, KC, subject, "jti-1", false);
    }

    /** The library: counts what it's handed, and answers with the given status (a result for 200). */
    private MockFilterChain library(int status) {
        return new MockFilterChain(new HttpServlet() {
            @Override
            protected void service(HttpServletRequest req, HttpServletResponse res) throws IOException {
                served.incrementAndGet();
                res.setStatus(status);
                if (status == 200) {
                    res.setContentType("application/json");
                    res.getWriter().write("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}");
                }
            }
        });
    }

    /** The library opening a session: it answers the initialize and names the new session. */
    private MockFilterChain opening(String newSession) {
        return new MockFilterChain(new HttpServlet() {
            @Override
            protected void service(HttpServletRequest req, HttpServletResponse res) throws IOException {
                served.incrementAndGet();
                res.setHeader("Mcp-Session-Id", newSession);
                res.setContentType("application/json");
                res.getWriter().write("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}");
            }
        });
    }

    private JsonNode body(MockHttpServletResponse response) throws Exception {
        return json.readTree(response.getContentAsString());
    }

    private void assertRefusedAsAnotherSignIn(MockHttpServletResponse response, String method) throws Exception {
        assertThat(response.getStatus()).as(method).isEqualTo("POST".equals(method) ? 200 : 403);
        JsonNode error = body(response).path("error");
        assertThat(error.path("code").asInt()).as(method).isEqualTo(GatewayErrorCode.REQUEST_TIMEOUT.getCode());
        assertThat(error.path("message").asText()).as(method).isEqualTo(HttpMcpAuditFilter.OTHER_SIGN_IN);
    }

    private void verifyNoRefusalOfTheSessionsOwnRecorded() {
        verify(audit, never()).auditAgentConnectionRejected(any(), any(), any(), any(), any(), any(), any());
        verify(audit, never()).auditAgentConnectionRejected(any(), any(), any(), any(), any(), any(), any(), any());
        verify(audit, never()).auditHumanConnectionRejected(any(), any(), any(), any(), any(), any(), any());
        verify(audit, never()).auditNhiConnectionRejected(any(), any(), any(), any(), any(), any(), any(), any());
    }

    /** A state of the session, or of the request's own pass, that refuses the owner's requests. */
    private record State(String name, Consumer<HttpMcpAuditFilterWhoIsAskingTest> arrange, boolean boundToAgent) {
        @Override
        public String toString() {
            return name;
        }
    }

    static Stream<Arguments> anotherSignInOnEveryState() {
        State[] states = {
            new State("a session an administrator revoked",
                    t -> when(t.revocations.isSessionRevoked(SESSION)).thenReturn(true), false),
            new State("a session an administrator blocked", t -> t.blocked().add(SESSION), false),
            new State("the session's agent blocked",
                    t -> when(t.registry.getAgentStatusForSession(SESSION)).thenReturn("BLOCKED"), false),
            new State("the session's agent removed",
                    t -> when(t.registry.getAgentLifecycleStatusForSession(SESSION)).thenReturn("DEPROVISIONED"), false),
            new State("the session's agent waiting for approval",
                    t -> when(t.registry.getAgentStatusForSession(SESSION)).thenReturn("PENDING"), false),
            new State("the sender's own token revoked",
                    t -> when(t.revocations.isRevoked("jti-m")).thenReturn(true), false),
            new State("the sender's token bound to an agent, sent without that agent's credential", t -> { }, true),
            new State("the sender blocked as a person",
                    t -> when(t.registry.getHumanStatus(INTRUDER)).thenReturn("BLOCKED"), false),
            new State("the sender blocked as a service identity",
                    t -> when(t.registry.getNhiStatus(INTRUDER)).thenReturn("BLOCKED"), false),
            new State("the sender waiting for approval",
                    t -> when(t.registry.getHumanStatus(INTRUDER)).thenReturn("PENDING"), false),
        };
        return Stream.of("POST", "GET", "DELETE").flatMap(m -> Stream.of(states).map(s -> Arguments.of(m, s)));
    }

    @ParameterizedTest(name = "{0} on {1}")
    @MethodSource("anotherSignInOnEveryState")
    @DisplayName("another sign-in is refused as that first, whatever the session's state or its own: told nothing "
            + "about the session, recorded under its own name")
    void anotherSignInIsRefusedAsThatFirst(String method, State state) throws Exception {
        state.arrange().accept(this);
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(on(method, "POST".equals(method) ? CALL : null, SESSION, KC, INTRUDER, "jti-m",
                state.boundToAgent()), response, library(200));

        assertRefusedAsAnotherSignIn(response, method);
        assertThat(response.getContentAsString()).as("nothing names the session's agent").doesNotContain(AGENT);
        assertThat(served.get()).as("nothing reaches the library").isZero();
        assertThat(known(SESSION)).as("the owner's session stays open").isTrue();
        verify(audit).auditSessionIdentityMismatch(eq(SESSION), eq(AGENT), eq("amitdev.local"), eq(KC), eq(OWNER),
                eq(AGENT), eq(KC), eq(INTRUDER), eq(AGENT), any(), any(), any(), any(), eq(INTRUDER_ADDRESS), any(),
                any());
        verifyNoRefusalOfTheSessionsOwnRecorded();
        verify(registry, never()).disconnectSession(anyString());
    }

    static Stream<Arguments> anotherTenantOnEveryState() {
        State[] states = {
            new State("a session an administrator blocked, its agent blocked", t -> {
                t.blocked().add(SESSION);
                when(t.registry.getAgentStatusForSession(SESSION)).thenReturn("BLOCKED");
            }, false),
            new State("a session an administrator revoked",
                    t -> when(t.revocations.isSessionRevoked(SESSION)).thenReturn(true), false),
            new State("the sender's own token revoked",
                    t -> when(t.revocations.isRevoked("jti-b")).thenReturn(true), false),
            new State("the sender's token bound to an agent, sent without that agent's credential", t -> { }, true),
            new State("the sender blocked as a person",
                    t -> when(t.registry.getHumanStatus("bob-sub")).thenReturn("BLOCKED"), false),
        };
        return Stream.of("POST", "GET", "DELETE").flatMap(m -> Stream.of(states).map(s -> Arguments.of(m, s)));
    }

    @ParameterizedTest(name = "{0} on {1}")
    @MethodSource("anotherTenantOnEveryState")
    @DisplayName("another tenant's sign-in is refused as that first, whatever the session's state or its own: told "
            + "nothing about the session, and recorded with the address it came from")
    void anotherTenantIsRefusedAsThatFirst(String method, State state) throws Exception {
        state.arrange().accept(this);
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(on(method, "POST".equals(method) ? CALL : null, SESSION, OTHER_KC, "bob-sub", "jti-b",
                state.boundToAgent()), response, library(200));

        assertThat(body(response).path("error").path("code").asInt())
                .isEqualTo(GatewayErrorCode.TENANT_MISMATCH.getCode());
        assertThat(response.getContentAsString()).doesNotContain(AGENT);
        assertThat(served.get()).isZero();
        verify(audit).auditTenantRefused(eq(SESSION), any(), eq(AGENT), eq("POST".equals(method) ? "tools/call" : method),
                eq("HTTP"), eq(GatewayErrorCode.TENANT_MISMATCH), anyString(), eq("amitdev.local"),
                eq(INTRUDER_ADDRESS));
        ArgumentCaptor<GatewayAuditService.AuditIdentityContext> sender =
                ArgumentCaptor.forClass(GatewayAuditService.AuditIdentityContext.class);
        verify(audit).auditSignInRefused(eq(SESSION), any(), isNull(), eq("POST".equals(method) ? "tools/call" : method),
                eq("HTTP"), eq(GatewayErrorCode.TENANT_MISMATCH), anyString(), sender.capture());
        assertThat(sender.getValue().wsTenantName()).as("filed under the sender's own tenant").isEqualTo("tenant.b");
        assertThat(sender.getValue().authIdentity()).isEqualTo("bob-sub");
        assertThat(sender.getValue().sourceIp()).isEqualTo(INTRUDER_ADDRESS);
        verifyNoRefusalOfTheSessionsOwnRecorded();
        verify(audit, never()).auditSessionIdentityMismatch(any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), any(), any(), any(), any(), any(), any());
    }

    static Stream<State> statesTheOwnerMayNoLongerUse() {
        return Stream.of(
                new State("a session an administrator revoked",
                        t -> when(t.revocations.isSessionRevoked(SESSION)).thenReturn(true), false),
                new State("a session an administrator blocked", t -> t.blocked().add(SESSION), false),
                new State("its agent blocked",
                        t -> when(t.registry.getAgentStatusForSession(SESSION)).thenReturn("BLOCKED"), false),
                new State("its agent removed",
                        t -> when(t.registry.getAgentLifecycleStatusForSession(SESSION)).thenReturn("DEPROVISIONED"),
                        false),
                new State("its person blocked",
                        t -> when(t.registry.getHumanStatus(OWNER)).thenReturn("BLOCKED"), false),
                new State("its service identity blocked",
                        t -> when(t.registry.getNhiStatus(OWNER)).thenReturn("BLOCKED"), false));
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("statesTheOwnerMayNoLongerUse")
    @DisplayName("its owner can always end a session they may no longer use: ending it uses nothing, the library ends "
            + "it and the door forgets it")
    void theOwnerCanEndASessionTheyMayNoLongerUse(State state) throws Exception {
        state.arrange().accept(this);
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(on("DELETE", null, SESSION, KC, OWNER, "jti-1", false), response, library(200));

        assertThat(response.getStatus()).isEqualTo(200);
        assertThat(served.get()).as("the library ends it").isEqualTo(1);
        assertThat(known(SESSION)).as("the door forgets it").isFalse();
        assertThat(blocked()).doesNotContain(SESSION);
        assertThat(DoorSessions.owners(filter)).doesNotContainKey(SESSION);
        assertThat(DoorSessions.governed(filter)).doesNotContain(SESSION);
        verify(audit).auditServerSessionDisconnectedSync(SESSION, AGENT);
        verify(registry).disconnectSession(SESSION);
        verifyNoRefusalOfTheSessionsOwnRecorded();

        MockHttpServletResponse later = new MockHttpServletResponse();
        filter.doFilter(on("POST", PING, SESSION, KC, OWNER, "jti-1", false), later, library(200));
        assertThat(body(later).path("error").path("message").asText()).as("a later message: the session has ended")
                .isEqualTo(HttpMcpAuditFilter.SESSION_ENDED);
        assertThat(served.get()).isEqualTo(1);
    }

    @Test
    @DisplayName("a session whose registration failed still belongs to the sign-in that opened it: another sign-in is "
            + "refused, with its record, and the owner goes on")
    void aSessionWhoseRegistrationFailedStillHasItsOwner() throws Exception {
        when(registry.discoverAgent(any(), any(), any(), any(), any(), any(), any()))
                .thenThrow(new IllegalStateException("database unavailable"));
        filter.doFilter(initialize(OWNER, AGENT), new MockHttpServletResponse(), opening("s-new"));
        assertThat(known("s-new")).isTrue();
        served.set(0);

        for (String method : List.of("POST", "GET", "DELETE")) {
            MockHttpServletResponse refused = new MockHttpServletResponse();
            filter.doFilter(on(method, "POST".equals(method) ? CALL : null, "s-new", KC, INTRUDER, "jti-m", false),
                    refused, library(200));
            assertRefusedAsAnotherSignIn(refused, method);
        }
        assertThat(served.get()).as("nothing of another sign-in's reaches the library").isZero();
        verify(audit, times(3)).auditSessionIdentityMismatch(eq("s-new"), any(), eq("amitdev.local"), eq(KC),
                eq(OWNER), eq(AGENT), eq(KC), eq(INTRUDER), any(), any(), any(), any(), any(), any(), any(), any());
        assertThat(known("s-new")).isTrue();

        MockHttpServletResponse own = new MockHttpServletResponse();
        filter.doFilter(on("POST", PING, "s-new", KC, OWNER, "jti-1", false), own, library(200));
        assertThat(served.get()).as("the owner's message goes through").isEqualTo(1);
    }

    @Test
    @DisplayName("a session refused at its opening (its agent blocked) can't be used, and is released when its client "
            + "ends it")
    void aSessionRefusedAtItsOpeningIsReleasedWhenEnded() throws Exception {
        when(registry.discoverAgent(any(), any(), any(), any(), any(), any(), any()))
                .thenThrow(new AgentRegistryService.AgentBlockedException("Agent 'market-data' is blocked"));
        filter.doFilter(initialize(OWNER, AGENT), new MockHttpServletResponse(), opening("s-shut"));
        assertThat(blocked()).contains("s-shut");
        served.set(0);

        MockHttpServletResponse use = new MockHttpServletResponse();
        filter.doFilter(on("POST", PING, "s-shut", KC, OWNER, "jti-1", false), use, library(200));
        assertThat(body(use).path("error").path("code").asInt()).isEqualTo(GatewayErrorCode.AGENT_BLOCKED.getCode());
        assertThat(served.get()).isZero();

        MockHttpServletResponse end = new MockHttpServletResponse();
        filter.doFilter(on("DELETE", null, "s-shut", KC, OWNER, "jti-1", false), end, library(200));
        assertThat(end.getStatus()).isEqualTo(200);
        assertThat(served.get()).as("the library ends it").isEqualTo(1);
        assertThat(known("s-shut")).as("the door forgets it").isFalse();
        assertThat(blocked()).doesNotContain("s-shut");
    }

    @Test
    @DisplayName("a request on a session the door has forgotten is recorded as its sender's (their sign-in, tenant and "
            + "address), once for each sign-in, and told the session has ended")
    void aRequestOnAForgottenSessionIsRecordedAsItsSenders() throws Exception {
        filter.doFilter(on("DELETE", null, SESSION, KC, OWNER, "jti-1", false), new MockHttpServletResponse(),
                library(200));
        assertThat(known(SESSION)).isFalse();

        List<MockHttpServletRequest> later = List.of(
                on("POST", PING, SESSION, KC, OWNER, "jti-1", false),
                on("POST", PING, SESSION, KC, OWNER, "jti-1", false),
                on("POST", PING, SESSION, KC, INTRUDER, "jti-m", false),
                on("GET", null, SESSION, KC, INTRUDER, "jti-m", false),
                on("POST", PING, SESSION, OTHER_KC, "bob-sub", "jti-b", false));
        for (MockHttpServletRequest request : later) {
            MockHttpServletResponse response = new MockHttpServletResponse();
            filter.doFilter(request, response, library(200));
            assertThat(body(response).path("error").path("message").asText())
                    .isEqualTo(HttpMcpAuditFilter.SESSION_ENDED);
        }
        assertThat(served.get()).as("only the ending reached the library").isEqualTo(1);

        @SuppressWarnings("unchecked")
        ArgumentCaptor<GatewayAuditService.AuditIdentityContext> senders =
                ArgumentCaptor.forClass(GatewayAuditService.AuditIdentityContext.class);
        verify(audit, times(3)).auditServerRequestRejected(eq(SESSION), any(), any(),
                eq(HttpMcpAuditFilter.SESSION_ENDED), senders.capture());
        assertThat(senders.getAllValues()).extracting(GatewayAuditService.AuditIdentityContext::authIdentity)
                .containsExactly(OWNER, INTRUDER, "bob-sub");
        assertThat(senders.getAllValues()).extracting(GatewayAuditService.AuditIdentityContext::wsTenantName)
                .containsExactly("amitdev.local", "amitdev.local", "tenant.b");
        assertThat(senders.getAllValues()).extracting(GatewayAuditService.AuditIdentityContext::sourceIp)
                .containsExactly("127.0.0.1", INTRUDER_ADDRESS, INTRUDER_ADDRESS);
        assertThat(senders.getAllValues()).extracting(GatewayAuditService.AuditIdentityContext::agentClientId)
                .containsOnly(AGENT);
    }

    @Test
    @DisplayName("a session the door forgets while its owner's request is being checked has ended for that request: "
            + "told so and recorded as theirs, never as another sign-in's; ending it still goes through")
    void aSessionForgottenWhileItsRequestIsCheckedHasEnded() throws Exception {
        when(issuerTenants.lookup(KC)).thenAnswer(invocation -> {
            filter.forgetSession(SESSION);   // its owner ended it, or it was closed, just now
            return new IssuerTenants.Lookup("amitdev.local", IssuerTenants.Outcome.ONE);
        });
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(on("POST", CALL, SESSION, KC, OWNER, "jti-1", false), response, library(200));

        JsonNode error = body(response).path("error");
        assertThat(error.path("code").asInt()).isEqualTo(GatewayErrorCode.REQUEST_TIMEOUT.getCode());
        assertThat(error.path("message").asText()).isEqualTo(HttpMcpAuditFilter.SESSION_ENDED);
        assertThat(served.get()).isZero();
        ArgumentCaptor<GatewayAuditService.AuditIdentityContext> sender =
                ArgumentCaptor.forClass(GatewayAuditService.AuditIdentityContext.class);
        verify(audit).auditServerRequestRejected(eq(SESSION), any(), any(), eq(HttpMcpAuditFilter.SESSION_ENDED),
                sender.capture());
        assertThat(sender.getValue().authIdentity()).isEqualTo(OWNER);
        verify(audit, never()).auditSessionIdentityMismatch(any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), any(), any(), any(), any(), any(), any());

        DoorSessions.opened(filter, SESSION, "amitdev.local", KC, OWNER, AGENT, AGENT);
        MockHttpServletResponse end = new MockHttpServletResponse();
        filter.doFilter(on("DELETE", null, SESSION, KC, OWNER, "jti-1", false), end, library(200));
        assertThat(end.getStatus()).isEqualTo(200);
        assertThat(served.get()).as("the ending reaches the library").isEqualTo(1);
    }

    @Test
    @DisplayName("another agent acting for the same person is another sign-in: refused, with a record naming the "
            + "session's owner and the agent that sent it")
    void anotherAgentForTheSamePersonIsAnotherSignIn() throws Exception {
        MockHttpServletRequest request = on("POST", CALL, SESSION, KC, OWNER, "jti-n", false);
        request.setAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID, "news");
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, library(200));

        assertRefusedAsAnotherSignIn(response, "POST");
        assertThat(served.get()).isZero();
        verify(audit).auditSessionIdentityMismatch(eq(SESSION), eq(AGENT), eq("amitdev.local"), eq(KC), eq(OWNER),
                eq(AGENT), eq(KC), eq(OWNER), eq("news"), any(), any(), any(), any(), any(), any(), any());
        verifyNoRefusalOfTheSessionsOwnRecorded();
    }

    @Test
    @DisplayName("the same person signed in at another issuer of the same tenant is another sign-in too")
    void theSamePersonAtAnotherIssuerIsAnotherSignIn() throws Exception {
        String sameTenantIssuer = "https://login.example.com/realms/amitdev";
        when(issuerTenants.lookup(sameTenantIssuer))
                .thenReturn(new IssuerTenants.Lookup("amitdev.local", IssuerTenants.Outcome.ONE));
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(on("POST", CALL, SESSION, sameTenantIssuer, OWNER, "jti-o", false), response, library(200));

        assertRefusedAsAnotherSignIn(response, "POST");
        assertThat(served.get()).isZero();
        verify(audit).auditSessionIdentityMismatch(eq(SESSION), eq(AGENT), eq("amitdev.local"), eq(KC), eq(OWNER),
                eq(AGENT), eq(sameTenantIssuer), eq(OWNER), eq(AGENT), any(), any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("the record of a request on an ended session names that session's agent only to the session's own "
            + "tenant: to another tenant's sender it names the sender's own client")
    void anEndedSessionsAgentIsNamedOnlyToItsOwnTenant() throws Exception {
        when(registry.getAgentNameForSessionInTenant(SESSION, "amitdev.local")).thenReturn(AGENT);
        when(registry.getAgentNameBySessionId(SESSION)).thenReturn(AGENT);   // the registry's own, any tenant's
        filter.doFilter(on("DELETE", null, SESSION, KC, OWNER, "jti-1", false), new MockHttpServletResponse(),
                library(200));
        MockHttpServletRequest fromTenantB = on("POST", PING, SESSION, OTHER_KC, "bob-sub", "jti-b", false);
        fromTenantB.setAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID, "agent-b");

        filter.doFilter(fromTenantB, new MockHttpServletResponse(), library(200));
        filter.doFilter(on("POST", PING, SESSION, KC, INTRUDER, "jti-m", false), new MockHttpServletResponse(),
                library(200));

        ArgumentCaptor<String> named = ArgumentCaptor.forClass(String.class);
        verify(audit, times(2)).auditServerRequestRejected(eq(SESSION), named.capture(), any(),
                eq(HttpMcpAuditFilter.SESSION_ENDED), any());
        assertThat(named.getAllValues()).containsExactly("agent-b", AGENT);
    }

    @Test
    @DisplayName("a request on an ended session is recorded once for each sign-in, its client included: the same "
            + "person through another agent is recorded too")
    void anEndedSessionIsRecordedOncePerClient() throws Exception {
        filter.doFilter(on("DELETE", null, SESSION, KC, OWNER, "jti-1", false), new MockHttpServletResponse(),
                library(200));
        MockHttpServletRequest throughNews = on("POST", PING, SESSION, KC, OWNER, "jti-n", false);
        throughNews.setAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID, "news");

        for (MockHttpServletRequest request : List.of(on("POST", PING, SESSION, KC, OWNER, "jti-1", false),
                throughNews, on("POST", PING, SESSION, KC, OWNER, "jti-1", false))) {
            filter.doFilter(request, new MockHttpServletResponse(), library(200));
        }

        ArgumentCaptor<GatewayAuditService.AuditIdentityContext> senders =
                ArgumentCaptor.forClass(GatewayAuditService.AuditIdentityContext.class);
        verify(audit, times(2)).auditServerRequestRejected(eq(SESSION), any(), any(),
                eq(HttpMcpAuditFilter.SESSION_ENDED), senders.capture());
        assertThat(senders.getAllValues()).extracting(GatewayAuditService.AuditIdentityContext::agentClientId)
                .containsExactly(AGENT, "news");
    }

    @Test
    @DisplayName("a session the gateway forgets keeps its identity for the records still being written about it, then "
            + "lets it go")
    void aForgottenSessionsIdentityIsLetGoLater() {
        filter.forgetSession(SESSION);

        verify(audit).evictSessionIdentityLater(SESSION);
        verify(audit, never()).evictSessionIdentity(SESSION);
    }
}
