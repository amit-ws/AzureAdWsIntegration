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
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Everything sent on a session meets the session's checks, whatever its HTTP method (M1, found when the second
 * review's fixes were checked): a session's event stream (GET) and its ending (DELETE) used to meet only the tenant
 * rule and the check that the session's own sign-in sent them. A revoked session or token, a token bound to another
 * agent presented without that agent's credential, a session an administrator blocked, and a blocked person, service
 * identity or agent could still take over its event stream, and a revoked or stolen token could end it, recorded as
 * its owner's own disconnect. The event stream now meets every check; the ending meets the checks on who sent it and
 * on their token, and its owner can still end a session they may no longer use (see
 * {@link HttpMcpAuditFilterWhoIsAskingTest}). Also: a sign-in that names no one isn't the session's owner, and a
 * notification named like a call runs nothing, so the wait for an administrator's approval doesn't apply to it.
 */
class HttpMcpAuditFilterSessionChecksTest {

    private static final String KC = "http://localhost:8180/realms/ws-gateway";
    private static final String SESSION = "s-alice";
    private static final String OWNER = "alice-sub";
    private static final String AGENT = "market-data";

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
        TenantResolver tenants = new TenantResolver(authConfig, issuerTenants, mock(StsJwtDecoder.class));
        filter = new HttpMcpAuditFilter(registry, mock(AgentCapabilityFilterService.class), audit, json,
                mock(TokenClassificationService.class), revocations, tenants, assertions, ClientAddress.loopbackOnly());
        DoorSessions.opened(filter, SESSION, "amitdev.local", KC, OWNER, AGENT, AGENT);
    }

    @SuppressWarnings("unchecked")
    private boolean known(String session) {
        return ((Set<String>) ReflectionTestUtils.getField(filter, "knownSessionIds")).contains(session);
    }

    /** A message on the session from its owner's sign-in (agent market-data), its token's jti "jti-1". */
    private static MockHttpServletRequest fromOwner(String httpMethod, String body) {
        return on(httpMethod, body, OWNER, Map.of("iss", KC));
    }

    private static MockHttpServletRequest on(String httpMethod, String body, String subject, Map<String, ?> claims) {
        MockHttpServletRequest request = new MockHttpServletRequest(httpMethod, "/mcp");
        if (body != null) {
            request.setContentType("application/json");
            request.setContent(body.getBytes(StandardCharsets.UTF_8));
        }
        request.setAttribute(GatewayOAuth2Filter.ATTR_ISSUER, KC);
        request.setAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS, new HashMap<>(claims));
        request.setAttribute(GatewayOAuth2Filter.ATTR_SUBJECT, subject);
        request.setAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID, AGENT);
        request.setAttribute(GatewayOAuth2Filter.ATTR_JTI, "jti-1");
        request.addHeader("Mcp-Session-Id", SESSION);
        return request;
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

    private JsonNode body(MockHttpServletResponse response) throws Exception {
        return json.readTree(response.getContentAsString());
    }

    /**
     * A state of the session or of who sent the message, and the refusal it gets; {@code aboutTheToken}: a state of
     * the token itself, which refuses a session's ending too.
     */
    private record Case(String name, Consumer<HttpMcpAuditFilterSessionChecksTest> arrange, GatewayErrorCode code,
                        boolean aboutTheToken) {
        @Override
        public String toString() {
            return name;
        }
    }

    @SuppressWarnings("unchecked")
    static Stream<Arguments> refusedStates() {
        Case[] cases = {
            new Case("a session an administrator revoked",
                    t -> when(t.revocations.isSessionRevoked(SESSION)).thenReturn(true),
                    GatewayErrorCode.TOKEN_REVOKED, false),
            new Case("a token an administrator revoked",
                    t -> when(t.revocations.isRevoked("jti-1")).thenReturn(true),
                    GatewayErrorCode.TOKEN_REVOKED, true),
            new Case("a token bound to the agent, without the agent's own credential", t -> { },
                    GatewayErrorCode.SENDER_CONSTRAINT_VIOLATION, true),
            new Case("a session an administrator blocked",
                    t -> ((Set<String>) ReflectionTestUtils.getField(t.filter, "blockedSessionIds")).add(SESSION),
                    GatewayErrorCode.AGENT_BLOCKED, false),
            new Case("a blocked person",
                    t -> when(t.registry.getHumanStatus(OWNER)).thenReturn("BLOCKED"),
                    GatewayErrorCode.HUMAN_BLOCKED, false),
            new Case("a blocked service identity",
                    t -> when(t.registry.getNhiStatus(OWNER)).thenReturn("BLOCKED"),
                    GatewayErrorCode.NHI_BLOCKED, false),
            new Case("a blocked agent",
                    t -> when(t.registry.getAgentStatusForSession(SESSION)).thenReturn("BLOCKED"),
                    GatewayErrorCode.AGENT_BLOCKED, false),
            new Case("a removed agent",
                    t -> when(t.registry.getAgentLifecycleStatusForSession(SESSION)).thenReturn("DEPROVISIONED"),
                    GatewayErrorCode.AGENT_DEPROVISIONED, false),
        };
        // The event stream meets every check; ending the session, only those on the token (ending it uses nothing).
        return Stream.concat(Stream.of(cases).map(c -> Arguments.of("GET", c)),
                Stream.of(cases).filter(Case::aboutTheToken).map(c -> Arguments.of("DELETE", c)));
    }

    @ParameterizedTest(name = "{0} on {1}")
    @MethodSource("refusedStates")
    @DisplayName("a session's event stream meets every check its messages meet, and its ending the checks on the "
            + "token: refused (HTTP 403) with their record, and the session stays as it was")
    void theStreamAndTheEndingMeetTheSessionsChecks(String method, Case state) throws Exception {
        state.arrange().accept(this);
        Map<String, Object> claims = new HashMap<>(Map.of("iss", KC));
        if (state.code() == GatewayErrorCode.SENDER_CONSTRAINT_VIOLATION) {
            claims.put("cnf", Map.of("workload_id", AGENT));   // and no X-Agent-Assertion: the verifier sees none
        }
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(on(method, null, OWNER, claims), response, library(200));

        assertThat(response.getStatus()).isEqualTo(403);
        assertThat(body(response).path("error").path("code").asInt()).isEqualTo(state.code().getCode());
        assertThat(served.get()).as("nothing reaches the library").isZero();
        assertThat(known(SESSION)).as("the session stays open").isTrue();
        verify(registry, never()).disconnectSession(anyString());
        verify(audit, never()).auditServerSessionDisconnectedSync(any(), any());
        switch (state.code()) {
            // Each refusal is recorded with the code it was answered with, and the request's own address (Step 51).
            case HUMAN_BLOCKED -> verify(audit).auditHumanConnectionRejected(eq(SESSION), isNull(), any(), eq(OWNER),
                    eq(AGENT), eq(method), contains("BLOCKED"), eq(GatewayErrorCode.HUMAN_BLOCKED), any());
            case NHI_BLOCKED -> verify(audit).auditNhiConnectionRejected(eq(SESSION), isNull(), any(), any(),
                    eq(OWNER), eq(AGENT), eq(method), contains("BLOCKED"), eq(GatewayErrorCode.NHI_BLOCKED), any());
            default -> verify(audit).auditAgentConnectionRejected(eq(SESSION), isNull(), any(), isNull(), eq(method),
                    eq("HTTP"), anyString(), eq(state.code()), any());
        }
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"GET", "DELETE"})
    @DisplayName("waiting for an administrator's approval doesn't stop a session's event stream or its ending: "
            + "neither runs anything")
    void aWaitForApprovalDoesntStopTheStreamOrTheEnding(String method) throws Exception {
        when(registry.getHumanStatus(OWNER)).thenReturn("PENDING");
        when(registry.getNhiStatus(OWNER)).thenReturn("PENDING");
        when(registry.getAgentStatusForSession(SESSION)).thenReturn("PENDING");
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(fromOwner(method, null), response, library(200));

        assertThat(served.get()).isEqualTo(1);
        assertThat(response.getStatus()).isEqualTo(200);
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"POST", "GET", "DELETE"})
    @DisplayName("with sign-in on, a sign-in that names no one isn't the session's owner: refused, with its record")
    void aSignInThatNamesNoOneIsntTheOwner(String method) throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        String ping = "POST".equals(method) ? "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}" : null;

        filter.doFilter(on(method, ping, null, Map.of("iss", KC)), response, library(200));

        assertThat(response.getStatus()).isEqualTo("POST".equals(method) ? 200 : 403);
        assertThat(body(response).path("error").path("message").asText()).isEqualTo(HttpMcpAuditFilter.OTHER_SIGN_IN);
        assertThat(served.get()).isZero();
        assertThat(known(SESSION)).isTrue();
        verify(audit).auditSessionIdentityMismatch(eq(SESSION), eq(AGENT), eq("amitdev.local"), eq(KC), eq(OWNER),
                eq(AGENT), eq(KC), isNull(), eq(AGENT), any(), any(), any(), any(), any(), any(), any());
    }

    static Stream<Arguments> waitingForApproval() {
        Consumer<HttpMcpAuditFilterSessionChecksTest> person =
                t -> when(t.registry.getHumanStatus(OWNER)).thenReturn("PENDING");
        Consumer<HttpMcpAuditFilterSessionChecksTest> serviceIdentity =
                t -> when(t.registry.getNhiStatus(OWNER)).thenReturn("PENDING");
        Consumer<HttpMcpAuditFilterSessionChecksTest> agent =
                t -> when(t.registry.getAgentStatusForSession(SESSION)).thenReturn("PENDING");
        return Stream.of(Arguments.of("a person", person, GatewayErrorCode.HUMAN_PENDING_APPROVAL),
                Arguments.of("a service identity", serviceIdentity, GatewayErrorCode.NHI_PENDING_APPROVAL),
                Arguments.of("an agent", agent, GatewayErrorCode.AGENT_PENDING_APPROVAL));
    }

    @ParameterizedTest(name = "{0} waiting for approval")
    @MethodSource("waitingForApproval")
    @DisplayName("a notification named like a call runs nothing, so it's passed on and recorded as the notification "
            + "it is; the same call as a request is still refused")
    void aNotificationNamedLikeACallIsntACall(String who, Consumer<HttpMcpAuditFilterSessionChecksTest> waiting,
                                              GatewayErrorCode code) throws Exception {
        waiting.accept(this);

        MockHttpServletResponse notice = new MockHttpServletResponse();
        filter.doFilter(fromOwner("POST", "{\"jsonrpc\":\"2.0\",\"method\":\"tools/call\",\"params\":{}}"), notice,
                library(202));
        assertThat(served.get()).as("passed on").isEqualTo(1);
        assertThat(notice.getStatus()).isEqualTo(202);
        verify(audit).auditServerNotificationReceived(eq(SESSION), eq("tools/call"), any(), eq(AGENT));
        verify(audit, never()).auditHumanConnectionRejected(any(), any(), any(), any(), any(), any(), any(), any(),
                any());
        verify(audit, never()).auditNhiConnectionRejected(any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any());
        verify(audit, never()).auditAgentConnectionRejected(any(), any(), any(), any(), any(), any(), any(), any(),
                any());

        MockHttpServletResponse call = new MockHttpServletResponse();
        filter.doFilter(fromOwner("POST", "{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"tools/call\",\"params\":{}}"),
                call, library(200));
        assertThat(served.get()).as("the request isn't").isEqualTo(1);
        assertThat(body(call).path("error").path("code").asInt()).isEqualTo(code.getCode());
        assertThat(body(call).path("id").asInt()).isEqualTo(8);
    }

    @Test
    @DisplayName("the owner's own event stream and ending go through, as before")
    void theOwnersStreamAndEndingGoThrough() throws Exception {
        MockHttpServletResponse stream = new MockHttpServletResponse();
        filter.doFilter(fromOwner("GET", null), stream, library(200));
        assertThat(served.get()).isEqualTo(1);
        assertThat(stream.getStatus()).isEqualTo(200);

        MockHttpServletResponse end = new MockHttpServletResponse();
        filter.doFilter(fromOwner("DELETE", null), end, library(200));
        assertThat(served.get()).isEqualTo(2);
        verify(audit).auditServerSessionDisconnectedSync(SESSION, AGENT);
        verify(registry).disconnectSession(SESSION);
        assertThat(known(SESSION)).isFalse();
    }
}
