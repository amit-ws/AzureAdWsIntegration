package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayHumanUserEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.event.BlockedSessionEvent;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.audit.service.SignInPeople;
import com.ws.wsAgenticSecurityGateway.authConfig.service.AuthConfigService;
import com.ws.wsAgenticSecurityGateway.intent.service.DoorChecks;
import com.ws.wsAgenticSecurityGateway.intent.service.DoorRefusalSteps;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.security.AgentAssertionVerifier;
import com.ws.wsAgenticSecurityGateway.security.ClientAddress;
import com.ws.wsAgenticSecurityGateway.security.GatewayOAuth2Filter;
import com.ws.wsAgenticSecurityGateway.security.IssuerTenants;
import com.ws.wsAgenticSecurityGateway.security.SignInRecord;
import com.ws.wsAgenticSecurityGateway.security.StsJwtDecoder;
import com.ws.wsAgenticSecurityGateway.security.TenantResolver;
import com.ws.wsAgenticSecurityGateway.security.TokenClassificationService;
import com.ws.wsAgenticSecurityGateway.sts.service.StsRevocationService;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.ArgumentMatchers.same;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Each refusal at the session door says, and is recorded with, its real reason and who sent it (Step 51). A session
 * blocked because its person or service identity was blocked, or its agent removed, is answered and recorded as that
 * (every such session had been answered and recorded as "agent blocked"). A refusal on the sender's own session
 * carries the request's own address (it had carried the address the session opened from); one on a session the
 * gateway never registered carries the sending sign-in and its tenant. An opening's sign-in record names the session
 * the gateway opened and the person it registered (it named whatever session the client's header said, and a person's
 * very first sign-in named no one).
 */
class HttpMcpAuditFilterRefusalReasonsTest {

    private static final String KC = "http://localhost:8180/realms/ws-gateway";
    private static final String TENANT = "amitdev.local";
    private static final String SESSION = "s-alice";
    private static final String OWNER = "alice-sub";
    private static final String AGENT = "market-data";
    private static final String CALL =
            "{\"jsonrpc\":\"2.0\",\"id\":5,\"method\":\"tools/call\",\"params\":{\"name\":\"quote\",\"arguments\":{}}}";

    private final ObjectMapper json = new ObjectMapper();
    private final AuthConfigService authConfig = mock(AuthConfigService.class);
    private final IssuerTenants issuerTenants = mock(IssuerTenants.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final AgentRegistryService registry = mock(AgentRegistryService.class);
    private final StsRevocationService revocations = mock(StsRevocationService.class);
    private final TokenClassificationService tokens = mock(TokenClassificationService.class);
    private final AtomicInteger served = new AtomicInteger();
    private TenantResolver tenants;
    private HttpMcpAuditFilter door;

    @BeforeEach
    void setUp() {
        when(authConfig.getEffectiveMode()).thenReturn("oauth2");
        when(issuerTenants.lookup(any())).thenReturn(new IssuerTenants.Lookup(null, IssuerTenants.Outcome.NONE));
        when(issuerTenants.lookup(KC)).thenReturn(new IssuerTenants.Lookup(TENANT, IssuerTenants.Outcome.ONE));
        tenants = new TenantResolver(authConfig, issuerTenants, mock(StsJwtDecoder.class));
        door = new HttpMcpAuditFilter(registry, mock(AgentCapabilityFilterService.class), audit, json, tokens,
                revocations, tenants, mock(AgentAssertionVerifier.class), ClientAddress.loopbackOnly());
        DoorSessions.opened(door, SESSION, TENANT, KC, OWNER, AGENT, AGENT);
    }

    @AfterEach
    void signOut() {
        SecurityContextHolder.clearContext();
    }

    /**
     * A tools/call on {@code session} ({@code null}: none named) from Alice's sign-in, forwarded by this machine's proxy
     * for {@code from}.
     */
    private static MockHttpServletRequest call(String session, String from) {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/mcp");
        request.setContentType("application/json");
        request.setContent(CALL.getBytes(StandardCharsets.UTF_8));
        request.setAttribute(GatewayOAuth2Filter.ATTR_ISSUER, KC);
        request.setAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS, new HashMap<>(Map.of("iss", KC)));
        request.setAttribute(GatewayOAuth2Filter.ATTR_SUBJECT, OWNER);
        request.setAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID, AGENT);
        request.setAttribute(GatewayOAuth2Filter.ATTR_JTI, "jti-1");
        request.setAttribute(GatewayOAuth2Filter.ATTR_TOKEN_TYPE, "HUMAN_DELEGATED");
        if (session != null) {
            request.addHeader("Mcp-Session-Id", session);
        }
        request.addHeader("X-Forwarded-For", from);
        return request;
    }

    private MockFilterChain library() {
        return new MockFilterChain(answering());
    }

    /** The library: counts what it's handed and answers with a result. */
    private HttpServlet answering() {
        return new HttpServlet() {
            @Override
            protected void service(HttpServletRequest req, HttpServletResponse res) throws IOException {
                served.incrementAndGet();
                res.setContentType("application/json");
                res.getWriter().write("{\"jsonrpc\":\"2.0\",\"id\":5,\"result\":{}}");
            }
        };
    }

    private JsonNode error(MockHttpServletResponse response) throws Exception {
        return json.readTree(response.getContentAsString()).path("error");
    }

    @Test
    @DisplayName("a session blocked because its person was blocked is answered and recorded as the person blocked")
    void aBlockedPersonsSession() throws Exception {
        door.onBlockedSessionEvent(new BlockedSessionEvent(SESSION, "HUMAN", "alice"));
        MockHttpServletResponse response = new MockHttpServletResponse();

        door.doFilter(call(SESSION, "203.0.113.50"), response, library());

        assertThat(error(response).path("code").asInt()).isEqualTo(GatewayErrorCode.HUMAN_BLOCKED.getCode());
        assertThat(error(response).path("message").asText())
                .isEqualTo("The person this request acts for has been blocked by an administrator.");
        assertThat(served.get()).isZero();
        verify(audit).auditAgentConnectionRejected(eq(SESSION), eq("5"), eq(AGENT), isNull(), eq("tools/call"),
                eq("HTTP"), contains("person blocked"), eq(GatewayErrorCode.HUMAN_BLOCKED), any());
    }

    @Test
    @DisplayName("a blocked session leaves the MCP library at once, so its keep-alive stops; the door still refuses "
            + "anything sent on it with the block's own code (Step 48)")
    void aBlockedSessionLeavesTheLibrary() throws Exception {
        List<String> endedInLibrary = new ArrayList<>();
        door.endLibrarySessionsWith(endedInLibrary::add);

        door.onBlockedSessionEvent(new BlockedSessionEvent(SESSION, "HUMAN", "alice"));
        door.onBlockedSessionEvent(new BlockedSessionEvent("s-nhi", "NHI", "market-data"));
        door.onBlockedSessionEvent(new BlockedSessionEvent("s-agent", "AGENT", AGENT));

        assertThat(endedInLibrary).containsExactly(SESSION, "s-nhi", "s-agent");
        MockHttpServletResponse response = new MockHttpServletResponse();
        door.doFilter(call(SESSION, "203.0.113.50"), response, library());
        assertThat(error(response).path("code").asInt()).isEqualTo(GatewayErrorCode.HUMAN_BLOCKED.getCode());
        assertThat(served.get()).isZero();

        DoorSessions.opened(door, "s-other", TENANT, KC, OWNER, AGENT, AGENT);
        door.endLibrarySessionsWith(id -> {
            throw new IllegalStateException("library moved");
        });
        door.onBlockedSessionEvent(new BlockedSessionEvent("s-other", "HUMAN", "alice"));
        MockHttpServletResponse other = new MockHttpServletResponse();
        door.doFilter(call("s-other", "203.0.113.50"), other, library());
        assertThat(error(other).path("code").asInt()).as("the block holds even when the library can't be reached")
                .isEqualTo(GatewayErrorCode.HUMAN_BLOCKED.getCode());
    }

    /** The same session's request for {@code body} (a call, a prompt, a read, a list). */
    private static MockHttpServletRequest sending(String body) {
        MockHttpServletRequest request = call(SESSION, "203.0.113.50");
        request.setContent(body.getBytes(StandardCharsets.UTF_8));
        return request;
    }

    @Test
    @DisplayName("a refused call that runs something is handed on to be shown on the person's own request as not run, "
            + "with what it called and the refusal's code (Step 48); a refused list runs nothing and shows nothing")
    void aRefusedCallIsHandedOn() throws Exception {
        DoorRefusalSteps steps = mock(DoorRefusalSteps.class);
        door.fileRefusedStepsWith(steps);
        door.onBlockedSessionEvent(new BlockedSessionEvent(SESSION, "HUMAN", "alice"));
        MockHttpServletRequest request = call(SESSION, "203.0.113.50");

        door.doFilter(request, new MockHttpServletResponse(), library());
        door.doFilter(sending("{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"prompts/get\",\"params\":"
                + "{\"name\":\"brief\"}}"), new MockHttpServletResponse(), library());
        door.doFilter(sending("{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"resources/read\",\"params\":"
                + "{\"uri\":\"file:///notes\"}}"), new MockHttpServletResponse(), library());
        door.doFilter(sending("{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"tools/list\",\"params\":{}}"),
                new MockHttpServletResponse(), library());

        verify(steps).refused(same((Map<?, ?>) request.getAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS)), eq(KC),
                eq(TENANT),
                eq(CapabilityType.TOOL), eq("quote"), eq(GatewayErrorCode.HUMAN_BLOCKED));
        verify(steps).refused(any(), eq(KC), eq(TENANT), eq(CapabilityType.PROMPT), eq("brief"),
                eq(GatewayErrorCode.HUMAN_BLOCKED));
        verify(steps).refused(any(), eq(KC), eq(TENANT), eq(CapabilityType.RESOURCE), isNull(),
                eq(GatewayErrorCode.HUMAN_BLOCKED));
        verifyNoMoreInteractions(steps);
        assertThat(served.get()).isZero();
    }

    @Test
    @DisplayName("a session blocked because its service identity was blocked is answered and recorded as that")
    void aBlockedServiceIdentitysSession() throws Exception {
        door.onBlockedSessionEvent(new BlockedSessionEvent(SESSION, "NHI", "market-data"));
        MockHttpServletResponse response = new MockHttpServletResponse();

        door.doFilter(call(SESSION, "203.0.113.50"), response, library());

        assertThat(error(response).path("code").asInt()).isEqualTo(GatewayErrorCode.NHI_BLOCKED.getCode());
        assertThat(error(response).path("message").asText()).startsWith("This service identity has been blocked");
        verify(audit).auditAgentConnectionRejected(eq(SESSION), any(), any(), any(), any(), any(), anyString(),
                eq(GatewayErrorCode.NHI_BLOCKED), any());
    }

    @Test
    @DisplayName("the sessions of a removed agent are told it was removed, and recorded so")
    void aRemovedAgentsSession() throws Exception {
        door.onBlockedSessionEvent(new BlockedSessionEvent(SESSION, "AGENT", AGENT,
                GatewayErrorCode.AGENT_DEPROVISIONED));
        MockHttpServletResponse response = new MockHttpServletResponse();

        door.doFilter(call(SESSION, "203.0.113.50"), response, library());

        assertThat(error(response).path("code").asInt()).isEqualTo(GatewayErrorCode.AGENT_DEPROVISIONED.getCode());
        assertThat(error(response).path("message").asText()).isEqualTo("Agent 'market-data' has been deprovisioned "
                + "by an administrator and can no longer operate through this gateway.");
        verify(audit).auditAgentConnectionRejected(eq(SESSION), any(), any(), any(), any(), any(),
                contains("agent removed"), eq(GatewayErrorCode.AGENT_DEPROVISIONED), any());
    }

    @Test
    @DisplayName("an agent blocked by an administrator is still answered and recorded as a blocked agent")
    void aBlockedAgentsSession() throws Exception {
        door.onBlockedSessionEvent(new BlockedSessionEvent(SESSION, "AGENT", AGENT));
        MockHttpServletResponse response = new MockHttpServletResponse();

        door.doFilter(call(SESSION, "203.0.113.50"), response, library());

        assertThat(error(response).path("code").asInt()).isEqualTo(GatewayErrorCode.AGENT_BLOCKED.getCode());
        assertThat(error(response).path("message").asText())
                .isEqualTo("Agent 'market-data' is blocked by admin. Reconnect after approval.");
    }

    @Test
    @DisplayName("a refusal on the sender's own session is recorded with the request's own address, nothing else "
            + "of the sign-in (the rest is the session's)")
    void onTheOwnersSessionTheRequestsOwnAddress() throws Exception {
        when(revocations.isRevoked("jti-1")).thenReturn(true);
        MockHttpServletResponse response = new MockHttpServletResponse();

        door.doFilter(call(SESSION, "203.0.113.50"), response, library());

        assertThat(error(response).path("code").asInt()).isEqualTo(GatewayErrorCode.TOKEN_REVOKED.getCode());
        verify(audit).auditAgentConnectionRejected(eq(SESSION), any(), any(), any(), eq("tools/call"), eq("HTTP"),
                anyString(), eq(GatewayErrorCode.TOKEN_REVOKED), argThat(sender -> sender != null
                        && "203.0.113.50".equals(sender.sourceIp()) && sender.authIdentity() == null
                        && sender.wsTenantName() == null && sender.humanUserId() == null));
    }

    @Test
    @DisplayName("a refusal on a session the gateway never registered is recorded as the sending sign-in, under its "
            + "own tenant")
    void onAnUnregisteredSessionTheSendingSignIn() throws Exception {
        DoorSessions.known(door, "s-test", TENANT);
        DoorSessions.owners(door).put("s-test", new HttpMcpAuditFilter.SessionOwner(KC, OWNER, AGENT));
        MockHttpServletResponse response = new MockHttpServletResponse();

        door.doFilter(call("s-test", "203.0.113.51"), response, library());

        assertThat(error(response).path("code").asInt()).isEqualTo(GatewayErrorCode.REGISTRY_ERROR.getCode());
        verify(audit).auditAgentConnectionRejected(eq("s-test"), any(), any(), any(), eq("tools/call"), eq("HTTP"),
                anyString(), eq(GatewayErrorCode.REGISTRY_ERROR), argThat(sender -> sender != null
                        && OWNER.equals(sender.authIdentity()) && TENANT.equals(sender.wsTenantName())
                        && "203.0.113.51".equals(sender.sourceIp()) && AGENT.equals(sender.agentClientId())));
    }

    // ── An opening, through the sign-in filter and the door ─────────────────────────────────────────────────────

    private static final UUID BOB = UUID.fromString("33333333-3333-3333-3333-333333333333");

    /** Bob's console sign-in, verified, with the session header his client sends ({@code null}: none). */
    private static MockHttpServletRequest bobsOpening(String sessionHeader) {
        Jwt jwt = Jwt.withTokenValue("token").header("alg", "RS256").subject("bob-sub").claim("azp", "console")
                .claim("iss", KC).claim("preferred_username", "bob").claim("jti", "jti-bob").build();
        SecurityContextHolder.getContext().setAuthentication(new JwtAuthenticationToken(jwt));
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/mcp");
        request.setContentType("application/json");
        request.setContent(("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{\"protocolVersion\":"
                + "\"2025-03-26\",\"capabilities\":{},\"clientInfo\":{\"name\":\"console\",\"version\":\"1.0.0\"}}}")
                .getBytes(StandardCharsets.UTF_8));
        request.addHeader("X-Forwarded-For", "198.51.100.7");
        if (sessionHeader != null) {
            request.addHeader("Mcp-Session-Id", sessionHeader);
        }
        return request;
    }

    /** The sign-in filter as the session door's: it leaves the record for the door. */
    private GatewayOAuth2Filter signInFilter() {
        when(tokens.classifyFromJwtSignals(any(), any()))
                .thenReturn(new TokenClassificationService.ClassificationResult("HUMAN_DELEGATED", "test"));
        return new GatewayOAuth2Filter(audit, tokens, authConfig, tenants, ClientAddress.loopbackOnly(),
                new SignInRecord.Sessions(), true);
    }

    /** The library opening {@code session}: it names it, answers and sends at once. */
    private static HttpServlet opening(String session) {
        return new HttpServlet() {
            @Override
            protected void service(HttpServletRequest req, HttpServletResponse res) throws IOException {
                res.setHeader("Mcp-Session-Id", session);
                res.setContentType("application/json");
                res.getWriter().write("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}");
                res.getWriter().flush();
                res.flushBuffer();
            }
        };
    }

    private void verifySignInRecords(int count) {
        verify(audit, times(count)).auditOAuth2AuthSuccess(any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), any(), any());
    }

    @Test
    @DisplayName("a person's first sign-in is recorded for the session the gateway opened, naming the person it "
            + "just registered, never the session the client's header named; the session's next request adds none")
    void anOpeningsSignInNamesTheOpenedSessionAndThePerson() throws Exception {
        GatewayAgentEntity agent = mock(GatewayAgentEntity.class);
        when(agent.getId()).thenReturn(UUID.randomUUID());
        when(registry.discoverAgent(any(), any(), any(), any(), any(), any(), any())).thenReturn(agent);
        GatewayHumanUserEntity bob = mock(GatewayHumanUserEntity.class);
        when(bob.getId()).thenReturn(BOB);
        when(registry.discoverHumanUser(any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), any())).thenReturn(bob);
        GatewayOAuth2Filter signIn = signInFilter();

        // His client's header names a session the door knows (Alice's): an opening opens a new one whatever it names.
        new MockFilterChain(opening("s-opened"), signIn, door)
                .doFilter(bobsOpening(SESSION), new MockHttpServletResponse());

        verify(audit).auditOAuth2AuthSuccess(eq("s-opened"), eq("console"), eq("bob-sub"), any(),
                eq("HUMAN_DELEGATED"), eq("bob"), any(), isNull(), eq(TENANT), eq("198.51.100.7"),
                any(LocalDateTime.class), eq(new SignInPeople.Ids(BOB.toString(), null)));
        verify(audit, never()).auditOAuth2AuthSuccess(eq(SESSION), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), any(), any());
        verifySignInRecords(1);

        // The session's next request: the sign-in was recorded for it already.
        MockHttpServletRequest next = bobsOpening(null);
        next.setContent("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}".getBytes(StandardCharsets.UTF_8));
        next.addHeader("Mcp-Session-Id", "s-opened");
        new MockFilterChain(answering(), signIn, door).doFilter(next, new MockHttpServletResponse());
        verifySignInRecords(1);
    }

    @Test
    @DisplayName("a blocked person's opening is refused, recorded under their tenant as them, and their sign-in is "
            + "recorded with no session")
    void aRefusedOpeningIsTheSenders() throws Exception {
        when(registry.isHumanBlockedBySubject("bob-sub")).thenReturn(true);
        when(registry.getHumanBlockReasonBySubject("bob-sub")).thenReturn("left the company");
        MockHttpServletResponse response = new MockHttpServletResponse();

        new MockFilterChain(opening("s-never"), signInFilter(), door).doFilter(bobsOpening(SESSION), response);

        assertThat(error(response).path("code").asInt()).isEqualTo(GatewayErrorCode.HUMAN_BLOCKED.getCode());
        verify(audit).auditHumanConnectionRejected(isNull(), eq("1"), eq("bob"), eq("bob-sub"), eq("console"),
                eq("initialize"), contains("BLOCKED"), eq(GatewayErrorCode.HUMAN_BLOCKED),
                argThat(sender -> sender != null && "bob-sub".equals(sender.authIdentity())
                        && TENANT.equals(sender.wsTenantName()) && "198.51.100.7".equals(sender.sourceIp())));
        verify(audit).auditOAuth2AuthSuccess(isNull(), eq("console"), eq("bob-sub"), any(), any(), any(), any(),
                isNull(), eq(TENANT), eq("198.51.100.7"), any(LocalDateTime.class), isNull());
        verifySignInRecords(1);
    }

    @Test
    @DisplayName("build order step 48: a blocked person's opening is told what every door says, naming no account, "
            + "no identifier and not the administrator's note, which stay in the record")
    void aBlockedPersonsOpeningInEveryDoorsWords() throws Exception {
        when(registry.isHumanBlockedBySubject("bob-sub")).thenReturn(true);
        when(registry.getHumanBlockReasonBySubject("bob-sub")).thenReturn("left the company");
        MockHttpServletResponse response = new MockHttpServletResponse();

        new MockFilterChain(opening("s-never"), signInFilter(), door).doFilter(bobsOpening(SESSION), response);

        assertThat(error(response).path("message").asText()).isEqualTo(DoorChecks.PERSON_BLOCKED);
        assertThat(response.getContentAsString()).doesNotContain("bob").doesNotContain("left the company");
        verify(audit).auditHumanConnectionRejected(isNull(), eq("1"), eq("bob"), eq("bob-sub"), eq("console"),
                eq("initialize"), contains("left the company"), eq(GatewayErrorCode.HUMAN_BLOCKED), any());
    }

    @Test
    @DisplayName("build order step 48: a tool session's opening refused for the person or a revoked pass is handed on "
            + "to be shown on the person's request as a tool not run (for an agent that opens a session per call, it "
            + "is the call it stopped)")
    void aRefusedOpeningIsHandedOn() throws Exception {
        DoorRefusalSteps steps = mock(DoorRefusalSteps.class);
        door.fileRefusedStepsWith(steps);
        when(registry.isHumanBlockedBySubject("bob-sub")).thenReturn(true);
        when(registry.getHumanBlockReasonBySubject("bob-sub")).thenReturn("left the company");
        MockHttpServletRequest blocked = bobsOpening(null);
        new MockFilterChain(opening("s-never"), signInFilter(), door).doFilter(blocked, new MockHttpServletResponse());

        verify(steps).refused(any(), eq(KC), eq(TENANT), eq(CapabilityType.TOOL), isNull(),
                eq(GatewayErrorCode.HUMAN_BLOCKED));

        when(registry.isHumanBlockedBySubject("bob-sub")).thenReturn(false);
        when(revocations.isRevoked("jti-1")).thenReturn(true);
        MockHttpServletRequest revoked = call(null, "203.0.113.50");
        revoked.setContent(("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{"
                + "\"protocolVersion\":\"2025-03-26\",\"capabilities\":{},\"clientInfo\":{\"name\":\"advisor\"}}}")
                .getBytes(StandardCharsets.UTF_8));
        MockHttpServletResponse answer = new MockHttpServletResponse();
        door.doFilter(revoked, answer, library());

        assertThat(error(answer).path("message").asText()).isEqualTo(DoorChecks.PASS_REVOKED);
        verify(steps).refused(same((Map<?, ?>) revoked.getAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS)), eq(KC),
                eq(TENANT), eq(CapabilityType.TOOL), isNull(), eq(GatewayErrorCode.TOKEN_REVOKED));
        verifyNoMoreInteractions(steps);
        assertThat(served.get()).isZero();
    }

    @Test
    @DisplayName("build order step 48: a call for a person blocked meanwhile is told what every door says")
    void aBlockedPersonsCallInEveryDoorsWords() throws Exception {
        when(registry.getHumanStatus(OWNER)).thenReturn("BLOCKED");
        MockHttpServletResponse response = new MockHttpServletResponse();

        door.doFilter(call(SESSION, "203.0.113.50"), response, library());

        assertThat(error(response).path("code").asInt()).isEqualTo(GatewayErrorCode.HUMAN_BLOCKED.getCode());
        assertThat(error(response).path("message").asText()).isEqualTo(DoorChecks.PERSON_BLOCKED);
        assertThat(response.getContentAsString()).doesNotContain(OWNER);
        assertThat(served.get()).isZero();
    }

    @Test
    @DisplayName("build order step 48: a call for a person waiting for approval is told what every door says")
    void aWaitingPersonsCallInEveryDoorsWords() throws Exception {
        when(registry.getHumanStatus(OWNER)).thenReturn("PENDING");
        MockHttpServletResponse response = new MockHttpServletResponse();

        door.doFilter(call(SESSION, "203.0.113.50"), response, library());

        assertThat(error(response).path("code").asInt())
                .isEqualTo(GatewayErrorCode.HUMAN_PENDING_APPROVAL.getCode());
        assertThat(error(response).path("message").asText()).isEqualTo(DoorChecks.PERSON_PENDING);
        assertThat(response.getContentAsString()).doesNotContain(OWNER);
        assertThat(served.get()).isZero();
    }

    @Test
    @DisplayName("build order step 48: a revoked pass, and a session an administrator revoked, are told what every "
            + "door says, with nothing about reconnecting")
    void aRevokedPassInEveryDoorsWords() throws Exception {
        when(revocations.isRevoked("jti-1")).thenReturn(true);
        MockHttpServletResponse byPass = new MockHttpServletResponse();
        door.doFilter(call(SESSION, "203.0.113.50"), byPass, library());
        assertThat(error(byPass).path("code").asInt()).isEqualTo(GatewayErrorCode.TOKEN_REVOKED.getCode());
        assertThat(error(byPass).path("message").asText()).isEqualTo(DoorChecks.PASS_REVOKED);

        when(revocations.isRevoked("jti-1")).thenReturn(false);
        when(revocations.isSessionRevoked(SESSION)).thenReturn(true);
        MockHttpServletResponse bySession = new MockHttpServletResponse();
        door.doFilter(call(SESSION, "203.0.113.50"), bySession, library());
        assertThat(error(bySession).path("code").asInt()).isEqualTo(GatewayErrorCode.TOKEN_REVOKED.getCode());
        assertThat(error(bySession).path("message").asText()).isEqualTo(DoorChecks.PASS_REVOKED);
        assertThat(served.get()).isZero();
    }

    @Test
    @DisplayName("an opening whose agent is blocked is recorded as its sender's, and its sign-in for the session the "
            + "gateway opened")
    void aBlockedAgentsOpeningIsTheSenders() throws Exception {
        when(registry.discoverAgent(any(), any(), any(), any(), any(), any(), any()))
                .thenThrow(new AgentRegistryService.AgentBlockedException("Agent 'console' is blocked"));

        new MockFilterChain(opening("s-opened"), signInFilter(), door)
                .doFilter(bobsOpening(null), new MockHttpServletResponse());

        verify(audit).auditAgentConnectionRejected(eq("s-opened"), eq("1"), eq("console"), any(), eq("initialize"),
                eq("HTTP"), anyString(), eq(GatewayErrorCode.AGENT_BLOCKED), argThat(sender -> sender != null
                        && "bob-sub".equals(sender.authIdentity()) && TENANT.equals(sender.wsTenantName())));
        verify(audit).auditOAuth2AuthSuccess(eq("s-opened"), any(), eq("bob-sub"), any(), any(), any(), any(),
                isNull(), eq(TENANT), any(), any(LocalDateTime.class), isNull());
        verifySignInRecords(1);
    }

    @Test
    @DisplayName("an opening naming a session that has ended is told so, and its sign-in is recorded with no session, "
            + "never the ended one")
    void anOpeningNamingAnEndedSession() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        new MockFilterChain(opening("s-never"), signInFilter(), door).doFilter(bobsOpening("s-ended"), response);

        assertThat(error(response).path("code").asInt()).isEqualTo(GatewayErrorCode.REQUEST_TIMEOUT.getCode());
        verify(audit).auditOAuth2AuthSuccess(isNull(), eq("console"), eq("bob-sub"), any(), any(), any(), any(),
                isNull(), eq(TENANT), eq("198.51.100.7"), any(LocalDateTime.class), isNull());
        verify(audit, never()).auditOAuth2AuthSuccess(eq("s-ended"), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), any(), any());
        verifySignInRecords(1);
    }
}
