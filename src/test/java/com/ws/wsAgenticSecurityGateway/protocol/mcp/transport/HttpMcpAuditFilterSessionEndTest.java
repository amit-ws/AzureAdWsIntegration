package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayHumanUserEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.authConfig.service.AuthConfigService;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.session.McpSessionEndedEvent;
import com.ws.wsAgenticSecurityGateway.security.AgentAssertionVerifier;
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
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * A session's lists never show more than its agent may use, and a session the gateway ended is really over (engine
 * plan, M0b step 11). Found live: after the gateway closed an idle session, its id stayed usable with no agent behind
 * it, and its tool list came back as the whole catalogue instead of the agent's own (empty) set. And a list answer
 * the gateway can't check is refused, never passed on, and its record says what the agent was shown and why.
 */
class HttpMcpAuditFilterSessionEndTest {

    private static final String KC = "http://localhost:8180/realms/ws-gateway";
    private static final String SESSION = "s-1";
    private static final String ENDED = "This session has ended. Please reconnect the AI agent.";
    private static final String THREE_TOOLS = "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"tools\":["
            + "{\"name\":\"alpha\"},{\"name\":\"beta\"},{\"name\":\"gamma\"}]}}";

    private final ObjectMapper json = new ObjectMapper();
    private final AuthConfigService authConfig = mock(AuthConfigService.class);
    private final IssuerTenants issuerTenants = mock(IssuerTenants.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final AgentRegistryService registry = mock(AgentRegistryService.class);
    private final AgentCapabilityFilterService profiles = mock(AgentCapabilityFilterService.class);
    private final TokenClassificationService tokens = mock(TokenClassificationService.class);
    private HttpMcpAuditFilter filter;

    @BeforeEach
    void setUp() {
        when(authConfig.getEffectiveMode()).thenReturn("oauth2");
        when(issuerTenants.lookup(any())).thenReturn(new IssuerTenants.Lookup(null, IssuerTenants.Outcome.NONE));
        when(issuerTenants.lookup(KC)).thenReturn(new IssuerTenants.Lookup("amitdev.local", IssuerTenants.Outcome.ONE));
        TenantResolver tenants = new TenantResolver(authConfig, issuerTenants, mock(StsJwtDecoder.class));
        filter = new HttpMcpAuditFilter(registry, profiles, audit, json,
                tokens, mock(StsRevocationService.class), tenants, mock(AgentAssertionVerifier.class));
        sessionOpened(SESSION);
    }

    @SuppressWarnings("unchecked")
    private void sessionOpened(String session) {
        ((Set<String>) ReflectionTestUtils.getField(filter, "knownSessionIds")).add(session);
        ((Map<String, String>) ReflectionTestUtils.getField(filter, "sessionToTenant")).put(session, "amitdev.local");
        ((Map<String, Boolean>) ReflectionTestUtils.getField(filter, "registeredSessions")).put(session, true);
    }

    private static MockHttpServletRequest call(String httpMethod, String method, String session) {
        MockHttpServletRequest request = new MockHttpServletRequest(httpMethod, "/mcp");
        request.setContentType("application/json");
        request.setContent(("{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"" + method + "\",\"params\":{}}")
                .getBytes(StandardCharsets.UTF_8));
        request.setAttribute(GatewayOAuth2Filter.ATTR_ISSUER, KC);
        request.setAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS, Map.of("iss", KC));
        request.addHeader("Mcp-Session-Id", session);
        return request;
    }

    /** The tool servers' side: answers every request passed on with the given body. */
    private static MockFilterChain answering(String body) {
        return new MockFilterChain(new HttpServlet() {
            @Override
            protected void service(HttpServletRequest req, HttpServletResponse res) throws IOException {
                res.setContentType("application/json");
                res.getWriter().write(body);
            }
        });
    }

    /** The tool servers' side, answering with the given status, content type and body. */
    private static MockFilterChain answering(int status, String contentType, String body) {
        return new MockFilterChain(new HttpServlet() {
            @Override
            protected void service(HttpServletRequest req, HttpServletResponse res) throws IOException {
                res.setStatus(status);
                res.setContentType(contentType);
                res.getWriter().write(body);
            }
        });
    }

    private JsonNode body(MockHttpServletResponse response) throws Exception {
        return json.readTree(response.getContentAsString());
    }

    @Test
    @DisplayName("a tool list on a session no agent is tied to shows nothing, never the whole catalogue, and the "
            + "record says so")
    void listWithNoAgentShowsNothing() throws Exception {
        when(profiles.resolveAgentId(SESSION)).thenReturn(null);
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(call("POST", "tools/list", SESSION), response, answering(THREE_TOOLS));

        assertThat(body(response).path("result").path("tools")).isEmpty();
        verify(profiles, never()).getAllowedCapabilities(any(), any());
        verify(audit).auditServerToolsListRequested(eq(SESSION), eq(0), anyLong(), eq("7"), any());
    }

    @Test
    @DisplayName("a tool list on an agent's session shows only what its profiles allow, and the record counts what "
            + "was shown, not the catalogue")
    void listShowsTheAgentsOwnSet() throws Exception {
        UUID agent = UUID.randomUUID();
        when(profiles.resolveAgentId(SESSION)).thenReturn(agent);
        when(profiles.getAllowedCapabilities(agent, "TOOL")).thenReturn(Set.of("beta"));
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(call("POST", "tools/list", SESSION), response, answering(THREE_TOOLS));

        JsonNode tools = body(response).path("result").path("tools");
        assertThat(tools).hasSize(1);
        assertThat(tools.get(0).path("name").asText()).isEqualTo("beta");
        verify(audit).auditServerToolsListRequested(eq(SESSION), eq(1), anyLong(), eq("7"), any());
    }

    @Test
    @DisplayName("listing or pinging is use of the session, so a client working with it isn't closed as idle")
    void listingAndPingingCountAsUse() throws Exception {
        when(profiles.resolveAgentId(SESSION)).thenReturn(UUID.randomUUID());

        filter.doFilter(call("POST", "tools/list", SESSION), new MockHttpServletResponse(), answering(THREE_TOOLS));
        filter.doFilter(call("POST", "ping", SESSION), new MockHttpServletResponse(),
                answering("{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{}}"));

        verify(registry, times(2)).updateLastActivity(SESSION);
    }

    @Test
    @DisplayName("after the gateway ends a session, a request with its id is refused as ended, never reaches the "
            + "tool servers, and is recorded once (not on every retry)")
    void endedSessionIsRefused() throws Exception {
        new HttpSessionEndListener(filter).onSessionEnded(new McpSessionEndedEvent(SESSION));

        for (int attempt = 0; attempt < 2; attempt++) {
            MockHttpServletResponse response = new MockHttpServletResponse();
            MockFilterChain chain = answering(THREE_TOOLS);

            filter.doFilter(call("POST", "tools/list", SESSION), response, chain);

            assertThat(chain.getRequest()).as("nothing is passed on (attempt %s)", attempt).isNull();
            JsonNode body = body(response);
            assertThat(body.path("error").path("code").asInt()).isEqualTo(-32001);
            assertThat(body.path("error").path("message").asText()).isEqualTo(ENDED);
            assertThat(body.path("id").asInt()).isEqualTo(7);
            assertThat(body.path("result").isMissingNode()).as("no list at all").isTrue();
        }
        verify(audit, times(1)).auditServerRequestRejected(eq(SESSION), any(), any(), eq(ENDED));
        verify(audit, never()).auditServerToolsListRequested(anyString(), any(Integer.class), anyLong(), any(), any());
        verify(tokens).evictSession(SESSION);
        verify(audit, never()).evictSessionIdentity(SESSION);
        assertThat(filter.resolveTenant(SESSION)).isEqualTo("unknown");
    }

    @Test
    @DisplayName("a client's own disconnect still forgets everything about the session, its audit identity included")
    void clientDisconnectForgetsTheSession() throws Exception {
        filter.doFilter(call("DELETE", "", SESSION), new MockHttpServletResponse(), answering(""));

        verify(audit).auditServerSessionDisconnectedSync(eq(SESSION), any());
        verify(registry).disconnectSession(SESSION);
        verify(audit).evictSessionIdentity(SESSION);
        verify(tokens).evictSession(SESSION);
        MockFilterChain chain = answering(THREE_TOOLS);
        filter.doFilter(call("POST", "tools/list", SESSION), new MockHttpServletResponse(), chain);
        assertThat(chain.getRequest()).as("the id is over").isNull();
    }

    @Test
    @DisplayName("a list answered as an event stream, as the tool servers' side answers, is filtered the same way")
    void streamedListIsFiltered() throws Exception {
        UUID agent = UUID.randomUUID();
        when(profiles.resolveAgentId(SESSION)).thenReturn(agent);
        when(profiles.getAllowedCapabilities(agent, "TOOL")).thenReturn(Set.of("beta"));
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(call("POST", "tools/list", SESSION), response,
                answering(200, "text/event-stream", "id: 1\nevent: message\ndata: " + THREE_TOOLS + "\n\n"));

        String out = response.getContentAsString();
        assertThat(out).startsWith("id: 1\ndata:").doesNotContain("alpha").doesNotContain("gamma");
        JsonNode tools = json.readTree(out.substring(out.indexOf("data:") + 5).trim()).path("result").path("tools");
        assertThat(tools).hasSize(1);
        assertThat(tools.get(0).path("name").asText()).isEqualTo("beta");
        verify(audit).auditServerToolsListRequested(eq(SESSION), eq(1), anyLong(), eq("7"), any());
    }

    @Test
    @DisplayName("an error answer to a list carries no entries: it goes out as it was so the client can recover, and "
            + "the record says the list failed and why, instead of counting the catalogue")
    void errorAnswerIsPassedOnAndRecordedAsFailed() throws Exception {
        when(profiles.resolveAgentId(SESSION)).thenReturn(UUID.randomUUID());
        String error = "{\"jsonrpc\":\"2.0\",\"id\":7,\"error\":{\"code\":-32603,\"message\":\"Internal error\"}}";
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(call("POST", "tools/list", SESSION), response, answering(500, "application/json", error));

        assertThat(response.getContentAsString()).isEqualTo(error);
        verify(audit).auditServerListFailed(eq(SESSION), eq("tools/list"), anyLong(), eq("7"), any(),
                eq("The list request failed: code -32603: Internal error (HTTP 500)"));
        verify(audit, never()).auditServerToolsListRequested(anyString(), any(Integer.class), anyLong(), any(), any());
    }

    @Test
    @DisplayName("when the agent's profile can't be read, the list is refused with an error: the whole catalogue is "
            + "never passed on unchecked")
    void failureWhileCheckingRefusesTheList() throws Exception {
        UUID agent = UUID.randomUUID();
        when(profiles.resolveAgentId(SESSION)).thenReturn(agent);
        when(profiles.getAllowedCapabilities(agent, "TOOL")).thenThrow(new IllegalStateException("database away"));
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(call("POST", "tools/list", SESSION), response, answering(THREE_TOOLS));

        assertRefused(response);
        verify(audit).auditServerListFailed(eq(SESSION), eq("tools/list"), anyLong(), eq("7"), any(),
                eq("The gateway couldn't check the list against the agent's profile (IllegalStateException)"));
    }

    @Test
    @DisplayName("answers the gateway can't check are refused, never passed on: several answers at once, an answer "
            + "with no list, and one that can't be read")
    void uncheckableAnswersAreRefused() throws Exception {
        when(profiles.resolveAgentId(SESSION)).thenReturn(UUID.randomUUID());
        List<String> answers = List.of("[" + THREE_TOOLS + "]",
                "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{}}",
                "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"tools\":[{\"name\":\"alpha\"}");
        for (String answer : answers) {
            MockHttpServletResponse response = new MockHttpServletResponse();

            filter.doFilter(call("POST", "tools/list", SESSION), response, answering(answer));

            assertRefused(response);
        }
        verify(audit, times(3)).auditServerListFailed(eq(SESSION), eq("tools/list"), anyLong(), eq("7"), any(),
                any());
        verify(audit, never()).auditServerToolsListRequested(anyString(), any(Integer.class), anyLong(), any(), any());
    }

    @Test
    @DisplayName("a list on a session the MCP server no longer has (HTTP 404) is refused, and the record says the "
            + "session had already ended")
    void listOnASessionTheServerDroppedSaysSo() throws Exception {
        when(profiles.resolveAgentId(SESSION)).thenReturn(UUID.randomUUID());
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(call("POST", "tools/list", SESSION), response,
                answering(404, "application/json", "{\"message\":\"Session not found\"}"));

        assertRefused(response);
        assertThat(response.getStatus()).as("the client sees the 404 and opens a new session").isEqualTo(404);
        verify(audit).auditServerListFailed(eq(SESSION), eq("tools/list"), anyLong(), eq("7"), any(),
                eq("The session had already ended (HTTP 404), so the client opens a new one"));
    }

    private void assertRefused(MockHttpServletResponse response) throws Exception {
        String out = response.getContentAsString();
        assertThat(out).doesNotContain("alpha").doesNotContain("beta").doesNotContain("gamma");
        JsonNode body = json.readTree(out);
        assertThat(body.path("error").path("code").asInt()).isEqualTo(-32603);
        assertThat(body.path("error").path("message").asText()).isEqualTo(HttpMcpAuditFilter.LIST_REFUSED_MESSAGE);
        assertThat(body.path("id").asInt()).isEqualTo(7);
        assertThat(body.path("result").isMissingNode()).as("no list at all").isTrue();
    }

    @Test
    @DisplayName("a reconnect ends only the session it replaces, the same person's with that agent: another person's "
            + "session with the same agent stays open")
    void reconnectEndsOnlyTheReplacedSession() throws Exception {
        sessionOpened("s-person-a");
        sessionOpened("s-person-b-old");
        @SuppressWarnings("unchecked")
        Map<String, String> agentNames = (Map<String, String>) ReflectionTestUtils.getField(filter, "sessionAgentNames");
        agentNames.put("s-person-a", "agent-console");
        agentNames.put("s-person-b-old", "agent-console");
        GatewayAgentEntity agent = mock(GatewayAgentEntity.class);
        when(agent.getId()).thenReturn(UUID.randomUUID());
        when(registry.discoverAgent(any(), any(), any(), any(), any(), any(), any())).thenReturn(agent);
        GatewayHumanUserEntity personB = mock(GatewayHumanUserEntity.class);
        when(personB.getId()).thenReturn(UUID.randomUUID());
        when(registry.discoverHumanUser(any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), any())).thenReturn(personB);
        when(registry.disconnectExistingSessionsForIdentity(any(), any(), any(), any(), eq("s-person-b-new")))
                .thenReturn(List.of("s-person-b-old"));

        MockHttpServletRequest reconnect = new MockHttpServletRequest("POST", "/mcp");
        reconnect.setContentType("application/json");
        reconnect.setContent(("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":{"
                + "\"protocolVersion\":\"2025-03-26\",\"capabilities\":{},"
                + "\"clientInfo\":{\"name\":\"agent-console\",\"version\":\"1.0.0\"}}}")
                .getBytes(StandardCharsets.UTF_8));
        reconnect.setAttribute(GatewayOAuth2Filter.ATTR_ISSUER, KC);
        reconnect.setAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS, Map.of("iss", KC));
        reconnect.setAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID, "agent-console");
        reconnect.setAttribute(GatewayOAuth2Filter.ATTR_SUBJECT, "person-b");
        reconnect.setAttribute(GatewayOAuth2Filter.ATTR_TOKEN_TYPE, GatewayOAuth2Filter.TOKEN_TYPE_HUMAN);
        filter.doFilter(reconnect, new MockHttpServletResponse(), new MockFilterChain(new HttpServlet() {
            @Override
            protected void service(HttpServletRequest req, HttpServletResponse res) throws IOException {
                res.setHeader("Mcp-Session-Id", "s-person-b-new");
                res.setContentType("application/json");
                res.getWriter().write("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}");
            }
        }));

        MockFilterChain toReplaced = answering(THREE_TOOLS);
        filter.doFilter(call("POST", "tools/list", "s-person-b-old"), new MockHttpServletResponse(), toReplaced);
        assertThat(toReplaced.getRequest()).as("the replaced session is over").isNull();
        MockFilterChain toOtherPerson = answering(THREE_TOOLS);
        filter.doFilter(call("POST", "tools/list", "s-person-a"), new MockHttpServletResponse(), toOtherPerson);
        assertThat(toOtherPerson.getRequest()).as("another person's session with the same agent stays open")
                .isNotNull();
        MockFilterChain toNew = answering(THREE_TOOLS);
        filter.doFilter(call("POST", "tools/list", "s-person-b-new"), new MockHttpServletResponse(), toNew);
        assertThat(toNew.getRequest()).as("the reconnecting person's new session works").isNotNull();
    }
}
