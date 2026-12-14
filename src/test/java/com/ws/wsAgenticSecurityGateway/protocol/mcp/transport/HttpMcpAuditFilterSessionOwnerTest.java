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
import io.modelcontextprotocol.spec.McpError;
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
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * A session belongs to the sign-in that opened it, for everything sent on it (M1 re-review): its requests, its
 * notifications, its event stream and its ending. Found by the re-review: a notification named "initialize" (or an
 * initialize the library turned down) skipped the session's identity check and relabelled the session in the
 * gateway's records with the sender's agent; and anyone signed in who knew a session's id could end it, recorded as
 * its owner's own disconnect, or open its event stream.
 */
class HttpMcpAuditFilterSessionOwnerTest {

    private static final String KC = "http://localhost:8180/realms/ws-gateway";
    private static final String OTHER_KC = "https://login.example.com/realms/tenant-b";
    private static final String SESSION = "s-alice";
    private static final String OWNER = "alice-sub";

    private final ObjectMapper json = new ObjectMapper();
    private final AuthConfigService authConfig = mock(AuthConfigService.class);
    private final IssuerTenants issuerTenants = mock(IssuerTenants.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final AgentRegistryService registry = mock(AgentRegistryService.class);
    private final AtomicInteger served = new AtomicInteger();
    private HttpMcpAuditFilter filter;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        when(authConfig.getEffectiveMode()).thenReturn("oauth2");
        when(issuerTenants.lookup(any())).thenReturn(new IssuerTenants.Lookup(null, IssuerTenants.Outcome.NONE));
        when(issuerTenants.lookup(KC)).thenReturn(new IssuerTenants.Lookup("amitdev.local", IssuerTenants.Outcome.ONE));
        when(issuerTenants.lookup(OTHER_KC))
                .thenReturn(new IssuerTenants.Lookup("tenant.b", IssuerTenants.Outcome.ONE));
        TenantResolver tenants = new TenantResolver(authConfig, issuerTenants, mock(StsJwtDecoder.class));
        filter = new HttpMcpAuditFilter(registry, mock(AgentCapabilityFilterService.class), audit, json,
                mock(TokenClassificationService.class), mock(StsRevocationService.class), tenants,
                mock(AgentAssertionVerifier.class), ClientAddress.loopbackOnly());
        DoorSessions.opened(filter, SESSION, "amitdev.local", KC, OWNER, "market-data", "market-data");
    }

    @SuppressWarnings("unchecked")
    private Map<String, String> agentNames() {
        return (Map<String, String>) ReflectionTestUtils.getField(filter, "sessionAgentNames");
    }

    @SuppressWarnings("unchecked")
    private boolean known(String session) {
        return ((Set<String>) ReflectionTestUtils.getField(filter, "knownSessionIds")).contains(session);
    }

    /** A request on the session, signed in at {@code issuer} as {@code subject}, the agent {@code clientId}. */
    private static MockHttpServletRequest on(String httpMethod, String body, String issuer, String subject,
                                             String clientId) {
        MockHttpServletRequest request = new MockHttpServletRequest(httpMethod, "/mcp");
        if (body != null) {
            request.setContentType("application/json");
            request.setContent(body.getBytes(StandardCharsets.UTF_8));
        }
        request.setAttribute(GatewayOAuth2Filter.ATTR_ISSUER, issuer);
        request.setAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS, Map.of("iss", issuer));
        request.setAttribute(GatewayOAuth2Filter.ATTR_SUBJECT, subject);
        request.setAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID, clientId);
        request.addHeader("Mcp-Session-Id", SESSION);
        return request;
    }

    /** The library: counts what it's handed, and answers with the given status (and no body for 202). */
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

    /** The library turning a message down as it does (its error object, stack trace and all), opening no session. */
    private MockFilterChain libraryRefusing(int status, String message) {
        return new MockFilterChain(new HttpServlet() {
            @Override
            protected void service(HttpServletRequest req, HttpServletResponse res) throws IOException {
                served.incrementAndGet();
                res.setContentType("application/json");
                res.setStatus(status);
                res.getWriter().write(json.writeValueAsString(new McpError(message)));
            }
        });
    }

    private JsonNode body(MockHttpServletResponse response) throws Exception {
        return json.readTree(response.getContentAsString());
    }

    private void assertRefusedAsAnotherSignIn(MockHttpServletResponse response, int status) throws Exception {
        assertThat(response.getStatus()).isEqualTo(status);
        assertThat(body(response).path("error").path("code").asInt()).isEqualTo(-32001);
        assertThat(body(response).path("error").path("message").asText())
                .isEqualTo(HttpMcpAuditFilter.OTHER_SIGN_IN);
        verify(audit).auditSessionIdentityMismatch(eq(SESSION), eq("market-data"), eq("amitdev.local"), eq(KC),
                eq(OWNER), eq("market-data"), eq(KC), eq("mallory-sub"), eq("news"), any(), any(), any(), any(), any(), any(), any());
        assertThat(served.get()).as("nothing reaches the library").isZero();
        assertThat(agentNames().get(SESSION)).as("the session's agent in the records").isEqualTo("market-data");
    }

    @Test
    @DisplayName("a notification named initialize from another sign-in is refused like any other message on the "
            + "session, with its record and an error status (a notice, so 403: Step 49), and the session keeps its "
            + "agent")
    void aNotificationNamedInitializeIsCheckedLikeAnyMessage() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(on("POST", "{\"jsonrpc\":\"2.0\",\"method\":\"initialize\",\"params\":{}}", KC, "mallory-sub",
                "news"), response, library(202));

        assertRefusedAsAnotherSignIn(response, 403);
    }

    @Test
    @DisplayName("an initialize the library turns down opens no session, so nothing changes at the door: the session "
            + "named in its header keeps its agent and nothing is registered")
    void anInitializeThatOpensNoSessionChangesNothing() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(on("POST", "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"initialize\",\"params\":"
                        + "{\"clientInfo\":5}}", KC, "mallory-sub", "news"), response,
                libraryRefusing(400, "Invalid message format: clientInfo"));

        assertThat(served.get()).isEqualTo(1);
        assertThat(agentNames().get(SESSION)).isEqualTo("market-data");
        verify(registry, never()).discoverAgent(any(), any(), any(), any(), any(), any(), any());
        verify(registry, never()).registerSession(any(), any(), any(), any(), any(), any(), any(), any(), any());
        assertThat(response.getStatus()).isEqualTo(400);
        assertThat(response.getContentAsString()).doesNotContain("stackTrace");
        assertThat(body(response).path("id").asInt()).isEqualTo(9);
    }

    @Test
    @DisplayName("an initialize the library accepts opens the new session it names, never the one in the request's "
            + "header")
    void anInitializeRegistersTheSessionTheLibraryOpened() throws Exception {
        GatewayAgentEntity agent = mock(GatewayAgentEntity.class);
        when(agent.getId()).thenReturn(UUID.randomUUID());
        when(registry.discoverAgent(any(), any(), any(), any(), any(), any(), any())).thenReturn(agent);

        filter.doFilter(on("POST", "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\",\"params\":"
                        + "{\"protocolVersion\":\"2025-03-26\",\"capabilities\":{},\"clientInfo\":{\"name\":\"news\","
                        + "\"version\":\"1.0.0\"}}}", KC, "mallory-sub", "news"), new MockHttpServletResponse(),
                new MockFilterChain(new HttpServlet() {
                    @Override
                    protected void service(HttpServletRequest req, HttpServletResponse res) throws IOException {
                        res.setHeader("Mcp-Session-Id", "s-new");
                        res.setContentType("application/json");
                        res.getWriter().write("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}");
                    }
                }));

        assertThat(agentNames().get("s-new")).isEqualTo("news");
        assertThat(agentNames().get(SESSION)).isEqualTo("market-data");
        assertThat(known("s-new")).isTrue();
        verify(registry).registerSession(any(), eq("s-new"), any(), any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("an opening answered with a session the gateway already registered changes nothing about that session")
    @SuppressWarnings("unchecked")
    void anOpeningNeverRelabelsARegisteredSession() throws Exception {
        MockHttpServletRequest opening = on("POST", "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\","
                + "\"params\":{\"protocolVersion\":\"2025-03-26\",\"capabilities\":{},\"clientInfo\":"
                + "{\"name\":\"news\",\"version\":\"1.0.0\"}}}", OTHER_KC, "mallory-sub", "news");
        opening.removeHeader("Mcp-Session-Id");

        filter.doFilter(opening, new MockHttpServletResponse(), new MockFilterChain(new HttpServlet() {
            @Override
            protected void service(HttpServletRequest req, HttpServletResponse res) throws IOException {
                res.setHeader("Mcp-Session-Id", SESSION); // an id the gateway already registered
                res.setContentType("application/json");
                res.getWriter().write("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}");
            }
        }));

        assertThat(agentNames().get(SESSION)).isEqualTo("market-data");
        assertThat(((Map<String, String>) ReflectionTestUtils.getField(filter, "sessionToTenant")).get(SESSION))
                .isEqualTo("amitdev.local");
        assertThat(DoorSessions.owners(filter).get(SESSION))
                .isEqualTo(new HttpMcpAuditFilter.SessionOwner(KC, OWNER, "market-data"));
        verify(registry, never()).registerSession(any(), any(), any(), any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("another sign-in's request on the session is refused in plain words, with its record")
    void anotherSignInsRequestIsRefused() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(on("POST", "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\"}", KC, "mallory-sub", "news"),
                response, library(200));

        assertRefusedAsAnotherSignIn(response, 200);
        assertThat(body(response).path("id").asInt()).isEqualTo(7);
    }

    @Test
    @DisplayName("another sign-in can't end the session: refused (HTTP 403) with its record, and the session stays "
            + "open")
    void anotherSignInCantEndTheSession() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(on("DELETE", null, KC, "mallory-sub", "news"), response, library(200));

        assertRefusedAsAnotherSignIn(response, 403);
        verify(registry, never()).disconnectSession(anyString());
        verify(audit, never()).auditServerSessionDisconnectedSync(any(), any());
        assertThat(known(SESSION)).isTrue();
    }

    @Test
    @DisplayName("a sign-in from another tenant can't end the session: refused (HTTP 403) with its record")
    void anotherTenantCantEndTheSession() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(on("DELETE", null, OTHER_KC, "bob-sub", "news"), response, library(200));

        assertThat(response.getStatus()).isEqualTo(403);
        assertThat(body(response).path("error").path("code").asInt())
                .isEqualTo(GatewayErrorCode.TENANT_MISMATCH.getCode());
        verify(audit).auditTenantRefused(eq(SESSION), isNull(), eq("market-data"), eq("DELETE"), eq("HTTP"),
                eq(GatewayErrorCode.TENANT_MISMATCH), anyString(), eq("amitdev.local"), eq("127.0.0.1"));
        assertThat(served.get()).isZero();
        verify(registry, never()).disconnectSession(anyString());
        assertThat(known(SESSION)).isTrue();
    }

    @Test
    @DisplayName("the sign-in that opened the session ends it, as before")
    void theOwnerEndsTheSession() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(on("DELETE", null, KC, OWNER, "market-data"), response, library(200));

        assertThat(served.get()).isEqualTo(1);
        assertThat(response.getStatus()).isEqualTo(200);
        verify(audit).auditServerSessionDisconnectedSync(SESSION, "market-data");
        verify(registry).disconnectSession(SESSION);
        assertThat(known(SESSION)).isFalse();
    }

    @Test
    @DisplayName("another sign-in can't open the session's event stream (HTTP 403, with its record); its owner can")
    void onlyTheOwnerOpensTheEventStream() throws Exception {
        MockHttpServletResponse refused = new MockHttpServletResponse();
        filter.doFilter(on("GET", null, KC, "mallory-sub", "news"), refused, library(200));
        assertRefusedAsAnotherSignIn(refused, 403);

        MockHttpServletResponse otherTenant = new MockHttpServletResponse();
        filter.doFilter(on("GET", null, OTHER_KC, "bob-sub", "news"), otherTenant, library(200));
        assertThat(otherTenant.getStatus()).isEqualTo(403);
        assertThat(served.get()).isZero();

        MockHttpServletResponse owner = new MockHttpServletResponse();
        filter.doFilter(on("GET", null, KC, OWNER, "market-data"), owner, library(200));
        assertThat(served.get()).isEqualTo(1);
        assertThat(owner.getStatus()).isEqualTo(200);
    }

    @Test
    @DisplayName("with sign-in off, a session's stream and ending work as before: no sign-in binds a session")
    void signInOff_asBefore() throws Exception {
        when(authConfig.getEffectiveMode()).thenReturn("none");
        MockHttpServletRequest end = new MockHttpServletRequest("DELETE", "/mcp");
        end.addHeader("Mcp-Session-Id", SESSION);

        filter.doFilter(end, new MockHttpServletResponse(), library(200));

        assertThat(served.get()).isEqualTo(1);
        verify(registry).disconnectSession(SESSION);
    }
}
