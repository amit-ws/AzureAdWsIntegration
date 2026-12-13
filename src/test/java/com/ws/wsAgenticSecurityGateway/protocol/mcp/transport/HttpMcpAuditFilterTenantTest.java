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
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.test.util.ReflectionTestUtils;

import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.Set;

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
 * The session door (/mcp) applies the one tenant rule before anything is passed on (M0b, step 4): a tenant header
 * that disagrees with the sign-in, a sign-in no tenant is linked to, and a session opened under another tenant are
 * each refused in plain words, with a record, and the request never reaches the tool servers.
 */
class HttpMcpAuditFilterTenantTest {

    private static final String KC = "http://localhost:8180/realms/ws-gateway";
    private static final String OTHER_KC = "https://login.example.com/realms/tenant-b";

    private final ObjectMapper json = new ObjectMapper();
    private final AuthConfigService authConfig = mock(AuthConfigService.class);
    private final IssuerTenants issuerTenants = mock(IssuerTenants.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private HttpMcpAuditFilter filter;

    @BeforeEach
    void setUp() {
        when(authConfig.getEffectiveMode()).thenReturn("oauth2");
        when(issuerTenants.lookup(any())).thenReturn(new IssuerTenants.Lookup(null, IssuerTenants.Outcome.NONE));
        when(issuerTenants.lookup(KC)).thenReturn(new IssuerTenants.Lookup("amitdev.local", IssuerTenants.Outcome.ONE));
        when(issuerTenants.lookup(OTHER_KC)).thenReturn(new IssuerTenants.Lookup("tenant.b", IssuerTenants.Outcome.ONE));
        TenantResolver tenants = new TenantResolver(authConfig, issuerTenants, mock(StsJwtDecoder.class));
        filter = new HttpMcpAuditFilter(mock(AgentRegistryService.class), mock(AgentCapabilityFilterService.class),
                audit, json, mock(TokenClassificationService.class),
                mock(StsRevocationService.class), tenants, mock(AgentAssertionVerifier.class), ClientAddress.loopbackOnly());
    }

    private static MockHttpServletRequest call(String method, String issuer, String tenantHeader, String session) {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/mcp");
        request.setContentType("application/json");
        request.setContent(("{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"" + method + "\",\"params\":{}}")
                .getBytes(StandardCharsets.UTF_8));
        if (issuer != null) {
            request.setAttribute(GatewayOAuth2Filter.ATTR_ISSUER, issuer);
            request.setAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS, Map.of("iss", issuer));
            request.setAttribute(GatewayOAuth2Filter.ATTR_SUBJECT, "person-1");
            request.setAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID, "news");
        }
        if (tenantHeader != null) {
            request.addHeader("X-WS-Tenant", tenantHeader);
        }
        if (session != null) {
            request.addHeader("Mcp-Session-Id", session);
        }
        return request;
    }

    private JsonNode refused(MockHttpServletResponse response, MockFilterChain chain, GatewayErrorCode code)
            throws Exception {
        assertThat(chain.getRequest()).as("nothing is passed on").isNull();
        JsonNode body = json.readTree(response.getContentAsString());
        assertThat(body.path("error").path("code").asInt()).isEqualTo(code.getCode());
        assertThat(body.path("error").path("message").asText()).isEqualTo(code.getMessage());
        assertThat(body.path("id").asInt()).isEqualTo(7);
        return body;
    }

    /**
     * The record of a refusal as its sender's (M1 review): under the tenant the sign-in belongs to, naming that sign-in
     * and no session's agent. Returns who it names.
     */
    private GatewayAuditService.AuditIdentityContext recordedAsTheSenders(String session, String method,
                                                                           GatewayErrorCode code) {
        ArgumentCaptor<GatewayAuditService.AuditIdentityContext> sender =
                ArgumentCaptor.forClass(GatewayAuditService.AuditIdentityContext.class);
        verify(audit).auditSignInRefused(session == null ? isNull() : eq(session), eq("7"), isNull(), eq(method),
                eq("HTTP"), eq(code), anyString(), sender.capture());
        assertThat(sender.getValue().authIdentity()).as("names the sign-in that sent it").isEqualTo("person-1");
        assertThat(sender.getValue().agentClientId()).isEqualTo("news");
        assertThat(sender.getValue().sourceIp()).isEqualTo("127.0.0.1");
        return sender.getValue();
    }

    @SuppressWarnings("unchecked")
    private void sessionOpenedUnder(String session, String tenant) {
        ((Set<String>) ReflectionTestUtils.getField(filter, "knownSessionIds")).add(session);
        ((Map<String, String>) ReflectionTestUtils.getField(filter, "sessionToTenant")).put(session, tenant);
    }

    @Test
    @DisplayName("a forged tenant header on the very first call is refused (-33017), recorded under the sign-in's "
            + "own tenant naming the sign-in, and never reaches the tool servers")
    void forgedHeaderAtTheFirstCall() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(call("initialize", KC, "tenant.b", null), response, chain);

        refused(response, chain, GatewayErrorCode.TENANT_MISMATCH);
        assertThat(recordedAsTheSenders(null, "initialize", GatewayErrorCode.TENANT_MISMATCH).wsTenantName())
                .isEqualTo("amitdev.local");
        verify(audit, never()).auditTenantRefused(any(), any(), any(), any(), any(), any(), any(), any(), any());
        assertThat(filter.resolveTenant("anything")).as("no session was opened").isEqualTo("unknown");
    }

    @Test
    @DisplayName("a sign-in whose issuer no tenant is linked to is refused (-33018), never served as \"default\"")
    void issuerLinkedToNoTenant() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(call("tools/call", "https://unlinked.example.com/realms/x", null, null), response, chain);

        refused(response, chain, GatewayErrorCode.TENANT_UNKNOWN);
        assertThat(recordedAsTheSenders(null, "tools/call", GatewayErrorCode.TENANT_UNKNOWN).wsTenantName())
                .as("a tenant no one can tell: the records' own fallback").isNull();
    }

    @Test
    @DisplayName("a session opened under one tenant, used with another tenant's sign-in, is refused (-33017): recorded "
            + "under the sender's tenant naming the sender, and under the session's tenant naming no one")
    void sessionOfAnotherTenant() throws Exception {
        sessionOpenedUnder("s-1", "amitdev.local");
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(call("tools/call", OTHER_KC, null, "s-1"), response, chain);

        refused(response, chain, GatewayErrorCode.TENANT_MISMATCH);
        verify(audit).auditTenantRefused(eq("s-1"), eq("7"), any(), eq("tools/call"), eq("HTTP"),
                eq(GatewayErrorCode.TENANT_MISMATCH), anyString(), eq("amitdev.local"), eq("127.0.0.1"));
        verify(audit, never()).auditTenantRefused(any(), any(), any(), any(), any(), any(), any(), eq("tenant.b"),
                any());
        assertThat(recordedAsTheSenders("s-1", "tools/call", GatewayErrorCode.TENANT_MISMATCH).wsTenantName())
                .isEqualTo("tenant.b");
    }

    @Test
    @DisplayName("on a session of the sign-in's own tenant, a header naming another tenant is refused (-33017) and "
            + "recorded under the sign-in's own tenant, naming the session's agent, and never as another tenant's "
            + "use of the session")
    @SuppressWarnings("unchecked")
    void forgedHeaderOnTheSendersOwnSession() throws Exception {
        sessionOpenedUnder("s-1", "amitdev.local");
        ((Map<String, String>) ReflectionTestUtils.getField(filter, "sessionAgentNames")).put("s-1", "market-data");
        MockHttpServletResponse response = new MockHttpServletResponse();
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(call("tools/call", KC, "tenant.b", "s-1"), response, chain);

        refused(response, chain, GatewayErrorCode.TENANT_MISMATCH);
        ArgumentCaptor<GatewayAuditService.AuditIdentityContext> sender =
                ArgumentCaptor.forClass(GatewayAuditService.AuditIdentityContext.class);
        verify(audit).auditSignInRefused(eq("s-1"), eq("7"), eq("market-data"), eq("tools/call"), eq("HTTP"),
                eq(GatewayErrorCode.TENANT_MISMATCH), anyString(), sender.capture());
        assertThat(sender.getValue().wsTenantName()).isEqualTo("amitdev.local");
        assertThat(sender.getValue().authIdentity()).isEqualTo("person-1");
        verify(audit, never()).auditTenantRefused(any(), any(), any(), any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("the sign-in's own tenant, with or without a matching header, is passed on with the tenant decided")
    void matchingSignInPassesOn() throws Exception {
        for (String header : new String[] {null, "amitdev.local"}) {
            MockHttpServletRequest request = call("ping", KC, header, null);
            MockFilterChain chain = new MockFilterChain();

            filter.doFilter(request, new MockHttpServletResponse(), chain);

            assertThat(chain.getRequest()).as("passed on (header %s)", header).isNotNull();
            assertThat(request.getAttribute(TenantResolver.ATTR_TENANT)).isEqualTo("amitdev.local");
        }
        verify(audit, never()).auditTenantRefused(any(), any(), any(), any(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("with sign-in off, the header (else \"default\") decides and the call is passed on, as before")
    void signInOff() throws Exception {
        when(authConfig.getEffectiveMode()).thenReturn("none");
        MockHttpServletRequest request = call("ping", null, "acme", null);
        MockFilterChain chain = new MockFilterChain();

        filter.doFilter(request, new MockHttpServletResponse(), chain);

        assertThat(chain.getRequest()).isNotNull();
        assertThat(request.getAttribute(TenantResolver.ATTR_TENANT)).isEqualTo("acme");
        verify(audit, never()).auditTenantRefused(any(), any(), any(), any(), any(), any(), any(), any(), any());
    }
}
