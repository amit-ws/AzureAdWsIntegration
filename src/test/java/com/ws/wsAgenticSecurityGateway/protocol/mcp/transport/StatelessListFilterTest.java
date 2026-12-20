package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.authConfig.service.AuthConfigService;
import com.ws.wsAgenticSecurityGateway.intent.service.DoorChecks;
import com.ws.wsAgenticSecurityGateway.security.AgentAssertionVerifier;
import com.ws.wsAgenticSecurityGateway.security.GatewayOAuth2Filter;
import com.ws.wsAgenticSecurityGateway.security.IssuerTenants;
import com.ws.wsAgenticSecurityGateway.security.StsJwtDecoder;
import com.ws.wsAgenticSecurityGateway.security.TenantResolver;
import com.ws.wsAgenticSecurityGateway.sts.service.StsRevocationService;
import io.modelcontextprotocol.spec.McpError;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.ArgumentMatchers.startsWith;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * The stateless door's lists show an agent only its own entries, as the session door's do (engine plan M1, item 10).
 * Found by the M0b live run: every caller of this door was shown the whole catalogue (its calls were always checked).
 * A list meets the rules a call on this door meets, with the door's error and record, and shows nothing when the
 * sign-in can't be tied to an approved agent.
 */
class StatelessListFilterTest {

    private static final String KC = "http://localhost:8180/realms/ws-gateway";
    private static final String TENANT = "amitdev.local";
    private static final String AGENT = "market-data";
    private static final String THREE_TOOLS = "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"tools\":["
            + "{\"name\":\"alpha\"},{\"name\":\"beta\"},{\"name\":\"gamma\"}]}}";

    private final ObjectMapper json = new ObjectMapper();
    private final AuthConfigService authConfig = mock(AuthConfigService.class);
    private final IssuerTenants issuerTenants = mock(IssuerTenants.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final AgentRegistryService registry = mock(AgentRegistryService.class);
    private final AgentCapabilityFilterService profiles = mock(AgentCapabilityFilterService.class);
    private final StsRevocationService revocations = mock(StsRevocationService.class);
    private final AgentAssertionVerifier verifier = mock(AgentAssertionVerifier.class);
    private final UUID agentId = UUID.randomUUID();
    private final AtomicInteger served = new AtomicInteger();
    private DoorChecks doorChecks;
    private StatelessListFilter filter;

    @BeforeEach
    void setUp() {
        when(authConfig.getEffectiveMode()).thenReturn("oauth2");
        when(issuerTenants.lookup(any())).thenReturn(new IssuerTenants.Lookup(null, IssuerTenants.Outcome.NONE));
        when(issuerTenants.lookup(KC)).thenReturn(new IssuerTenants.Lookup(TENANT, IssuerTenants.Outcome.ONE));
        TenantResolver tenants = new TenantResolver(authConfig, issuerTenants, mock(StsJwtDecoder.class));
        when(registry.listStanding(anyString(), anyString())).thenReturn(
                AgentRegistryService.ListStanding.nothing("No agent is known by this client id in the tenant"));
        when(registry.listStanding(AGENT, TENANT)).thenReturn(AgentRegistryService.ListStanding.usable(agentId));
        when(profiles.getAllowedCapabilities(agentId, "TOOL")).thenReturn(Set.of("beta"));
        when(profiles.getAllowedCapabilities(agentId, "PROMPT")).thenReturn(Set.of("p2"));
        when(profiles.getAllowedCapabilities(agentId, "RESOURCE")).thenReturn(Set.of("r1"));
        when(verifier.verifyHeaderValue("market-data-credential"))
                .thenReturn(new AgentAssertionVerifier.VerifiedAgent(AGENT, List.of(), List.of()));
        doorChecks = new DoorChecks(verifier, registry, audit, null);
        filter = new StatelessListFilter(new ListReplies(json, profiles, ListReplies.NOT_THIS_DOORS_ADDRESS), json,
                registry, audit, tenants, revocations, () -> doorChecks);
        MDC.remove("wsTenant");
    }

    /** A request on the stateless door, signed in at the company's sign-in as {@code clientId}. */
    private static MockHttpServletRequest call(String method, String clientId, Map<String, Object> extraClaims) {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", "/stateless/mcp");
        request.setContentType("application/json");
        request.setContent(("{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"" + method + "\",\"params\":{}}")
                .getBytes(StandardCharsets.UTF_8));
        Map<String, Object> claims = new HashMap<>(extraClaims);
        claims.put("iss", KC);
        request.setAttribute(GatewayOAuth2Filter.ATTR_ISSUER, KC);
        request.setAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS, claims);
        if (clientId != null) {
            request.setAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID, clientId);
        }
        return request;
    }

    private static MockHttpServletRequest list(String clientId) {
        return call("tools/list", clientId, Map.of());
    }

    /** The door's library: answers every request passed on with the given body, and counts them. */
    private MockFilterChain answering(String body) {
        return new MockFilterChain(new HttpServlet() {
            @Override
            protected void service(HttpServletRequest req, HttpServletResponse res) throws IOException {
                served.incrementAndGet();
                res.setContentType("application/json");
                res.getWriter().write(body);
            }
        });
    }

    private List<String> names(MockHttpServletResponse response, String field) throws Exception {
        JsonNode items = json.readTree(response.getContentAsString()).path("result").path(field);
        return items.findValuesAsText("name");
    }

    /** An empty list in a normal answer to the request (never an error, nor no answer), and a record saying why. */
    private void assertShownNothing(MockHttpServletResponse response, String why) throws Exception {
        JsonNode body = json.readTree(response.getContentAsString());
        assertThat(body.path("result").path("tools").isArray()).as("a list").isTrue();
        assertThat(body.path("result").path("tools")).as("an empty one").isEmpty();
        assertThat(body.has("error")).as("not an error").isFalse();
        assertThat(body.path("id").asInt()).isEqualTo(7);
        verify(audit).auditServerListFailed(startsWith("stateless-"), eq("tools/list"), anyLong(), eq("7"), any(),
                argThat(reason -> reason.contains(why)));
    }

    /** The door's error, as a call (and the session door) would get it; the library never answered. */
    private void assertRefused(MockHttpServletResponse response, GatewayErrorCode code, String message)
            throws Exception {
        JsonNode body = json.readTree(response.getContentAsString());
        assertThat(body.path("error").path("code").asInt()).isEqualTo(code.getCode());
        assertThat(body.path("error").path("message").asText()).isEqualTo(message);
        assertThat(body.path("id").asInt()).isEqualTo(7);
        assertThat(served.get()).isZero();
        verify(audit, never()).auditServerToolsListRequested(any(), anyInt(), anyLong(), any(), any());
        verify(audit, never()).auditServerListFailed(any(), any(), anyLong(), any(), any(), any());
    }

    @Test
    @DisplayName("an agent listing tools is shown only its own, recorded with the count shown under its tenant, and "
            + "nothing is created")
    void toolListShowsOnlyTheAgentsOwnTools() throws Exception {
        AtomicReference<String> recordedUnder = new AtomicReference<>();
        doAnswer(inv -> {
            recordedUnder.set(MDC.get("wsTenant"));
            return null;
        }).when(audit).auditServerToolsListRequested(any(), anyInt(), anyLong(), any(), any());
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(list(AGENT), response, answering(THREE_TOOLS));

        assertThat(names(response, "tools")).containsExactly("beta");
        verify(audit).auditServerToolsListRequested(startsWith("stateless-"), eq(1), anyLong(), eq("7"), eq(AGENT));
        assertThat(recordedUnder.get()).isEqualTo(TENANT);
        assertThat(MDC.get("wsTenant")).isNull();
        verify(registry, never()).discoverAgent(any(), any(), any(), any(), any(), any(), any());
        verify(registry, never()).discoverAgent(any(), any(), any(), any());
    }

    @Test
    @DisplayName("a list split over lines, which the door's library joins back into a list, is still filtered: the "
            + "door checks each request exactly as the library will read it")
    void listSplitOverLinesIsStillFiltered() throws Exception {
        for (String split : McpLibraryStandIn.SPLIT_LISTS) {
            MockHttpServletRequest request = list(AGENT);
            request.setContent(split.getBytes(StandardCharsets.UTF_8));
            MockHttpServletResponse response = new MockHttpServletResponse();

            filter.doFilter(request, response,
                    McpLibraryStandIn.answeringToolLists(json, List.of("alpha", "beta", "gamma"), served));

            assertThat(names(response, "tools")).as(split).containsExactly("beta");
        }
        assertThat(served.get()).isEqualTo(McpLibraryStandIn.SPLIT_LISTS.size());
        verify(audit, times(McpLibraryStandIn.SPLIT_LISTS.size())).auditServerToolsListRequested(
                startsWith("stateless-"), eq(1), anyLong(), eq("7"), eq(AGENT));
    }

    @Test
    @DisplayName("a list with a field name too long to read as bytes but not as text, as the library reads it, is "
            + "still filtered (found by the M1 review: it passed unread and showed the whole catalogue)")
    void listWithAVeryLongNameIsStillFiltered() throws Exception {
        MockHttpServletRequest request = list(AGENT);
        request.setContent(McpLibraryStandIn.LONG_NAME_LIST.getBytes(StandardCharsets.UTF_8));
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response,
                McpLibraryStandIn.answeringToolLists(json, List.of("alpha", "beta", "gamma"), served));

        assertThat(names(response, "tools")).containsExactly("beta");
        verify(audit).auditServerToolsListRequested(startsWith("stateless-"), eq(1), anyLong(), eq("7"), eq(AGENT));
    }

    @Test
    @DisplayName("a request the library couldn't read either is refused here and never reaches it, so nothing the "
            + "door hasn't checked does: no record, since nothing was asked")
    void unreadableRequestIsRefusedHere() throws Exception {
        List<String> bodies = List.of("", "{", "[{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/list\"}]",
                "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/list\",\"params\":{\"" + "e".repeat(50_001)
                        + "\":0}}");
        for (String unreadable : bodies) {
            MockHttpServletRequest request = list(AGENT);
            request.setContent(unreadable.getBytes(StandardCharsets.UTF_8));
            MockHttpServletResponse response = new MockHttpServletResponse();

            filter.doFilter(request, response,
                    McpLibraryStandIn.answeringToolLists(json, List.of("alpha", "beta", "gamma"), served));

            String shown = unreadable.length() > 60 ? unreadable.substring(0, 60) : unreadable;
            assertThat(response.getStatus()).as(shown).isEqualTo(400);
            JsonNode body = json.readTree(response.getContentAsString());
            assertThat(body.path("error").path("code").asInt()).as(shown)
                    .isEqualTo(GatewayErrorCode.PARSE_ERROR.getCode());
            assertThat(body.path("error").path("message").asText()).isEqualTo(HttpMcpAuditFilter.UNREADABLE);
            assertThat(body.path("id").isNull()).isTrue();
        }
        assertThat(served.get()).isZero();
        verifyNoInteractions(audit, profiles, revocations);
        verify(registry, never()).listStanding(anyString(), anyString());
    }

    @Test
    @DisplayName("prompts, resources and resource templates are filtered the same way")
    void everyListKindIsFiltered() throws Exception {
        MockHttpServletResponse prompts = new MockHttpServletResponse();
        filter.doFilter(call("prompts/list", AGENT, Map.of()), prompts, answering(
                "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"prompts\":[{\"name\":\"p1\"},{\"name\":\"p2\"}]}}"));
        assertThat(names(prompts, "prompts")).containsExactly("p2");
        verify(audit).auditServerPromptsListRequested(startsWith("stateless-"), eq(1), anyLong(), eq("7"), eq(AGENT));

        MockHttpServletResponse resources = new MockHttpServletResponse();
        filter.doFilter(call("resources/list", AGENT, Map.of()), resources, answering(
                "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"resources\":[{\"name\":\"r1\"},{\"name\":\"r2\"}]}}"));
        assertThat(names(resources, "resources")).containsExactly("r1");

        MockHttpServletResponse templates = new MockHttpServletResponse();
        filter.doFilter(call("resources/templates/list", AGENT, Map.of()), templates, answering("{\"jsonrpc\":\"2.0\","
                + "\"id\":7,\"result\":{\"resourceTemplates\":[{\"name\":\"r9\"},{\"name\":\"r1\"}]}}"));
        assertThat(names(templates, "resourceTemplates")).containsExactly("r1");
    }

    @Test
    @DisplayName("an agent the tenant doesn't know, or one that isn't approved, is shown nothing, and the record says "
            + "why")
    void unknownOrUnapprovedAgentSeesNothing() throws Exception {
        when(registry.listStanding("waiting-agent", TENANT))
                .thenReturn(AgentRegistryService.ListStanding.nothing("The agent isn't approved yet"));
        MockHttpServletResponse unknown = new MockHttpServletResponse();
        MockHttpServletResponse waiting = new MockHttpServletResponse();

        filter.doFilter(list("someone-else"), unknown, answering(THREE_TOOLS));
        filter.doFilter(list("waiting-agent"), waiting, answering(THREE_TOOLS));

        assertShownNothing(unknown, "No agent is known by this client id in the tenant");
        assertShownNothing(waiting, "The agent isn't approved yet");
        verify(profiles, never()).getAllowedCapabilities(any(), any());
    }

    @Test
    @DisplayName("a deprovisioned or blocked agent gets the door's error and record, as its calls do, before the "
            + "person is looked at, and nothing is passed on")
    void deprovisionedOrBlockedAgentIsRefused() throws Exception {
        Map<GatewayErrorCode, String> refusals = Map.of(
                GatewayErrorCode.AGENT_DEPROVISIONED, "Agent 'market-data' has been deprovisioned",
                GatewayErrorCode.AGENT_BLOCKED, "Agent 'market-data' is BLOCKED");
        for (Map.Entry<GatewayErrorCode, String> refusal : refusals.entrySet()) {
            String message = "The door's words for " + refusal.getKey();
            when(registry.listStanding(AGENT, TENANT)).thenReturn(AgentRegistryService.ListStanding.refused(
                    refusal.getKey(), message, refusal.getValue()));
            MockHttpServletRequest request = list(AGENT);
            request.setAttribute(GatewayOAuth2Filter.ATTR_SUBJECT, "person-1");
            MockHttpServletResponse response = new MockHttpServletResponse();

            filter.doFilter(request, response, answering(THREE_TOOLS));

            assertRefused(response, refusal.getKey(), message);
            verify(audit).auditAgentConnectionRejected(startsWith("stateless-"), eq("7"), eq(AGENT), isNull(),
                    eq("stateless/mcp"), eq("HTTP-STATELESS"), eq(refusal.getValue()), eq(refusal.getKey()));
        }
        verify(registry, never()).getHumanStatus(any());
        verify(profiles, never()).getAllowedCapabilities(any(), any());
    }

    @Test
    @DisplayName("a sign-in that names no agent is shown nothing")
    void signInWithNoAgentSeesNothing() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(list(null), response, answering(THREE_TOOLS));

        assertShownNothing(response, "The sign-in names no agent");
    }

    @Test
    @DisplayName("without the door's checks a list shows nothing rather than skipping them")
    void missingDoorChecksShowNothing() throws Exception {
        doorChecks = null;
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(list(AGENT), response, answering(THREE_TOOLS));

        assertShownNothing(response, "The door's checks aren't available");
    }

    @Test
    @DisplayName("a tenant header that disagrees with the sign-in gets the door's tenant error and record, and no "
            + "agent is looked up")
    void refusedTenantIsRefused() throws Exception {
        MockHttpServletRequest request = list(AGENT);
        request.addHeader("X-WS-Tenant", "another.tenant");
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(request, response, answering(THREE_TOOLS));

        assertRefused(response, GatewayErrorCode.TENANT_MISMATCH, GatewayErrorCode.TENANT_MISMATCH.getMessage());
        verify(audit).auditTenantRefused(startsWith("stateless-"), eq("7"), eq(AGENT), eq("stateless/mcp"),
                eq("HTTP-STATELESS"), eq(GatewayErrorCode.TENANT_MISMATCH), anyString(), eq(TENANT));
        verify(registry, never()).listStanding(anyString(), anyString());
    }

    @Test
    @DisplayName("a revoked token gets the door's revoked error and record")
    void revokedTokenIsRefused() throws Exception {
        when(revocations.isRevoked("jti-1")).thenReturn(true);
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(call("tools/list", AGENT, Map.of("jti", "jti-1")), response, answering(THREE_TOOLS));

        assertRefused(response, GatewayErrorCode.TOKEN_REVOKED, StatelessListFilter.REVOKED);
        verify(audit).auditAgentConnectionRejected(startsWith("stateless-"), eq("7"), eq(AGENT), isNull(),
                eq("stateless/mcp"), eq("HTTP-STATELESS"), argThat(r -> r.contains("revoked")),
                eq(GatewayErrorCode.TOKEN_REVOKED));
    }

    @Test
    @DisplayName("a token bound to an agent lists only with that agent's own credential, as its calls do")
    void boundTokenNeedsTheAgentsOwnCredential() throws Exception {
        Map<String, Object> bound = Map.of("cnf", Map.of("workload_id", AGENT));
        MockHttpServletResponse without = new MockHttpServletResponse();
        filter.doFilter(call("tools/list", AGENT, bound), without, answering(THREE_TOOLS));
        assertRefused(without, GatewayErrorCode.SENDER_CONSTRAINT_VIOLATION,
                "This delegation can only be used by the agent it was issued to, presented with that agent's own "
                        + "credential.");
        verify(audit).auditAgentConnectionRejected(startsWith("stateless-"), isNull(), eq(AGENT), isNull(),
                eq("stateless/mcp"), eq("HTTP-STATELESS"), argThat(r -> r.contains("presenter proved 'none'")),
                eq(GatewayErrorCode.SENDER_CONSTRAINT_VIOLATION));

        MockHttpServletRequest withCredential = call("tools/list", AGENT, bound);
        withCredential.addHeader(AgentAssertionVerifier.HEADER, "market-data-credential");
        MockHttpServletResponse with = new MockHttpServletResponse();
        filter.doFilter(withCredential, with, answering(THREE_TOOLS));
        assertThat(names(with, "tools")).containsExactly("beta");
    }

    @Test
    @DisplayName("a blocked person gets the door's blocked error and record; one waiting for approval sees the "
            + "agent's own tools, as on the session door")
    void blockedPersonIsRefused_pendingPersonMayList() throws Exception {
        when(registry.getHumanStatus("person-1")).thenReturn("BLOCKED");
        MockHttpServletRequest blocked = list(AGENT);
        blocked.setAttribute(GatewayOAuth2Filter.ATTR_SUBJECT, "person-1");
        blocked.setAttribute(GatewayOAuth2Filter.ATTR_PREFERRED_USERNAME, "amit");
        MockHttpServletResponse response = new MockHttpServletResponse();
        filter.doFilter(blocked, response, answering(THREE_TOOLS));
        assertRefused(response, GatewayErrorCode.HUMAN_BLOCKED,
                "The person this request acts for has been blocked by an administrator.");
        verify(audit).auditHumanConnectionRejected(startsWith("stateless-"), isNull(), eq("amit"), eq("person-1"),
                eq(AGENT), eq("stateless/mcp"), eq("Human user 'amit' is BLOCKED"), eq(GatewayErrorCode.HUMAN_BLOCKED),
                isNull(), eq("MCP"));

        when(registry.getHumanStatus("person-2")).thenReturn("PENDING");
        MockHttpServletRequest pending = list(AGENT);
        pending.setAttribute(GatewayOAuth2Filter.ATTR_SUBJECT, "person-2");
        MockHttpServletResponse second = new MockHttpServletResponse();
        filter.doFilter(pending, second, answering(THREE_TOOLS));
        assertThat(names(second, "tools")).containsExactly("beta");
    }

    @Test
    @DisplayName("a blocked service identity gets the session door's blocked error and record; one waiting for "
            + "approval sees the agent's own tools, as on the session door (found by the M1 review)")
    void blockedServiceIdentityIsRefused_pendingMayList() throws Exception {
        when(registry.getNhiStatus("sa-1")).thenReturn("BLOCKED");
        MockHttpServletRequest blocked = list(AGENT);
        blocked.setAttribute(GatewayOAuth2Filter.ATTR_SUBJECT, "sa-1");
        MockHttpServletResponse response = new MockHttpServletResponse();
        filter.doFilter(blocked, response, answering(THREE_TOOLS));
        assertRefused(response, GatewayErrorCode.NHI_BLOCKED, "Service identity 'market-data' has been blocked by an "
                + "administrator. Contact your gateway administrator to request access restoration.");
        verify(audit).auditNhiConnectionRejected(startsWith("stateless-"), isNull(), eq(AGENT), eq(AGENT), eq("sa-1"),
                eq(AGENT), eq("stateless/mcp"), eq("Service identity 'market-data' is BLOCKED"),
                eq(GatewayErrorCode.NHI_BLOCKED), isNull(), eq("MCP"));
        verify(profiles, never()).getAllowedCapabilities(any(), any());

        when(registry.getNhiStatus("sa-2")).thenReturn("PENDING");
        MockHttpServletRequest pending = list(AGENT);
        pending.setAttribute(GatewayOAuth2Filter.ATTR_SUBJECT, "sa-2");
        MockHttpServletResponse second = new MockHttpServletResponse();
        filter.doFilter(pending, second, answering(THREE_TOOLS));
        assertThat(names(second, "tools")).containsExactly("beta");
    }

    @Test
    @DisplayName("a reply the gateway can't check is refused, never passed on")
    void uncheckableReplyIsRefused() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(list(AGENT), response, answering("{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{}}"));

        JsonNode body = json.readTree(response.getContentAsString());
        assertThat(body.path("error").path("message").asText()).isEqualTo(ListReplies.REFUSED_MESSAGE);
        assertThat(response.getContentAsString()).doesNotContain("alpha");
        verify(audit).auditServerListFailed(startsWith("stateless-"), eq("tools/list"), anyLong(), eq("7"), eq(AGENT),
                argThat(reason -> reason.contains("had no list")));
    }

    @Test
    @DisplayName("a record that fails to write never changes the answer")
    void aFailedRecordKeepsTheAnswer() throws Exception {
        doThrow(new IllegalStateException("db down")).when(audit)
                .auditServerToolsListRequested(any(), anyInt(), anyLong(), any(), any());
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(list(AGENT), response, answering(THREE_TOOLS));

        assertThat(names(response, "tools")).containsExactly("beta");
    }

    @Test
    @DisplayName("calls pass through untouched: nothing is looked up, filtered or recorded here")
    void callsPassThrough() throws Exception {
        String answer = "{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"content\":[]}}";
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(call("tools/call", AGENT, Map.of()), response, answering(answer));

        assertThat(served.get()).isEqualTo(1);
        assertThat(response.getContentAsString()).isEqualTo(answer);
        verifyNoInteractions(audit, profiles, revocations);
        verify(registry, never()).listStanding(anyString(), anyString());
    }

    @Test
    @DisplayName("a notification named like a list is not a list: it goes to the library untouched, with no checks "
            + "and no list record, as the library doesn't run it (found by the M1 re-review)")
    void aNotificationNamedLikeAListIsNotAList() throws Exception {
        MockHttpServletRequest notice = list(AGENT);
        notice.setContent("{\"jsonrpc\":\"2.0\",\"method\":\"tools/list\"}".getBytes(StandardCharsets.UTF_8));
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(notice, response, new MockFilterChain(new HttpServlet() {
            @Override
            protected void service(HttpServletRequest req, HttpServletResponse res) {
                served.incrementAndGet();
                res.setStatus(202);
            }
        }));

        assertThat(served.get()).isEqualTo(1);
        assertThat(response.getStatus()).isEqualTo(202);
        assertThat(response.getContentAsString()).isEmpty();
        verify(registry, never()).listStanding(any(), any());
        verifyNoInteractions(audit);
    }

    @Test
    @DisplayName("an error the library answers with goes out in plain words with its status, never as its error "
            + "object and stack trace (found by the M1 re-review)")
    void aLibraryErrorGoesOutInPlainWords() throws Exception {
        MockHttpServletRequest answer = list(AGENT);
        answer.setContent("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}".getBytes(StandardCharsets.UTF_8));
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(answer, response, new MockFilterChain(new HttpServlet() {
            @Override
            protected void service(HttpServletRequest req, HttpServletResponse res) throws IOException {
                served.incrementAndGet();
                res.setContentType("application/json");
                res.setStatus(400);
                res.getWriter().write(json.writeValueAsString(
                        new McpError("The server accepts either requests or notifications")));
            }
        }));

        assertThat(served.get()).isEqualTo(1);
        assertThat(response.getStatus()).isEqualTo(400);
        assertThat(response.getContentAsString()).doesNotContain("stackTrace");
        JsonNode body = json.readTree(response.getContentAsString());
        assertThat(body.path("error").path("message").asText()).isEqualTo(PlainLibraryErrors.NOT_A_REQUEST);
        assertThat(body.path("id").asInt()).isEqualTo(1);
    }

    @Test
    @DisplayName("a list the library answers with HTTP 404 is recorded as sent to an address the door doesn't answer: "
            + "this door has no sessions to have ended (found by the M1 re-review)")
    void aListAnswered404IsRecordedAsTheWrongAddress() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(list(AGENT), response, new MockFilterChain(new HttpServlet() {
            @Override
            protected void service(HttpServletRequest req, HttpServletResponse res) {
                served.incrementAndGet();
                res.setStatus(404);
            }
        }));

        verify(audit).auditServerListFailed(startsWith("stateless-"), eq("tools/list"), anyLong(), eq("7"), eq(AGENT),
                eq(ListReplies.NOT_THIS_DOORS_ADDRESS));
    }

    @Test
    @DisplayName("a list the library turns down goes out in the same plain words as any other request, and its record "
            + "says the library turned it down (M1 re-review)")
    void aListTheLibraryTurnsDownGoesOutInPlainWords() throws Exception {
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(list(AGENT), response, new MockFilterChain(new HttpServlet() {
            @Override
            protected void service(HttpServletRequest req, HttpServletResponse res) throws IOException {
                served.incrementAndGet();
                res.setContentType("application/json");
                res.setStatus(400);
                res.getWriter().write(json.writeValueAsString(new McpError(
                        "Both application/json and text/event-stream required in Accept header")));
            }
        }));

        assertThat(response.getStatus()).isEqualTo(400);
        assertThat(response.getContentAsString()).doesNotContain("stackTrace");
        JsonNode body = json.readTree(response.getContentAsString());
        assertThat(body.path("error").path("code").asInt()).isEqualTo(-32600);
        assertThat(body.path("error").path("message").asText()).isEqualTo(PlainLibraryErrors.ACCEPT);
        assertThat(body.path("id").asInt()).isEqualTo(7);
        verify(audit).auditServerListFailed(startsWith("stateless-"), eq("tools/list"), anyLong(), eq("7"), eq(AGENT),
                eq(ListReplies.TURNED_DOWN + " (HTTP 400)"));
    }
}
