package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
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

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * How the session door answers a message it refuses, by kind (engine plan section 19, Step 49), and what it does
 * when it lets a session go. A request keeps its error in a 200 reply, as before. A notification or a reply (as to the
 * gateway's keep-alive ping) gets an error status, 403: it had 200, which says it was taken. Anything sent on a session
 * that has ended gets 404, the protocol's answer for it, so the client opens a new session; its event stream did too
 * (it had 200, so the console's client read it as a stream that ended at once and opened it again, every second).
 * A session the door lets go is ended in the library behind it too, and a reply to the gateway's ping isn't use of
 * the session, so a session nobody uses is still let go when idle.
 */
class HttpMcpAuditFilterRefusalStatusTest {

    private static final String KC = "http://localhost:8180/realms/ws-gateway";
    private static final String SESSION = "s-1";
    private static final String PERSON = "person-1";
    private static final String REQUEST = "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/list\",\"params\":{}}";
    private static final String NOTICE = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}";
    private static final String REPLY = "{\"jsonrpc\":\"2.0\",\"id\":\"gateway-ping-1\",\"result\":{}}";

    private final ObjectMapper json = new ObjectMapper();
    private final AuthConfigService authConfig = mock(AuthConfigService.class);
    private final IssuerTenants issuerTenants = mock(IssuerTenants.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final AgentRegistryService registry = mock(AgentRegistryService.class);
    private final AgentCapabilityFilterService profiles = mock(AgentCapabilityFilterService.class);
    private final TokenClassificationService tokens = mock(TokenClassificationService.class);
    private final List<String> endedInLibrary = new ArrayList<>();
    private HttpMcpAuditFilter filter;

    @BeforeEach
    void setUp() {
        when(authConfig.getEffectiveMode()).thenReturn("oauth2");
        when(issuerTenants.lookup(any())).thenReturn(new IssuerTenants.Lookup(null, IssuerTenants.Outcome.NONE));
        when(issuerTenants.lookup(KC)).thenReturn(new IssuerTenants.Lookup("amitdev.local", IssuerTenants.Outcome.ONE));
        TenantResolver tenants = new TenantResolver(authConfig, issuerTenants, mock(StsJwtDecoder.class));
        filter = new HttpMcpAuditFilter(registry, profiles, audit, json, tokens, mock(StsRevocationService.class),
                tenants, mock(AgentAssertionVerifier.class), ClientAddress.loopbackOnly());
        filter.endLibrarySessionsWith(id -> endedInLibrary.add(id));
        DoorSessions.opened(filter, SESSION, "amitdev.local", KC, PERSON, null, null);
    }

    private static MockHttpServletRequest on(String httpMethod, String body, String session, String subject) {
        MockHttpServletRequest request = new MockHttpServletRequest(httpMethod, "/mcp");
        if (body != null) {
            request.setContentType("application/json");
            request.setContent(body.getBytes(StandardCharsets.UTF_8));
        }
        request.setAttribute(GatewayOAuth2Filter.ATTR_ISSUER, KC);
        request.setAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS, Map.of("iss", KC));
        request.setAttribute(GatewayOAuth2Filter.ATTR_SUBJECT, subject);
        request.addHeader("Mcp-Session-Id", session);
        return request;
    }

    /** The library behind the door: takes a notice or a reply (202), answers anything else with an empty result. */
    private static MockFilterChain library() {
        return new MockFilterChain(new HttpServlet() {
            @Override
            protected void service(HttpServletRequest req, HttpServletResponse res) throws IOException {
                res.setStatus(202);
            }
        });
    }

    private JsonNode body(MockHttpServletResponse response) throws Exception {
        return json.readTree(response.getContentAsString());
    }

    @Test
    @DisplayName("anything sent on a session that has ended gets 404: a request with its id, a notice or a reply "
            + "with none, and its event stream")
    void anEndedSessionIs404ForEveryKind() throws Exception {
        for (String[] sent : new String[][] {{"POST", REQUEST, "7"}, {"POST", NOTICE, null}, {"POST", REPLY, null},
                {"GET", null, null}}) {
            String ended = "s-ended-" + sent[0] + (sent[1] != null ? sent[1].length() : 0);
            MockHttpServletResponse response = new MockHttpServletResponse();
            MockFilterChain chain = library();

            filter.doFilter(on(sent[0], sent[1], ended, PERSON), response, chain);

            String shown = sent[0] + " " + sent[1];
            assertThat(chain.getRequest()).as(shown).isNull();
            assertThat(response.getStatus()).as(shown).isEqualTo(404);
            JsonNode body = body(response);
            assertThat(body.path("error").path("message").asText()).as(shown)
                    .isEqualTo(PlainLibraryErrors.SESSION_ENDED);
            if (sent[2] != null) {
                assertThat(body.path("id").asInt()).as(shown).isEqualTo(7);
            } else {
                assertThat(body.path("id").isNull()).as(shown + ": not a request, so no id").isTrue();
            }
        }
    }

    @Test
    @DisplayName("a session no sign-in owns any more has ended for this sign-in: 404 for a request too")
    void aSessionNoSignInOwnsIs404() throws Exception {
        DoorSessions.known(filter, "s-unowned", "amitdev.local");
        MockHttpServletResponse response = new MockHttpServletResponse();

        filter.doFilter(on("POST", REQUEST, "s-unowned", PERSON), response, library());

        assertThat(response.getStatus()).isEqualTo(404);
        assertThat(body(response).path("error").path("message").asText()).isEqualTo(PlainLibraryErrors.SESSION_ENDED);
        assertThat(body(response).path("id").asInt()).isEqualTo(7);
    }

    @Test
    @DisplayName("a notice or a reply the door refuses gets 403 with no id; a refused request keeps its error in a "
            + "200 reply with its id")
    void aRefusedNoticeOrReplyGetsAnErrorStatus() throws Exception {
        for (String[] sent : new String[][] {{NOTICE, "403"}, {REPLY, "403"}, {REQUEST, "200"}}) {
            MockHttpServletResponse response = new MockHttpServletResponse();
            MockFilterChain chain = library();

            filter.doFilter(on("POST", sent[0], SESSION, "someone-else"), response, chain);

            assertThat(chain.getRequest()).as(sent[0]).isNull();
            assertThat(response.getStatus()).as(sent[0]).isEqualTo(Integer.parseInt(sent[1]));
            JsonNode body = body(response);
            assertThat(body.path("error").path("message").asText()).as(sent[0])
                    .isEqualTo(HttpMcpAuditFilter.OTHER_SIGN_IN);
            if (sent[0].equals(REQUEST)) {
                assertThat(body.path("id").asInt()).isEqualTo(7);
            } else {
                assertThat(body.path("id").isNull()).as(sent[0]).isTrue();
            }
        }
    }

    @Test
    @DisplayName("the owner's own notice and reply go on to the library as before")
    void theOwnersNoticeAndReplyGoOn() throws Exception {
        for (String sent : new String[] {NOTICE, REPLY}) {
            MockHttpServletResponse response = new MockHttpServletResponse();
            MockFilterChain chain = library();

            filter.doFilter(on("POST", sent, SESSION, PERSON), response, chain);

            assertThat(chain.getRequest()).as(sent).isNotNull();
            assertThat(response.getStatus()).as(sent).isEqualTo(202);
        }
    }

    @Test
    @DisplayName("a session the door lets go is ended in the library too, whatever the library says")
    void forgettingASessionEndsItInTheLibrary() {
        filter.forgetSession(SESSION);

        assertThat(endedInLibrary).containsExactly(SESSION);

        HttpMcpAuditFilter failing = new HttpMcpAuditFilter(registry, profiles, audit, json, tokens,
                mock(StsRevocationService.class), new TenantResolver(authConfig, issuerTenants,
                mock(StsJwtDecoder.class)), mock(AgentAssertionVerifier.class), ClientAddress.loopbackOnly());
        failing.endLibrarySessionsWith(id -> {
            throw new IllegalStateException("library gone");
        });
        DoorSessions.opened(failing, "s-2", "amitdev.local", KC, PERSON, null, null);

        failing.forgetSession("s-2");

        assertThat(DoorSessions.governed(failing)).doesNotContain("s-2");
    }

    @Test
    @DisplayName("a reply to the gateway's ping isn't use of the session: a session nobody uses is still let go when "
            + "idle, and ended in the library; a notice or a request is use")
    void aReplyToThePingIsntUse() throws Exception {
        AtomicLong now = new AtomicLong(0);
        filter.useClock(now::get);
        for (String session : new String[] {"s-pinged", "s-noticed", "s-asked"}) {
            DoorSessions.known(filter, session, "amitdev.local");
            DoorSessions.owners(filter).put(session, new HttpMcpAuditFilter.SessionOwner(KC, PERSON, null));
        }
        assertThat(filter.forgetIdleUnregistered(Duration.ofMinutes(10))).isZero(); // first look: from now

        now.set(Duration.ofMinutes(9).toMillis());
        filter.doFilter(on("POST", REPLY, "s-pinged", PERSON), new MockHttpServletResponse(), library());
        filter.doFilter(on("POST", NOTICE, "s-noticed", PERSON), new MockHttpServletResponse(), library());
        filter.doFilter(on("POST", REQUEST, "s-asked", PERSON), new MockHttpServletResponse(), library());

        now.set(Duration.ofMinutes(11).toMillis());
        assertThat(filter.forgetIdleUnregistered(Duration.ofMinutes(10))).isEqualTo(1);

        assertThat(endedInLibrary).containsExactly("s-pinged");
    }
}
