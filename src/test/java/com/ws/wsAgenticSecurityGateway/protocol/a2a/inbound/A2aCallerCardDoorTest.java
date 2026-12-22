package com.ws.wsAgenticSecurityGateway.protocol.a2a.inbound;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.intent.service.DoorChecks;
import com.ws.wsAgenticSecurityGateway.intent.service.DoorRefusalSteps;
import com.ws.wsAgenticSecurityGateway.orchestration.HopOrchestrator;
import com.ws.wsAgenticSecurityGateway.security.AgentAssertionVerifier;
import com.ws.wsAgenticSecurityGateway.security.ClientAddress;
import com.ws.wsAgenticSecurityGateway.security.GatewayOAuth2Filter;
import com.ws.wsAgenticSecurityGateway.security.TenantResolver;
import com.ws.wsAgenticSecurityGateway.security.workload.WorkloadIdentitySource;
import com.ws.wsAgenticSecurityGateway.sts.service.StsRevocationService;
import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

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
 * Build order step 106: a console or an agent reads, on the agent door, its own card with the skills it may use (A2A's
 * authenticated extended card), after the door's checks on who is asking, as a call is; nothing runs. A caller an
 * administrator blocked is refused and recorded. The public card says such a card exists.
 */
class A2aCallerCardDoorTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String TENANT = "amitdev.local";
    private static final String READ = "{\"jsonrpc\":\"2.0\",\"id\":9,"
            + "\"method\":\"agent/getAuthenticatedExtendedCard\",\"params\":{}}";

    private final HopOrchestrator spine = mock(HopOrchestrator.class);
    private final A2aAgentCardService cards = mock(A2aAgentCardService.class);
    private final WorkloadIdentitySource workloads = mock(WorkloadIdentitySource.class);
    private final TenantResolver tenants = mock(TenantResolver.class);
    private final AgentAssertionVerifier verifier = mock(AgentAssertionVerifier.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final AgentRegistryService registry = mock(AgentRegistryService.class);
    private final StsRevocationService revocations = mock(StsRevocationService.class);
    private final A2aInboundController door = new A2aInboundController(spine, cards, workloads, tenants, verifier, JSON,
            audit, ClientAddress.loopbackOnly(), new DoorChecks(verifier, registry, audit, revocations),
            mock(DoorRefusalSteps.class));

    /** A real card with these skills, as the gateway builds it. */
    private static A2aAgentCardService.CallerCard shown(String... skills) {
        CapabilityRegistryService registered = mock(CapabilityRegistryService.class);
        when(registered.getByType(CapabilityDescriptor.CapabilityType.SKILL)).thenReturn(java.util.Arrays.stream(skills)
                .map(s -> A2aAgentCardServiceTest.skill(s, "Help with a customer's support ticket.")).toList());
        AgentRegistryService agents = mock(AgentRegistryService.class);
        UUID id = UUID.randomUUID();
        when(agents.listStanding("caller", TENANT)).thenReturn(AgentRegistryService.ListStanding.usable(id));
        AgentCapabilityFilterService profiles = mock(AgentCapabilityFilterService.class);
        when(profiles.getAllowedCapabilities(id, "SKILL")).thenReturn(java.util.Set.of(skills));
        return A2aAgentCardServiceTest.cardService(registered, agents, profiles).cardFor("caller", TENANT);
    }

    @BeforeEach
    void setUp() {
        when(tenants.decide(any(HttpServletRequest.class)))
                .thenReturn(new TenantResolver.Decision(TENANT, TenantResolver.Source.SIGN_IN, null, null));
    }

    /** A person's own sign-in, through the support console's sign-in app. */
    private static MockHttpServletRequest personSignIn(String subject) {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/a2a");
        req.setAttribute(GatewayOAuth2Filter.ATTR_SUBJECT, subject);
        req.setAttribute(GatewayOAuth2Filter.ATTR_PREFERRED_USERNAME, "amit");
        req.setAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID, "support-console");
        req.setAttribute(GatewayOAuth2Filter.ATTR_JTI, "jti-person");
        req.setAttribute(GatewayOAuth2Filter.ATTR_TOKEN_TYPE, "HUMAN_DELEGATED");
        req.setAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS, new HashMap<>(Map.of("sub", subject)));
        return req;
    }

    private JsonNode read(MockHttpServletRequest req) throws Exception {
        return JSON.readTree(door.handle(READ, req));
    }

    @Test
    @DisplayName("a person's sign-in reads the card of the app it signed in with, after the door's checks, and nothing "
            + "runs")
    void personSignIn_readsItsAppsCard() throws Exception {
        A2aAgentCardService.CallerCard own = shown("support-desk.help");
        when(cards.cardFor("support-console", TENANT)).thenReturn(own);

        JsonNode answer = read(personSignIn("sub-1"));

        assertThat(answer.has("error")).isFalse();
        assertThat(answer.path("id").asInt()).isEqualTo(9);
        JsonNode skills = answer.path("result").path("skills");
        assertThat(skills).hasSize(1);
        assertThat(skills.get(0).path("id").asText()).isEqualTo("support-desk.help");
        assertThat(skills.get(0).path("description").asText()).isEqualTo("Help with a customer's support ticket.");
        assertThat(answer.path("result").path("capabilities").path("extendedAgentCard").asBoolean()).isTrue();
        verify(registry).getHumanStatus("sub-1");
        verify(revocations).isRevoked("jti-person");
        verify(spine, never()).handle(any());
    }

    @Test
    @DisplayName("an agent that proved itself reads its own card, not the one its pass's client id names")
    void provenAgent_readsItsOwnCard() throws Exception {
        when(verifier.verify(any(HttpServletRequest.class))).thenReturn(
                new AgentAssertionVerifier.VerifiedAgent("support-desk", List.of("agent"), List.of()));
        A2aAgentCardService.CallerCard own = shown("support-billing.billing");
        when(cards.cardFor("support-desk", TENANT)).thenReturn(own);

        JsonNode answer = read(personSignIn("sub-1"));

        assertThat(answer.path("result").path("skills").get(0).path("id").asText())
                .isEqualTo("support-billing.billing");
        verify(cards, never()).cardFor(eq("support-console"), any());
    }

    @Test
    @DisplayName("a caller an administrator blocked is refused in the door's words and recorded as a refused "
            + "connection")
    void blockedCaller_refusedAndRecorded() throws Exception {
        when(cards.cardFor("support-console", TENANT)).thenReturn(new A2aAgentCardService.CallerCard(null,
                GatewayErrorCode.AGENT_BLOCKED,
                "Agent 'support-console' is blocked by admin. Contact your gateway administrator.",
                "Agent 'support-console' is BLOCKED", null));

        JsonNode answer = read(personSignIn("sub-1"));

        assertThat(answer.has("result")).isFalse();
        assertThat(answer.path("error").path("code").asInt()).isEqualTo(GatewayErrorCode.AGENT_BLOCKED.getCode());
        assertThat(answer.path("error").path("message").asText())
                .isEqualTo("Agent 'support-console' is blocked by admin. Contact your gateway administrator.");
        verify(audit).auditAgentConnectionRejected(isNull(), eq("9"), eq("support-console"), isNull(),
                eq("agent/getAuthenticatedExtendedCard"), eq("A2A"), eq("Agent 'support-console' is BLOCKED"),
                eq(GatewayErrorCode.AGENT_BLOCKED), any());
        verify(spine, never()).handle(any());
    }

    @Test
    @DisplayName("a blocked person, or a sign-in the gateway can't place in a tenant, is refused before any card is "
            + "read")
    void refusedAsker_noCardRead() throws Exception {
        when(registry.getHumanStatus("sub-9")).thenReturn("BLOCKED");
        assertThat(read(personSignIn("sub-9")).path("error").path("code").asInt())
                .isEqualTo(GatewayErrorCode.HUMAN_BLOCKED.getCode());

        when(tenants.decide(any(HttpServletRequest.class))).thenReturn(new TenantResolver.Decision(null,
                TenantResolver.Source.SIGN_IN, GatewayErrorCode.TENANT_UNKNOWN, "no tenant for this issuer"));
        assertThat(read(personSignIn("sub-1")).path("error").path("code").asInt())
                .isEqualTo(GatewayErrorCode.TENANT_UNKNOWN.getCode());

        verify(cards, never()).cardFor(any(), any());
        verify(spine, never()).handle(any());
    }

    @Test
    @DisplayName("the public card says a signed-in caller can read its own: the door's A2A 0.3 flag and the library's "
            + "1.0 one")
    void publicCard_saysSo() throws Exception {
        org.a2aproject.sdk.spec.AgentCard built = shown("advisor.analyze", "support-desk.help").card();
        when(cards.buildCard()).thenReturn(built);

        JsonNode card = JSON.readTree(door.agentCard());

        assertThat(card.path("supportsAuthenticatedExtendedCard").asBoolean()).isTrue();
        assertThat(card.path("capabilities").path("extendedAgentCard").asBoolean()).isTrue();
        assertThat(card.path("skills")).hasSize(2);
        assertThat(card.path("name").asText()).isEqualTo("WhiteSwan Agentic Gateway");
        verify(registry, never()).getHumanStatus(anyString());
    }
}
