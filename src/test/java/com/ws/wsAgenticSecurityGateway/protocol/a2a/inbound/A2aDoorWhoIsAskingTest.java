package com.ws.wsAgenticSecurityGateway.protocol.a2a.inbound;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.intent.service.DoorChecks;
import com.ws.wsAgenticSecurityGateway.intent.service.DoorRefusalSteps;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.HopOrchestrator;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityResult;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.security.AgentAssertionVerifier;
import com.ws.wsAgenticSecurityGateway.security.ClientAddress;
import com.ws.wsAgenticSecurityGateway.security.GatewayOAuth2Filter;
import com.ws.wsAgenticSecurityGateway.security.TenantResolver;
import com.ws.wsAgenticSecurityGateway.security.workload.WorkloadIdentity;
import com.ws.wsAgenticSecurityGateway.security.workload.WorkloadIdentitySource;
import com.ws.wsAgenticSecurityGateway.sts.service.StsRevocationService;
import jakarta.servlet.http.HttpServletRequest;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;
import org.springframework.mock.web.MockHttpServletRequest;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.ArgumentMatchers.same;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The agent-to-agent door checks who is asking, as the tool door does (build order step 48; NIST SP 800-207: every
 * request, at every door): a pass an administrator revoked, a person who is blocked or waiting for approval, and a
 * service identity in either state are refused with their own codes and records, before any agent is reached.
 */
class A2aDoorWhoIsAskingTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String TENANT = "amitdev.local";

    private final HopOrchestrator spine = mock(HopOrchestrator.class);
    private final A2aAgentCardService cards = mock(A2aAgentCardService.class);
    private final WorkloadIdentitySource workloads = mock(WorkloadIdentitySource.class);
    private final TenantResolver tenants = mock(TenantResolver.class);
    private final AgentAssertionVerifier verifier = mock(AgentAssertionVerifier.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final AgentRegistryService registry = mock(AgentRegistryService.class);
    private final StsRevocationService revocations = mock(StsRevocationService.class);
    private final DoorRefusalSteps steps = mock(DoorRefusalSteps.class);
    private final A2aInboundController door = new A2aInboundController(spine, cards, workloads, tenants, verifier, JSON,
            audit, ClientAddress.loopbackOnly(), new DoorChecks(verifier, registry, audit, revocations), steps);

    @BeforeEach
    void setUp() {
        when(tenants.decide(any(HttpServletRequest.class)))
                .thenReturn(new TenantResolver.Decision(TENANT, TenantResolver.Source.SIGN_IN, null, null));
        when(workloads.resolve(any())).thenReturn(WorkloadIdentity.ANONYMOUS);
        when(spine.handle(any(Hop.class))).thenReturn(
                CapabilityResult.ok(Map.of("x", 1), "plain words", "plain words", 1, "X"));
        MDC.remove("traceId");
    }

    @AfterEach
    void tearDown() {
        MDC.remove("traceId");
    }

    private static String body(String method) {
        return "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"" + method + "\",\"params\":{\"message\":{\"role\":\"user\","
                + "\"messageId\":\"m-1\",\"parts\":[{\"kind\":\"text\",\"text\":\"price of AAPL?\"}],"
                + "\"metadata\":{\"skillId\":\"market-data.quote\"}}}}";
    }

    /** A person's own sign-in, as the console sends it. */
    private static MockHttpServletRequest personSignIn(String subject, String name) {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/a2a");
        req.setAttribute(GatewayOAuth2Filter.ATTR_SUBJECT, subject);
        req.setAttribute(GatewayOAuth2Filter.ATTR_PREFERRED_USERNAME, name);
        req.setAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID, "agent-console");
        req.setAttribute(GatewayOAuth2Filter.ATTR_JTI, "jti-person");
        req.setAttribute(GatewayOAuth2Filter.ATTR_TOKEN_TYPE, "HUMAN_DELEGATED");
        req.setAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS, new HashMap<>(Map.of("sub", subject)));
        req.addHeader("X-Trace-Id", "trace-console");
        return req;
    }

    /** A pass the gateway issued to an agent for a person's request: the person is its subject and its chain's root. */
    private static MockHttpServletRequest agentPass(String subject, String jti) {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/a2a");
        req.setAttribute(GatewayOAuth2Filter.ATTR_SUBJECT, subject);
        req.setAttribute(GatewayOAuth2Filter.ATTR_JTI, jti);
        req.setAttribute(GatewayOAuth2Filter.ATTR_TOKEN_TYPE, "HUMAN_DELEGATED");
        Map<String, Object> claims = new HashMap<>();
        claims.put("sub", subject);
        claims.put("trace_id", "trace-of-the-pass");
        claims.put("act_chain", List.of(
                Map.of("id", subject, "type", "human", "verified", true, "username", "amit"),
                Map.of("id", "advisor", "type", "agent", "verified", true, "workload_id", "advisor")));
        req.setAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS, claims);
        req.setAttribute(GatewayOAuth2Filter.ATTR_ISSUER, "https://gateway.local/sts/" + TENANT);
        req.addHeader("X-Trace-Id", "a-header-the-pass-outranks");
        return req;
    }

    private JsonNode send(MockHttpServletRequest req, String method) throws Exception {
        return JSON.readTree(door.handle(body(method), req));
    }

    @Test
    @DisplayName("a blocked person's request is refused with the person-blocked code and plain words, recorded under "
            + "the agent door with its sender, and no agent is reached")
    void blockedPerson_refused() throws Exception {
        when(registry.getHumanStatus("sub-9")).thenReturn("BLOCKED");

        JsonNode answer = send(personSignIn("sub-9", "amit"), "message/send");

        assertThat(answer.path("error").path("code").asInt()).isEqualTo(GatewayErrorCode.HUMAN_BLOCKED.getCode());
        assertThat(answer.path("error").path("message").asText()).isEqualTo(
                "The person this request acts for has been blocked by an administrator.");
        assertThat(answer.path("id").asInt()).isEqualTo(7);
        assertThat(answer.has("result")).isFalse();
        verify(audit).auditHumanConnectionRejected(isNull(), eq("7"), eq("amit"), eq("sub-9"), eq("agent-console"),
                eq("message/send"), eq("Human user 'amit' is BLOCKED"), eq(GatewayErrorCode.HUMAN_BLOCKED),
                argThat(s -> TENANT.equals(s.wsTenantName()) && "sub-9".equals(s.authIdentity())
                        && s.sourceIp() != null), eq("A2A"));
        verify(spine, never()).handle(any());
    }

    @Test
    @DisplayName("a person waiting for an administrator's approval is refused with that code: a request here always "
            + "runs something")
    void pendingPerson_refused() throws Exception {
        when(registry.getHumanStatus("sub-10")).thenReturn("PENDING");

        JsonNode answer = send(personSignIn("sub-10", "new.person"), "message/send");

        assertThat(answer.path("error").path("code").asInt())
                .isEqualTo(GatewayErrorCode.HUMAN_PENDING_APPROVAL.getCode());
        assertThat(answer.path("error").path("message").asText()).isEqualTo(
                "The person this request acts for is waiting for an administrator's approval.");
        verify(audit).auditHumanConnectionRejected(isNull(), eq("7"), eq("new.person"), eq("sub-10"),
                eq("agent-console"), eq("message/send"), eq("Human user 'new.person' is PENDING admin approval"),
                eq(GatewayErrorCode.HUMAN_PENDING_APPROVAL), any(), eq("A2A"));
        verify(spine, never()).handle(any());
    }

    @Test
    @DisplayName("a handover on a blocked person's behalf (an agent's pass) is refused too: the record names the person "
            + "from the pass's chain and the agent that showed it, in the trace of the pass")
    void handoverForBlockedPerson_refused() throws Exception {
        when(registry.getHumanStatus("sub-9")).thenReturn("BLOCKED");
        when(verifier.verify(any(HttpServletRequest.class))).thenReturn(
                new AgentAssertionVerifier.VerifiedAgent("advisor", List.of("agent"), List.of()));
        List<String> tracesSeen = new ArrayList<>();
        doAnswer(inv -> tracesSeen.add(MDC.get("traceId"))).when(audit).auditHumanConnectionRejected(any(), any(),
                any(), any(), any(), any(), any(), any(), any(), any());

        JsonNode answer = send(agentPass("sub-9", "jti-advisor"), "message/send");

        assertThat(answer.path("error").path("code").asInt()).isEqualTo(GatewayErrorCode.HUMAN_BLOCKED.getCode());
        verify(audit).auditHumanConnectionRejected(isNull(), eq("7"), eq("amit"), eq("sub-9"), eq("advisor"),
                eq("message/send"), eq("Human user 'amit' is BLOCKED"), eq(GatewayErrorCode.HUMAN_BLOCKED), any(),
                eq("A2A"));
        assertThat(tracesSeen).containsExactly("trace-of-the-pass");
        assertThat(MDC.get("traceId")).as("the door leaves no trace behind on the thread").isNull();
        verify(spine, never()).handle(any());
    }

    @Test
    @DisplayName("a pass an administrator revoked is refused with the revoked-pass code and record, before the person "
            + "is looked up")
    void revokedPass_refused() throws Exception {
        when(revocations.isRevoked("jti-advisor")).thenReturn(true);
        when(verifier.verify(any(HttpServletRequest.class))).thenReturn(
                new AgentAssertionVerifier.VerifiedAgent("advisor", List.of("agent"), List.of()));

        JsonNode answer = send(agentPass("sub-9", "jti-advisor"), "message/send");

        assertThat(answer.path("error").path("code").asInt()).isEqualTo(GatewayErrorCode.TOKEN_REVOKED.getCode());
        assertThat(answer.path("error").path("message").asText())
                .isEqualTo("This delegation has been revoked by an administrator.");
        verify(audit).auditAgentConnectionRejected(isNull(), eq("7"), eq("advisor"), isNull(), eq("message/send"),
                eq("A2A"), eq("An administrator revoked this pass"), eq(GatewayErrorCode.TOKEN_REVOKED),
                argThat(s -> TENANT.equals(s.wsTenantName())));
        verify(registry, never()).getHumanStatus(anyString());
        verify(spine, never()).handle(any());
    }

    @Test
    @DisplayName("a blocked service identity, or one waiting for approval, is refused with its own code")
    void serviceIdentity_refused() throws Exception {
        when(registry.getNhiStatus("sa-1")).thenReturn("BLOCKED");
        when(registry.getNhiStatus("sa-2")).thenReturn("PENDING");
        MockHttpServletRequest blocked = new MockHttpServletRequest("POST", "/a2a");
        blocked.setAttribute(GatewayOAuth2Filter.ATTR_SUBJECT, "sa-1");
        blocked.setAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID, "market-data");
        MockHttpServletRequest pending = new MockHttpServletRequest("POST", "/a2a");
        pending.setAttribute(GatewayOAuth2Filter.ATTR_SUBJECT, "sa-2");
        pending.setAttribute(GatewayOAuth2Filter.ATTR_CLIENT_ID, "market-data");

        assertThat(send(blocked, "message/send").path("error").path("code").asInt())
                .isEqualTo(GatewayErrorCode.NHI_BLOCKED.getCode());
        assertThat(send(pending, "message/send").path("error").path("code").asInt())
                .isEqualTo(GatewayErrorCode.NHI_PENDING_APPROVAL.getCode());
        verify(audit).auditNhiConnectionRejected(isNull(), eq("7"), eq("market-data"), eq("market-data"), eq("sa-1"),
                eq("market-data"), eq("message/send"), eq("Service identity 'market-data' is BLOCKED"),
                eq(GatewayErrorCode.NHI_BLOCKED), any(), eq("A2A"));
        verify(spine, never()).handle(any());
    }

    @Test
    @DisplayName("an active person, a pass not revoked and an approved service identity go on to the agent as before")
    void everyoneFine_goesOn() throws Exception {
        when(registry.getHumanStatus("sub-1")).thenReturn("APPROVED");
        when(revocations.isRevoked("jti-person")).thenReturn(false);

        JsonNode answer = send(personSignIn("sub-1", "amit"), "message/send");

        assertThat(answer.has("error")).isFalse();
        assertThat(answer.path("result").isObject()).isTrue();
        verify(spine).handle(any(Hop.class));
        verify(audit, never()).auditHumanConnectionRejected(any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any());
        verify(audit, never()).auditAgentConnectionRejected(any(), any(), any(), any(), any(), any(), any(), any(),
                any());
        verify(audit, never()).auditNhiConnectionRejected(any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), any());
    }

    @Test
    @DisplayName("who is asking comes before what is asked: a blocked person is refused whatever the method")
    void checkedBeforeTheMethod() throws Exception {
        when(registry.getHumanStatus("sub-9")).thenReturn("BLOCKED");
        assertThat(send(personSignIn("sub-9", "amit"), "tasks/get").path("error").path("code").asInt())
                .isEqualTo(GatewayErrorCode.HUMAN_BLOCKED.getCode());
    }

    @Test
    @DisplayName("the door's earlier checks keep their place: a pass shown by another agent, and a tenant that can't be "
            + "decided, are answered as before, without looking the person up")
    void earlierChecksFirst() throws Exception {
        when(registry.getHumanStatus("sub-9")).thenReturn("BLOCKED");
        MockHttpServletRequest bound = agentPass("sub-9", "jti-x");
        @SuppressWarnings("unchecked")
        Map<String, Object> claims = (Map<String, Object>) bound.getAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS);
        claims.put("cnf", Map.of("workload_id", "news"));
        assertThat(send(bound, "message/send").path("error").path("code").asInt())
                .isEqualTo(GatewayErrorCode.SENDER_CONSTRAINT_VIOLATION.getCode());

        when(tenants.decide(any(HttpServletRequest.class))).thenReturn(new TenantResolver.Decision(null,
                TenantResolver.Source.SIGN_IN, GatewayErrorCode.TENANT_UNKNOWN, "no tenant for this issuer"));
        assertThat(send(personSignIn("sub-9", "amit"), "message/send").path("error").path("code").asInt())
                .isEqualTo(GatewayErrorCode.TENANT_UNKNOWN.getCode());

        verify(registry, never()).getHumanStatus(anyString());
        verify(spine, never()).handle(any());
    }

    @Test
    @DisplayName("a refused handover is handed on to be shown on the person's own request as not run, with the skill "
            + "the message names and the refusal's code")
    void refusedHandover_filedOnTheRequest() throws Exception {
        when(revocations.isRevoked("jti-advisor")).thenReturn(true);
        when(verifier.verify(any(HttpServletRequest.class))).thenReturn(
                new AgentAssertionVerifier.VerifiedAgent("advisor", List.of("agent"), List.of()));
        MockHttpServletRequest req = agentPass("sub-9", "jti-advisor");

        send(req, "message/send");

        verify(steps).refused(same((Map<?, ?>) req.getAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS)),
                eq("https://gateway.local/sts/" + TENANT), eq(TENANT), eq(CapabilityType.SKILL),
                eq("market-data.quote"), eq(GatewayErrorCode.TOKEN_REVOKED));

        when(registry.getHumanStatus("sub-9")).thenReturn("BLOCKED");
        when(revocations.isRevoked("jti-advisor")).thenReturn(false);
        send(agentPass("sub-9", "jti-advisor"), "message/send");
        verify(steps).refused(any(), any(), eq(TENANT), eq(CapabilityType.SKILL), eq("market-data.quote"),
                eq(GatewayErrorCode.HUMAN_BLOCKED));
    }

    @Test
    @DisplayName("a message naming no skill is shown as the one skill the gateway offers; a refused call that isn't a "
            + "handover, and a request that goes on, show nothing")
    void onlyRefusedHandovers() throws Exception {
        when(registry.getHumanStatus("sub-9")).thenReturn("BLOCKED");
        when(cards.singleSkillOrNull()).thenReturn("advisor.analyze");
        MockHttpServletRequest noSkill = personSignIn("sub-9", "amit");
        String body = "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"message/send\",\"params\":{\"message\":"
                + "{\"role\":\"user\",\"messageId\":\"m-1\",\"parts\":[{\"kind\":\"text\",\"text\":\"hi\"}]}}}";
        door.handle(body, noSkill);
        verify(steps).refused(any(), any(), eq(TENANT), eq(CapabilityType.SKILL), eq("advisor.analyze"),
                eq(GatewayErrorCode.HUMAN_BLOCKED));

        send(personSignIn("sub-9", "amit"), "tasks/get");
        verify(steps, times(1)).refused(any(), any(), any(), any(), any(), any());

        when(registry.getHumanStatus("sub-1")).thenReturn("APPROVED");
        send(personSignIn("sub-1", "amit"), "message/send");
        verify(steps, times(1)).refused(any(), any(), any(), any(), any(), any());
    }
}
