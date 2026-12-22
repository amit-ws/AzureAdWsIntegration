package com.ws.wsAgenticSecurityGateway.protocol.a2a.inbound;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCard;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldKind;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;
import com.ws.wsAgenticSecurityGateway.intent.service.DoorChecks;
import com.ws.wsAgenticSecurityGateway.intent.service.DoorRefusalSteps;
import com.ws.wsAgenticSecurityGateway.intent.service.HoldService;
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
import org.a2aproject.sdk.spec.Message;
import org.a2aproject.sdk.spec.MessageSendParams;
import org.a2aproject.sdk.spec.Task;
import org.a2aproject.sdk.spec.TaskState;
import org.a2aproject.sdk.spec.TextPart;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Build order step 87: work handed to another agent that waits for the person. The asking agent gets an auth-required
 * task named by the hold it waits on, and reads how it went later on its own credential: only its own handover, in its
 * own tenant; any other id reads as no such task.
 */
class A2aHandoverTaskTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String TENANT = "amitdev.local";
    private static final UUID HOLD = UUID.fromString("0f8c3a52-6e1b-4b8e-9d0a-2b6a3c1d4e5f");
    private static final Instant NOW = Instant.parse("2026-12-22T10:00:00Z");

    private static MessageSendParams params(String contextId) {
        Message message = Message.builder().role(Message.Role.ROLE_USER).messageId("m-1").contextId(contextId)
                .parts(List.of(new TextPart("refund order 1042"))).build();
        return new MessageSendParams(message, null, null);
    }

    private static String text(Task t) {
        return ((TextPart) t.status().message().parts().get(0)).text();
    }

    private static StoredHold hold(HoldStatus status, Instant expiresAt, String sessionId) {
        HoldEnvelope env = new HoldEnvelope(5, HOLD.toString(), TENANT, new HoldEnvelope.Task(UUID.randomUUID()
                .toString(), "s256"), new HoldEnvelope.Owner("sub-1", "https://idp"), "CALL", "HANDOVER",
                List.of("HANDOVER"), List.of("intent-handover-ask"), "work handed to another agent",
                new HoldEnvelope.Capability("SKILL", "refunds.refund", "refunds", "refund", "A2A"),
                new HoldEnvelope.Actor("billing", "agent-1", sessionId, false, "spiffe://demo/billing"),
                new HoldEnvelope.Call("mac", "args-mac", "pdp-mac"), null, null, null, "corr-1", null, null,
                NOW.getEpochSecond(), NOW.getEpochSecond() + 600);
        return new StoredHold(HOLD, HoldKind.CALL, HoldCard.HANDOVER, status, UUID.randomUUID(), "mac",
                "refunds.refund", TENANT, expiresAt, env);
    }

    @Test
    @DisplayName("a handover that waits: an auth-required task named by its hold, in the caller's conversation, with "
            + "the gateway's words; any other refusal is a failed task as before")
    void waitingIsAuthRequired() {
        String words = "[-33020] Waiting for approval: skill 'refunds.refund' on server 'refunds' (ref " + HOLD + ")";
        Task task = A2aMessageMapper.toTask(params("ctx-1"), CapabilityResult.waiting(words, HOLD,
                String.format(A2aMessageMapper.HANDOVER_WAITING, HOLD)));
        assertThat(task.id()).isEqualTo(HOLD.toString());
        assertThat(task.contextId()).isEqualTo("ctx-1");
        assertThat(task.status().state()).isEqualTo(TaskState.TASK_STATE_AUTH_REQUIRED);
        assertThat(text(task)).isEqualTo("Waiting for the person's approval (ref " + HOLD + "). It runs once if they "
                + "approve, and the result goes to them. Do not send it again.");
        assertThat(task.artifacts()).isNullOrEmpty();

        Task noContext = A2aMessageMapper.toTask(params(null), CapabilityResult.waiting(words, HOLD, null));
        assertThat(noContext.contextId()).isNotBlank();
        assertThat(noContext.status().state()).isEqualTo(TaskState.TASK_STATE_AUTH_REQUIRED);

        Task refused = A2aMessageMapper.toTask(params("ctx-1"), CapabilityResult.error("[-33001] Policy violation"));
        assertThat(refused.status().state()).isEqualTo(TaskState.TASK_STATE_FAILED);
        assertThat(refused.id()).isNotEqualTo(HOLD.toString());
    }

    @Test
    @DisplayName("how a handover went, read back: waiting, running, done, failed, declined, nobody answered in time, "
            + "the request ended; only its status, never its result")
    void statesReadBack() {
        Instant later = NOW.plusSeconds(600);
        Map<HoldStatus, TaskState> expected = Map.of(HoldStatus.APPROVED, TaskState.TASK_STATE_WORKING,
                HoldStatus.EXECUTING, TaskState.TASK_STATE_WORKING, HoldStatus.DONE, TaskState.TASK_STATE_COMPLETED,
                HoldStatus.FAILED, TaskState.TASK_STATE_FAILED, HoldStatus.OUTCOME_UNKNOWN, TaskState.TASK_STATE_FAILED,
                HoldStatus.REJECTED, TaskState.TASK_STATE_REJECTED, HoldStatus.EXPIRED, TaskState.TASK_STATE_CANCELED,
                HoldStatus.CANCELLED, TaskState.TASK_STATE_CANCELED);
        for (Map.Entry<HoldStatus, TaskState> e : expected.entrySet()) {
            Task t = A2aMessageMapper.handoverTask(hold(e.getKey(), later, "session-9"), NOW);
            assertThat(t.status().state()).as(e.getKey().name()).isEqualTo(e.getValue());
            assertThat(t.id()).isEqualTo(HOLD.toString());
            assertThat(t.contextId()).isEqualTo("session-9");
            assertThat(t.artifacts()).as("never the result").isNullOrEmpty();
        }
        Task waiting = A2aMessageMapper.handoverTask(hold(HoldStatus.PENDING, later, "session-9"), NOW);
        assertThat(waiting.status().state()).isEqualTo(TaskState.TASK_STATE_AUTH_REQUIRED);
        assertThat(text(waiting)).isEqualTo(String.format(A2aMessageMapper.HANDOVER_WAITING, HOLD));
        Task lapsed = A2aMessageMapper.handoverTask(hold(HoldStatus.PENDING, NOW, null), NOW);
        assertThat(lapsed.status().state()).as("past its expiry").isEqualTo(TaskState.TASK_STATE_CANCELED);
        assertThat(text(lapsed)).isEqualTo(A2aMessageMapper.HANDOVER_EXPIRED);
        assertThat(lapsed.contextId()).as("no conversation recorded").isEqualTo(HOLD.toString());
        assertThat(text(A2aMessageMapper.handoverTask(hold(HoldStatus.DONE, later, " "), NOW)))
                .isEqualTo(A2aMessageMapper.HANDOVER_DONE);
        assertThat(text(A2aMessageMapper.handoverTask(hold(HoldStatus.REJECTED, later, null), NOW)))
                .isEqualTo(A2aMessageMapper.HANDOVER_DECLINED);
        assertThat(text(A2aMessageMapper.handoverTask(hold(HoldStatus.CANCELLED, later, null), NOW)))
                .isEqualTo(A2aMessageMapper.HANDOVER_ENDED);
    }

    // ── The door: tasks/get ───────────────────────────────────────────────────────────────────────────────

    private final HopOrchestrator spine = mock(HopOrchestrator.class);
    private final WorkloadIdentitySource workloads = mock(WorkloadIdentitySource.class);
    private final TenantResolver tenants = mock(TenantResolver.class);
    private final AgentAssertionVerifier verifier = mock(AgentAssertionVerifier.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final AgentRegistryService registry = mock(AgentRegistryService.class);
    private final StsRevocationService revocations = mock(StsRevocationService.class);
    private final HoldService holds = mock(HoldService.class);
    private final A2aInboundController door = new A2aInboundController(spine, mock(A2aAgentCardService.class),
            workloads, tenants, verifier, JSON, audit, ClientAddress.loopbackOnly(),
            new DoorChecks(verifier, registry, audit, revocations), mock(DoorRefusalSteps.class));

    @BeforeEach
    void setUp() {
        when(tenants.decide(any(HttpServletRequest.class)))
                .thenReturn(new TenantResolver.Decision(TENANT, TenantResolver.Source.SIGN_IN, null, null));
        when(workloads.resolve(any())).thenReturn(WorkloadIdentity.ANONYMOUS);
        when(registry.getHumanStatus(anyString())).thenReturn("APPROVED");
        door.setHoldService(holds);
    }

    /** A pass the gateway issued to the billing agent for a person's request. */
    private static MockHttpServletRequest billingPass() {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/a2a");
        req.setAttribute(GatewayOAuth2Filter.ATTR_SUBJECT, "sub-1");
        req.setAttribute(GatewayOAuth2Filter.ATTR_JTI, "jti-billing");
        req.setAttribute(GatewayOAuth2Filter.ATTR_TOKEN_TYPE, "HUMAN_DELEGATED");
        Map<String, Object> claims = new HashMap<>();
        claims.put("sub", "sub-1");
        claims.put("act_chain", List.of(Map.of("id", "sub-1", "type", "human", "verified", true),
                Map.of("id", "billing", "type", "agent", "verified", true, "workload_id", "billing")));
        req.setAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS, claims);
        req.setAttribute(GatewayOAuth2Filter.ATTR_ISSUER, "https://gateway.local/sts/" + TENANT);
        return req;
    }

    private JsonNode taskGet(MockHttpServletRequest req, String id) throws Exception {
        String body = "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tasks/get\",\"params\":{\"id\":" + JSON
                .writeValueAsString(id) + "}}";
        return JSON.readTree(door.handle(body, req));
    }

    @Test
    @DisplayName("the agent that handed the work over reads it on its own verified identity: the task itself, as A2A's "
            + "task read answers; the door never reaches an agent for it")
    void ownHandoverRead() throws Exception {
        when(verifier.verify(any(HttpServletRequest.class))).thenReturn(
                new AgentAssertionVerifier.VerifiedAgent("billing", List.of("agent"), List.of()));
        when(holds.handoverFor(HOLD, TENANT, "billing")).thenReturn(Optional.of(hold(HoldStatus.PENDING,
                Instant.now().plusSeconds(600), "session-9")));

        JsonNode answer = taskGet(billingPass(), HOLD.toString());

        assertThat(answer.has("error")).isFalse();
        JsonNode task = answer.path("result");
        assertThat(task.has("task")).as("not wrapped").isFalse();
        assertThat(task.path("id").asText()).isEqualTo(HOLD.toString());
        assertThat(task.path("contextId").asText()).isEqualTo("session-9");
        assertThat(task.path("status").path("state").asText()).isEqualTo("TASK_STATE_AUTH_REQUIRED");
        assertThat(task.path("status").path("message").path("role").asText()).isEqualTo("agent");
        assertThat(task.path("status").path("message").path("parts").get(0).path("text").asText())
                .contains("ref " + HOLD);
        verify(spine, never()).handle(any(Hop.class));
    }

    @Test
    @DisplayName("any id that isn't the caller's own handover reads as no such task: another agent's, none proved, not "
            + "an id, unknown, or no holds at all")
    void othersReadAsNotFound() throws Exception {
        when(holds.handoverFor(any(), any(), any())).thenReturn(Optional.empty());
        when(verifier.verify(any(HttpServletRequest.class))).thenReturn(
                new AgentAssertionVerifier.VerifiedAgent("refunds", List.of("agent"), List.of()));
        assertThat(taskGet(billingPass(), HOLD.toString()).path("error").path("code").asInt()).isEqualTo(-32001);
        verify(holds).handoverFor(eq(HOLD), eq(TENANT), eq("refunds"));
        assertThat(taskGet(billingPass(), "not-an-id").path("error").path("message").asText())
                .isEqualTo("Task not found");

        when(verifier.verify(any(HttpServletRequest.class))).thenReturn(null);
        when(holds.handoverFor(eq(HOLD), any(), any())).thenReturn(Optional.of(hold(HoldStatus.PENDING,
                Instant.now().plusSeconds(600), null)));
        MockHttpServletRequest person = new MockHttpServletRequest("POST", "/a2a");
        person.setAttribute(GatewayOAuth2Filter.ATTR_SUBJECT, "sub-1");
        person.setAttribute(GatewayOAuth2Filter.ATTR_TOKEN_TYPE, "HUMAN_DELEGATED");
        person.setAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS, new HashMap<>(Map.of("sub", "sub-1")));
        assertThat(taskGet(person, HOLD.toString()).path("error").path("code").asInt())
                .as("no agent identity proved").isEqualTo(-32001);

        door.setHoldService(null);
        when(verifier.verify(any(HttpServletRequest.class))).thenReturn(
                new AgentAssertionVerifier.VerifiedAgent("billing", List.of("agent"), List.of()));
        assertThat(taskGet(billingPass(), HOLD.toString()).path("error").path("code").asInt())
                .as("task checks not on").isEqualTo(-32001);
        verify(spine, never()).handle(any(Hop.class));
    }

    @Test
    @DisplayName("the identity the door checked rides on the request for the step, so a handover that waits records "
            + "who asked; a call with none proved records none")
    void presenterRecorded() throws Exception {
        when(spine.handle(any(Hop.class))).thenReturn(CapabilityResult.ok(Map.of("x", 1), "w", "w", 1, "X"));
        when(verifier.verify(any(HttpServletRequest.class))).thenReturn(
                new AgentAssertionVerifier.VerifiedAgent("billing", List.of("agent"), List.of()));
        MockHttpServletRequest req = billingPass();
        door.handle("{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"message/send\",\"params\":{\"message\":{\"role\":"
                + "\"user\",\"messageId\":\"m-1\",\"parts\":[{\"kind\":\"text\",\"text\":\"refund order 1042\"}],"
                + "\"metadata\":{\"skillId\":\"refunds.refund\"}}}}", req);
        assertThat(req.getAttribute(A2aRequestContextFactory.PRESENTER_ATTR)).isEqualTo("billing");

        when(verifier.verify(any(HttpServletRequest.class))).thenReturn(null);
        MockHttpServletRequest unproved = new MockHttpServletRequest("POST", "/a2a");
        unproved.setAttribute(GatewayOAuth2Filter.ATTR_SUBJECT, "sub-1");
        unproved.setAttribute(GatewayOAuth2Filter.ATTR_TOKEN_TYPE, "HUMAN_DELEGATED");
        unproved.setAttribute(GatewayOAuth2Filter.ATTR_RAW_CLAIMS, new HashMap<>(Map.of("sub", "sub-1")));
        unproved.setAttribute(A2aRequestContextFactory.PRESENTER_ATTR, null);
        door.handle("{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"message/send\",\"params\":{\"message\":{\"role\":"
                + "\"user\",\"messageId\":\"m-2\",\"parts\":[{\"kind\":\"text\",\"text\":\"hi\"}]}}}", unproved);
        assertThat(unproved.getAttribute(A2aRequestContextFactory.PRESENTER_ATTR)).isNull();
    }
}
