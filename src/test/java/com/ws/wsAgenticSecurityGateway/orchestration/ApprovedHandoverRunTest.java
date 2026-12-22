package com.ws.wsAgenticSecurityGateway.orchestration;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentReservation;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskRef;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import com.ws.wsAgenticSecurityGateway.intent.service.HoldService;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentFactsService;
import com.ws.wsAgenticSecurityGateway.orchestration.adapter.OboTokenHolder;
import com.ws.wsAgenticSecurityGateway.orchestration.adapter.PeerErrorReplyException;
import com.ws.wsAgenticSecurityGateway.orchestration.adapter.ProtocolAdapter;
import com.ws.wsAgenticSecurityGateway.orchestration.model.ApprovedCall;
import com.ws.wsAgenticSecurityGateway.orchestration.model.ApprovedRun;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityResult;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestContext;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import com.ws.wsAgenticSecurityGateway.pdp.service.CedarPolicyEngine;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyContextBuilder;
import com.ws.wsAgenticSecurityGateway.postprocessor.service.EgressClassificationService;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.AgentCardStates;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.CardSignature;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import com.ws.wsAgenticSecurityGateway.sts.model.ApprovalClaim;
import com.ws.wsAgenticSecurityGateway.sts.model.MintedToken;
import com.ws.wsAgenticSecurityGateway.sts.model.Principal;
import com.ws.wsAgenticSecurityGateway.sts.service.ActChainBuilder;
import com.ws.wsAgenticSecurityGateway.sts.service.HopTokenMinter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Build order step 87: work handed to another agent that a person approved runs once, like an approved tool call: the
 * asking agent and its profile are checked again, the receiving agent's card must still be read, the rules run on the
 * exact message, and the message goes with its own delegation token, cleared afterwards whatever happens. An error
 * reply from the other agent ends it as failed.
 */
class ApprovedHandoverRunTest {

    private static final String TENANT = "amitdev.local";
    private static final String SERVER = "refunds";
    private static final String SKILL = "refunds.refund";
    private static final String ORIGINAL = "refund";
    private static final UUID AGENT_ID = UUID.randomUUID();
    private static final Map<String, Object> MESSAGE = Map.of("input", "Refund EUR 1,500.00 for order 1042");

    private final CapabilityRegistryService registry = mock(CapabilityRegistryService.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final AgentRegistryService agents = mock(AgentRegistryService.class);
    private final AgentCapabilityFilterService profiles = mock(AgentCapabilityFilterService.class);
    private final CedarPolicyEngine engine = mock(CedarPolicyEngine.class);
    private final HopTokenMinter minter = mock(HopTokenMinter.class);
    private final IntentFactsService facts = mock(IntentFactsService.class);
    private final AgentCardStates cards = mock(AgentCardStates.class);
    private final ProtocolAdapter a2a = mock(ProtocolAdapter.class);
    private final AtomicReference<String> tokenAtSend = new AtomicReference<>();
    private HopOrchestrator orchestrator;
    private UUID taskId;
    private TaskState state;

    @BeforeEach
    void setUp() {
        when(a2a.protocol()).thenReturn("A2A");
        orchestrator = new HopOrchestrator(registry, audit, mock(InFlightRequestRegistry.class), new ObjectMapper(),
                agents, profiles, engine, mock(PolicyContextBuilder.class), List.of(a2a), minter,
                mock(ActChainBuilder.class), mock(EgressClassificationService.class));
        orchestrator.setIntentFactsService(facts);
        orchestrator.setHoldService(mock(HoldService.class));
        orchestrator.setAgentCardStates(cards);

        taskId = UUID.randomUUID();
        state = new TaskState(true, Instant.now().plusSeconds(900));
        doAnswer(inv -> {
            Hop hop = inv.getArgument(0);
            PolicyEvaluationRequest request = inv.getArgument(3);
            hop.setIntentReservation(new IntentReservation(taskId, state, "k", true, Map.of(), false, false, SKILL,
                    null));
            request.setCustomAttributes(new HashMap<>(Map.of(IntentFacts.TASK_VALID, true, IntentFacts.TASK_ID,
                    taskId.toString())));
            return null;
        }).when(facts).applyForApprovedRun(any(), any(), any(), any(), any());
        GatewayAgentEntity billing = new GatewayAgentEntity();
        billing.setId(AGENT_ID);
        billing.setAgentName("billing");
        billing.setStatus("ACTIVE");
        billing.setApprovalStatus("APPROVED");
        when(agents.getAgent(AGENT_ID)).thenReturn(Optional.of(billing));
        when(agents.findAgentsByName("billing")).thenReturn(List.of(billing));
        when(profiles.isCapabilityAllowed(AGENT_ID, SKILL, "SKILL")).thenReturn(true);
        when(registry.lookupByPublicName(SKILL)).thenReturn(Optional.of(CapabilityDescriptor.builder()
                .publicName(SKILL).originalName(ORIGINAL).serverConfigName(SERVER).protocol("A2A")
                .type(CapabilityDescriptor.CapabilityType.SKILL).build()));
        when(engine.evaluate(any(), any(), any(), any())).thenReturn(PolicyEvaluationResult.allow(Set.of("permit"),
                1L));
        when(cards.forSkill(SKILL)).thenReturn(Optional.empty());
        when(a2a.isTargetConnected(SERVER)).thenReturn(true);
        when(minter.mintForHop(any(), any(), any(), any(), any(), anyInt())).thenReturn(new MintedToken("obo-token",
                "jti", "kid", "ES256", "iss", "sub", SERVER, "s", Instant.now(), Instant.now().plusSeconds(60),
                Map.of()));
        when(a2a.invokeSkill(any(), any(), anyString(), any(), anyInt())).thenAnswer(inv -> {
            tokenAtSend.set(OboTokenHolder.get());
            return CapabilityResult.ok(null, "refund done", "refund done", 1, "TEXT");
        });
        TenantContext.set("caller-tenant");
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
        OboTokenHolder.clear();
    }

    private ApprovedCall call() {
        ActChain chain = new ActChain(List.of(Principal.human("sub-1", "person", "https://idp", true),
                Principal.agent("id-billing", "billing", "KEYCLOAK", true)));
        PolicyEvaluationRequest request = PolicyEvaluationRequest.builder().agentName("billing")
                .action("skillInvocation").resourceName(SKILL).serverName(SERVER).arguments(MESSAGE)
                .actChain(chain.toClaim()).build();
        return new ApprovedCall(UUID.randomUUID(), TENANT, new TaskRef(taskId, "s256"), SKILL, SERVER, ORIGINAL, "A2A",
                AGENT_ID, "session-1", chain, request, List.of("intent-handover-ask"), "trace-held", "corr-held");
    }

    private ApprovedRun run(Hop hop) {
        return orchestrator.runApproved(call(), hop, () -> true);
    }

    private static Hop hop() {
        return new Hop(CapabilityType.SKILL, SKILL, MESSAGE, null, RequestContext.empty());
    }

    @Test
    @DisplayName("an approved handover: the same message, once, with its own delegation token, cleared afterwards")
    void runsOnceWithItsToken() {
        Hop hop = hop();
        ApprovedRun r = run(hop);
        assertThat(r.outcome()).isEqualTo(ApprovedRun.Outcome.DONE);
        assertThat(r.result().fullText()).isEqualTo("refund done");
        verify(profiles).isCapabilityAllowed(AGENT_ID, SKILL, "SKILL");
        verify(a2a).invokeSkill(eq(hop), any(), anyString(), any(), anyInt());
        verify(a2a, never()).callApprovedTool(any(), any(), any(), any(), anyInt());
        verify(a2a).applyCredentials(eq(hop), anyString());
        assertThat(tokenAtSend.get()).as("sent with its own token").isEqualTo("obo-token");
        assertThat(OboTokenHolder.get()).as("and cleared after").isNull();
        assertThat(hop.dispatched()).isTrue();
        assertThat(hop.arguments()).isEqualTo(MESSAGE);
        verify(engine).evaluate(eq(TENANT), any(), eq(CedarPolicyEngine.RuleView.FULL), any());
    }

    @Test
    @DisplayName("build order step 89: once its claim is won, the run's token names the card and the exact call "
            + "approved on it, and ends two minutes later; a run that lost its claim, or a call with no approved "
            + "fingerprint, names none")
    void approvalSealedOnceClaimed() {
        String mac = "A".repeat(43);
        AtomicReference<ApprovalClaim.Value> atMint = new AtomicReference<>();
        when(minter.mintForHop(any(), any(), any(), any(), any(), anyInt())).thenAnswer(inv -> {
            atMint.set(((Hop) inv.getArgument(0)).approval());
            return new MintedToken("obo-token", "jti", "kid", "ES256", "iss", "sub", SERVER, "s", Instant.now(),
                    Instant.now().plusSeconds(60), Map.of());
        });
        ApprovedCall call = call();
        Hop hop = hop();
        hop.setApprovedCallMac(mac);
        long before = Instant.now().getEpochSecond();
        assertThat(orchestrator.runApproved(call, hop, () -> true).outcome()).isEqualTo(ApprovedRun.Outcome.DONE);
        assertThat(atMint.get()).as("sealed before the token is minted").isNotNull();
        assertThat(atMint.get().ref()).isEqualTo(call.holdId());
        assertThat(atMint.get().call()).isEqualTo(mac);
        assertThat(atMint.get().until()).isBetween(before + 120, Instant.now().getEpochSecond() + 120);
        assertThat(hop.approvalCarried()).as("its own run, not one it was caused by").isFalse();

        Hop lost = hop();
        lost.setApprovedCallMac(mac);
        assertThat(orchestrator.runApproved(call(), lost, () -> false).outcome())
                .isEqualTo(ApprovedRun.Outcome.NOT_CLAIMED);
        assertThat(lost.approval()).isNull();

        Hop none = hop();
        orchestrator.runApproved(call(), none, () -> true);
        assertThat(none.approval()).isNull();

        Hop broken = hop();
        broken.setApprovedCallMac("not a fingerprint");
        assertThat(orchestrator.runApproved(call(), broken, () -> true).outcome())
                .as("runs, naming no approval").isEqualTo(ApprovedRun.Outcome.DONE);
        assertThat(broken.approval()).isNull();
    }

    @Test
    @DisplayName("the other agent answering with an error: it ran and failed; the token is cleared all the same")
    void errorReplyFails() {
        when(a2a.invokeSkill(any(), any(), anyString(), any(), anyInt())).thenAnswer(inv -> {
            tokenAtSend.set(OboTokenHolder.get());
            throw new PeerErrorReplyException("the agent answered with an error");
        });
        ApprovedRun r = run(hop());
        assertThat(r.outcome()).isEqualTo(ApprovedRun.Outcome.FAILED);
        assertThat(r.code()).isEqualTo("TOOL_ERROR");
        assertThat(tokenAtSend.get()).isEqualTo("obo-token");
        assertThat(OboTokenHolder.get()).isNull();
    }

    @Test
    @DisplayName("not run, nothing sent: the receiving agent's card no longer read, the asking agent no longer allowed "
            + "to hand work to it, or what the other agent does changed")
    void refusedBeforeSending() {
        CapabilityDescriptor skill = registry.lookupByPublicName(SKILL).orElseThrow();
        when(cards.forSkill(SKILL)).thenReturn(Optional.of(new AgentCardStates.CardState(TENANT, "refunds",
                AgentCardStates.State.REJECTED, CardSignature.unsigned(), 1, null, Instant.now(), "bad signature", 1,
                null)));
        when(registry.lookupByPublicName(SKILL)).thenReturn(Optional.empty()); // a rejected card's skills are gone
        ApprovedRun card = run(hop());
        assertThat(card.code()).isEqualTo("AGENT_CARD");
        assertThat(card.reason()).isEqualTo("The assistant this was handed to can't be checked right now, so it won't "
                + "run.");

        when(cards.forSkill(SKILL)).thenReturn(Optional.empty());
        when(registry.lookupByPublicName(SKILL)).thenReturn(Optional.of(skill));
        when(profiles.isCapabilityAllowed(AGENT_ID, SKILL, "SKILL")).thenReturn(false);
        ApprovedRun profile = run(hop());
        assertThat(profile.code()).isEqualTo("PROFILE");
        assertThat(profile.reason()).isEqualTo("The assistant that asked for this may no longer hand work to that "
                + "assistant.");

        when(profiles.isCapabilityAllowed(AGENT_ID, SKILL, "SKILL")).thenReturn(true);
        when(registry.lookupByPublicName(SKILL)).thenReturn(Optional.of(CapabilityDescriptor.builder()
                .publicName(SKILL).originalName(ORIGINAL).serverConfigName(SERVER).protocol("A2A")
                .type(CapabilityDescriptor.CapabilityType.TOOL).build()));
        ApprovedRun changed = run(hop());
        assertThat(changed.code()).isEqualTo("TOOL_CHANGED");
        assertThat(changed.reason()).isEqualTo("What the other assistant does changed since this was held, so it "
                + "won't run.");

        verify(minter, never()).mintForHop(any(), any(), any(), any(), any(), anyInt());
        verify(a2a, never()).invokeSkill(any(), any(), any(), any(), anyInt());
    }
}
