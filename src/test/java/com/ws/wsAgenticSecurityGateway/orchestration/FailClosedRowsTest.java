package com.ws.wsAgenticSecurityGateway.orchestration;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.audit.service.AuditGapTracker;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentReservation;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskRef;
import com.ws.wsAgenticSecurityGateway.intent.service.HoldService;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentFactsService;
import com.ws.wsAgenticSecurityGateway.intent.service.StepWords;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskStep;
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
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import com.ws.wsAgenticSecurityGateway.sts.model.Principal;
import com.ws.wsAgenticSecurityGateway.sts.service.ActChainBuilder;
import com.ws.wsAgenticSecurityGateway.sts.service.HopTokenMinter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.slf4j.MDC;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * A step refused because its permission check failed is recorded like any other refused step (M0b): one check record
 * and one decision record, a refusal decided by the failure ({@code EVAL_ERROR}), so the person's step list says the
 * gateway couldn't finish checking it. On every path (tool, skill, prompt, resource, the run of an approved call) the
 * caller is told the same plain sentence, never the failure's own text. Refusals made on purpose keep their own words,
 * and a check that had already decided the step keeps its decision.
 */
class FailClosedRowsTest {

    private static final String SECRET = "jdbc password=hunter2 at 10.0.0.5";
    private static final String REASON = HopOrchestrator.FAIL_CLOSED_REASON;

    private final CapabilityRegistryService registry = mock(CapabilityRegistryService.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final AgentRegistryService agents = mock(AgentRegistryService.class);
    private final AgentCapabilityFilterService profiles = mock(AgentCapabilityFilterService.class);
    private final CedarPolicyEngine engine = mock(CedarPolicyEngine.class);
    private final PolicyContextBuilder builder = mock(PolicyContextBuilder.class);
    private final ActChainBuilder chains = mock(ActChainBuilder.class);
    private HopOrchestrator orchestrator;

    @BeforeEach
    void setUp() {
        orchestrator = new HopOrchestrator(registry, audit, mock(InFlightRequestRegistry.class), new ObjectMapper(),
                agents, profiles, engine, builder, List.of(), mock(HopTokenMinter.class), chains,
                mock(EgressClassificationService.class));
        when(chains.fromTransportContext(any(), any())).thenReturn(new ActChain(List.of()));
        PolicyEvaluationRequest request = PolicyEvaluationRequest.builder().agentName("advisor").build();
        when(builder.buildForToolCall(any(), any(), any(), any(), any(), any(), any(), any())).thenReturn(request);
        when(builder.buildForSkillInvocation(any(), any(), any(), any(), any(), any(), any(), any())).thenReturn(request);
        when(builder.buildForPromptGet(any(), any(), any(), any(), any(), any(), any(), any())).thenReturn(request);
        when(builder.buildForResourceRead(any(), any(), any(), any(), any(), any(), any(), any())).thenReturn(request);
        when(engine.evaluate(any(), any(), any(), any())).thenReturn(PolicyEvaluationResult.allow(Set.of("p"), 1L));
        for (CapabilityType t : CapabilityType.stepKinds()) {
            String name = name(t);
            when(registry.lookupByPublicName(name)).thenReturn(Optional.of(CapabilityDescriptor.builder()
                    .publicName(name).originalName("original").serverConfigName("server").resourceUri("file://r")
                    .type(CapabilityDescriptor.CapabilityType.valueOf(t.name())).build()));
        }
        MDC.clear();
    }

    @AfterEach
    void tearDown() {
        MDC.clear();
    }

    private static String name(CapabilityType t) {
        return "server_" + t.name().toLowerCase();
    }

    private static Hop hop(CapabilityType t) {
        return new Hop(t, name(t), Map.of("symbol", "TSLA"), t == CapabilityType.RESOURCE ? "file://r" : null,
                RequestContext.empty());
    }

    private static String action(CapabilityType t) {
        return switch (t) {
            case TOOL -> "toolCall";
            case SKILL -> "skillInvocation";
            case PROMPT -> "promptGet";
            case RESOURCE -> "resourceRead";
            case RESOURCE_TEMPLATE -> throw new IllegalArgumentException("not a step kind");
        };
    }

    /** What the caller sees: an error result's text, or the message of what was thrown. */
    private String refusal(Hop h) {
        try {
            CapabilityResult r = orchestrator.handle(h);
            assertThat(r.error()).as("refused, never run").isTrue();
            return r.summary();
        } catch (StepRefusedException e) {
            return e.getMessage();
        }
    }

    /** The one check record and the one decision record of a step refused by a failed check. */
    private void recordedAsFailClosed(CapabilityType t, Object checkInput) {
        verify(audit, times(1)).auditPdpEvaluationRequested(any(), any(), any(), eq(name(t)), eq(action(t)),
                any(), eq(checkInput), any(), any(), any(), any());
        ArgumentCaptor<Object> context = ArgumentCaptor.forClass(Object.class);
        verify(audit, times(1)).auditPdpDecisionRendered(any(), any(), any(), eq(name(t)), eq(action(t)), eq("DENY"),
                eq("EVAL_ERROR"), eq(REASON), any(), context.capture(), anyLong(), any(), any(), any(), any());
        assertThat(context.getValue()).isInstanceOfSatisfying(PolicyEvaluationResult.class, r -> {
            assertThat(r.isHasErrors()).isTrue();
            assertThat(r.decidedBy()).isEqualTo("EVAL_ERROR");
            assertThat(r.getDiagnostics()).as("no internal text in the record either").isNull();
        });
    }

    // ── A failure before the check was recorded ───────────────────────────────────────────────────────

    @Test
    @DisplayName("the request can't be built: on every path, one check record (with nothing to show) and one refusal "
            + "decided by the failure; the caller is told plainly, never the failure's text")
    void requestFails() {
        IllegalStateException boom = new IllegalStateException(SECRET);
        when(builder.buildForToolCall(any(), any(), any(), any(), any(), any(), any(), any())).thenThrow(boom);
        when(builder.buildForSkillInvocation(any(), any(), any(), any(), any(), any(), any(), any())).thenThrow(boom);
        when(builder.buildForPromptGet(any(), any(), any(), any(), any(), any(), any(), any())).thenThrow(boom);
        when(builder.buildForResourceRead(any(), any(), any(), any(), any(), any(), any(), any())).thenThrow(boom);

        for (CapabilityType t : CapabilityType.stepKinds()) {
            Hop h = hop(t);
            String told = refusal(h);
            assertThat(told).as(t + ": the plain sentence").contains(REASON)
                    .contains(String.valueOf(GatewayErrorCode.PDP_DENIED.getCode())).doesNotContain("hunter2")
                    .doesNotContain("10.0.0.5").doesNotContain("Policy evaluation error");
            recordedAsFailClosed(t, Map.of());
            assertThat(h.policyDecision()).isEqualTo("DENY");
            assertThat(h.decidedBy()).isEqualTo("EVAL_ERROR");
            assertThat(StepWords.of(false, false, false, h.policyDecision(), h.decidedBy(), null, t, Map.of()))
                    .as("the person's step list").satisfies(o -> {
                        assertThat(o.status()).isEqualTo(TaskStep.Status.NOT_RUN);
                        assertThat(o.text()).isEqualTo("the gateway couldn't finish checking it");
                    });
        }
        verify(engine, never()).evaluate(any(), any(), any(), any());
    }

    @Test
    @DisplayName("the person's chain can't be read: the step is refused and recorded the same way (the chain is read "
            + "inside the check)")
    void chainFails() {
        when(chains.fromTransportContext(any(), any())).thenThrow(new IllegalArgumentException(SECRET));
        for (CapabilityType t : CapabilityType.stepKinds()) {
            String told = refusal(hop(t));
            assertThat(told).contains(REASON).doesNotContain("hunter2");
            recordedAsFailClosed(t, Map.of());
        }
    }

    // ── A failure after the check was recorded ────────────────────────────────────────────────────────

    @Test
    @DisplayName("the check itself fails after its request was recorded: that record isn't written twice, and the "
            + "refusal follows it")
    void evaluationFails() {
        when(engine.evaluate(any(), any(), any(), any())).thenThrow(new IllegalStateException(SECRET));
        for (CapabilityType t : CapabilityType.stepKinds()) {
            Hop h = hop(t);
            String told = refusal(h);
            assertThat(told).contains(REASON).doesNotContain("hunter2");
            ArgumentCaptor<Object> input = ArgumentCaptor.forClass(Object.class);
            verify(audit, times(1)).auditPdpEvaluationRequested(any(), any(), any(), eq(name(t)), eq(action(t)),
                    any(), input.capture(), any(), any(), any(), any());
            assertThat(input.getValue()).as("the request as built").isInstanceOf(PolicyEvaluationRequest.class);
            verify(audit, times(1)).auditPdpDecisionRendered(any(), any(), any(), eq(name(t)), eq(action(t)),
                    eq("DENY"), eq("EVAL_ERROR"), eq(REASON), any(), any(), anyLong(), any(), any(), any(), any());
            assertThat(h.policyRequested()).isTrue();
        }
    }

    @Test
    @DisplayName("M1: the engine reports its own failure (a refusal decided by the failure, whose reason holds the "
            + "failure's text): on every path, in Off and in On, the caller is told the plain sentence only")
    void engineReportsItsFailure() {
        // As CedarPolicyEngine builds it when its evaluator throws (fail-closed).
        PolicyEvaluationResult failed = PolicyEvaluationResult.builder().decision("DENY").matchedPolicies(Set.of())
                .reason("Policy evaluation error (fail-closed, denied): " + SECRET).decisionBasis("EVAL_ERROR")
                .evaluationDurationMs(1L).hasErrors(true).diagnostics(SECRET).build();
        when(engine.evaluate(any(), any(), any(), any())).thenReturn(failed);
        for (com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode mode : List.of(
                com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode.OFF,
                com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode.ON)) {
            orchestrator.setIntentModeSource(com.ws.wsAgenticSecurityGateway.support.Steps.modes(mode));
            for (CapabilityType t : CapabilityType.stepKinds()) {
                Hop h = hop(t);
                assertThat(refusal(h)).as("%s in %s", t, mode).contains(REASON).doesNotContain("hunter2")
                        .doesNotContain("10.0.0.5").doesNotContain("Policy evaluation error");
                assertThat(h.decidedBy()).isEqualTo("EVAL_ERROR");
            }
        }
    }

    @Test
    @DisplayName("a failure after the check decided keeps that decision: nothing is added, and the caller is still "
            + "told plainly")
    void decidedThenFails() {
        // The prompt path's decision record (in line for a step in On, build order step 56) failing for a reason
        // other than the record itself: the step fails closed after the decision.
        doThrow(new IllegalStateException(SECRET)).when(audit).recordPdpDecisionNow(any(), any(), any(), any(),
                any(), eq("promptGet"), any(), any(), any(), any(), any(), anyLong(), any(), any(), any(), any(),
                any());
        Hop h = hop(CapabilityType.PROMPT);
        assertThatThrownBy(() -> orchestrator.handle(h)).isInstanceOf(StepRefusedException.class)
                .hasMessage("[" + GatewayErrorCode.PDP_DENIED.getCode() + "] " + REASON);
        verify(audit, times(1)).recordPdpDecisionNow(any(), any(), any(), any(), any(), eq("promptGet"), eq("ALLOW"),
                any(), any(), any(), any(), anyLong(), any(), any(), any(), any(), any());
        verify(audit, never()).auditPdpDecisionRendered(any(), any(), any(), any(), any(), any(), eq("EVAL_ERROR"),
                any(), any(), any(), anyLong(), any(), any(), any(), any());
        assertThat(h.policyDecision()).as("the decision stands").isEqualTo("ALLOW");
    }

    // ── Refusals on purpose keep their words ──────────────────────────────────────────────────────────

    @Test
    @DisplayName("a prompt or resource a rule refuses: the rule's own words, one check and one decision, no failure "
            + "record")
    void ruleRefusals() {
        when(engine.evaluate(any(), any(), any(), any())).thenReturn(PolicyEvaluationResult.deny(Set.of("no-prompts"),
                "Prompts are off for this agent", 1L));
        for (CapabilityType t : List.of(CapabilityType.PROMPT, CapabilityType.RESOURCE)) {
            assertThatThrownBy(() -> orchestrator.handle(hop(t))).isInstanceOf(StepRefusedException.class)
                    .hasMessageStartingWith("[" + GatewayErrorCode.PDP_DENIED.getCode() + "] Policy violation: ")
                    .hasMessageNotContaining(REASON);
            // In line (build order step 56); a refusal stands even when its record is lost, so a loss is counted.
            verify(audit, times(1)).recordPdpDecisionNow(eq(AuditGapTracker.Reason.SAVE_FAILED), any(), any(), any(),
                    eq(name(t)), eq(action(t)), eq("DENY"), any(), any(), any(), any(), anyLong(), any(), any(), any(),
                    any(), isNull());
        }
        verify(audit, never()).auditPdpDecisionRendered(any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), anyLong(), any(), any(), any(), any());
    }

    // ── The run of an approved call ───────────────────────────────────────────────────────────────────

    private final UUID taskId = UUID.randomUUID();

    /** A held quote, approved; its facts still fit the request, so it reaches the re-check. */
    private ApprovedCall call() {
        ActChain chain = new ActChain(List.of(Principal.human("person-sub", "person", "idp", true),
                Principal.agent("id-advisor", "advisor", "KEYCLOAK", true)));
        PolicyEvaluationRequest request = PolicyEvaluationRequest.builder().agentName("advisor").action("toolCall")
                .resourceName(name(CapabilityType.TOOL)).build();
        request.setCustomAttributes(new java.util.HashMap<>(Map.of(IntentFacts.TASK_VALID, true, IntentFacts.TASK_ID,
                taskId.toString())));
        return new ApprovedCall(UUID.randomUUID(), "acme", new TaskRef(taskId, "s256"), name(CapabilityType.TOOL),
                "server", "original", "MCP", UUID.randomUUID(), "session-1", chain, request, List.of("ask-rule"),
                "trace-held", "corr-held");
    }

    private Hop approvedRunSetUp(IntentFactsService facts) {
        orchestrator.setIntentFactsService(facts);
        orchestrator.setHoldService(mock(HoldService.class));
        GatewayAgentEntity agent = mock(GatewayAgentEntity.class);
        when(agent.getApprovalStatus()).thenReturn("APPROVED");
        when(agents.getAgent(any())).thenReturn(Optional.of(agent));
        when(profiles.isCapabilityAllowed(any(), any(), any())).thenReturn(true);
        IntentReservation reserved = mock(IntentReservation.class);
        when(reserved.taskId()).thenReturn(taskId);
        Hop h = hop(CapabilityType.TOOL);
        h.setIntentReservation(reserved);
        return h;
    }

    @Test
    @DisplayName("an approved call whose re-check fails: not run, the person may try again, and the refusal is "
            + "recorded like any other")
    void approvedRunCheckFails() {
        IntentFactsService facts = mock(IntentFactsService.class);
        Hop h = approvedRunSetUp(facts);
        doThrow(new IllegalStateException(SECRET)).when(facts).applyForApprovedRun(any(), any(), any(), any(), any());
        ApprovedCall c = call();
        ApprovedRun r = orchestrator.runApproved(c, h, () -> true);

        assertThat(r.outcome()).isEqualTo(ApprovedRun.Outcome.NOT_RUN);
        assertThat(r.toString()).doesNotContain("hunter2");
        verify(audit, times(1)).auditPdpEvaluationRequested(any(), any(), any(), eq(name(CapabilityType.TOOL)),
                eq("toolCall"), any(), eq(c.request()), any(), any(), any(), any());
        verify(audit, times(1)).auditPdpDecisionRendered(any(), any(), any(), eq(name(CapabilityType.TOOL)),
                eq("toolCall"), eq("DENY"), eq("EVAL_ERROR"), eq(REASON), any(), any(), anyLong(), any(), any(),
                any(), any());
    }

    @Test
    @DisplayName("an approved call's re-check notes its decision on the step, like every other check")
    void approvedRunNotesDecision() {
        Hop h = approvedRunSetUp(mock(IntentFactsService.class));
        when(engine.evaluate(any(), any(), any(), any())).thenReturn(PolicyEvaluationResult.deny(Set.of("r"), 1L));
        ApprovedRun r = orchestrator.runApproved(call(), h, () -> true);
        assertThat(r.outcome()).isEqualTo(ApprovedRun.Outcome.NOT_RUN);
        assertThat(h.policyRequested()).isTrue();
        assertThat(h.policyDecision()).isEqualTo("DENY");
        assertThat(h.decidedBy()).isEqualTo("r");
        verify(audit, never()).auditPdpDecisionRendered(any(), any(), any(), any(), any(), any(), eq("EVAL_ERROR"),
                any(), any(), any(), anyLong(), any(), any(), any(), any());
    }
}
