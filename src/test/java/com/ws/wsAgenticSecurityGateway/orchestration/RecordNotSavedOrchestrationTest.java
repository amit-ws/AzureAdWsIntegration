package com.ws.wsAgenticSecurityGateway.orchestration;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.audit.service.AuditGapTracker;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.audit.service.RecordNotSavedException;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.mode.StepMode;
import com.ws.wsAgenticSecurityGateway.intent.service.HoldService;
import com.ws.wsAgenticSecurityGateway.orchestration.adapter.ProtocolAdapter;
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
import com.ws.wsAgenticSecurityGateway.sts.service.ActChainBuilder;
import com.ws.wsAgenticSecurityGateway.sts.service.HopTokenMinter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.MDC;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Build order step 56: a step the intent engine decides (its state is On) has its decision written before the gateway
 * acts on it. When that record can't be saved, a step that would have gone ahead or been held is refused with its own
 * code and nothing is sent; a refusal stands anyway. Off and Watch only keep their background record and act as before.
 */
class RecordNotSavedOrchestrationTest {

    private static final String LOST = "connection refused by db-host:5432";

    private final CapabilityRegistryService registry = mock(CapabilityRegistryService.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final AgentRegistryService agents = mock(AgentRegistryService.class);
    private final AgentCapabilityFilterService profiles = mock(AgentCapabilityFilterService.class);
    private final CedarPolicyEngine engine = mock(CedarPolicyEngine.class);
    private final PolicyContextBuilder builder = mock(PolicyContextBuilder.class);
    private final ActChainBuilder chains = mock(ActChainBuilder.class);
    private final ProtocolAdapter adapter = mock(ProtocolAdapter.class);
    private final HoldService holds = mock(HoldService.class);
    private HopOrchestrator orchestrator;

    @BeforeEach
    void setUp() {
        when(adapter.protocol()).thenReturn("MCP");
        when(adapter.isTargetConnected(any())).thenReturn(true);
        CapabilityResult sent = CapabilityResult.ok(Map.of(), "sent", 1, "text");
        when(adapter.callTool(any(), any(), any(), any(), anyInt())).thenReturn(sent);
        when(adapter.invokeSkill(any(), any(), any(), any(), anyInt())).thenReturn(sent);
        when(adapter.getPrompt(any())).thenReturn(sent);
        when(adapter.readResource(any(), any(), any(), anyInt())).thenReturn(sent);
        orchestrator = new HopOrchestrator(registry, audit, mock(InFlightRequestRegistry.class), new ObjectMapper(),
                agents, profiles, engine, builder, List.of(adapter), mock(HopTokenMinter.class), chains,
                mock(EgressClassificationService.class));
        orchestrator.setHoldService(holds);
        when(chains.fromTransportContext(any(), any())).thenReturn(new ActChain(List.of()));
        PolicyEvaluationRequest request = PolicyEvaluationRequest.builder().agentName("advisor").build();
        when(builder.buildForToolCall(any(), any(), any(), any(), any(), any(), any(), any())).thenReturn(request);
        when(builder.buildForSkillInvocation(any(), any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(request);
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

    private void recordsLost() {
        doThrow(new RecordNotSavedException("lost", new IllegalStateException(LOST))).when(audit)
                .recordPdpDecisionNow(any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any(),
                        anyLong(), any(), any(), any(), any(), any());
    }

    /** What the caller is told: an error result's text, or what was thrown, and whether the result was marked. */
    private String told(Hop h, boolean marked) {
        try {
            CapabilityResult r = orchestrator.handle(h);
            assertThat(r.error()).as("refused, never run").isTrue();
            assertThat(r.recordNotSaved()).as("marked for the client").isEqualTo(marked);
            return r.summary();
        } catch (StepRefusedException e) {
            return e.getMessage();
        }
    }

    private void nothingSent() {
        verify(adapter, never()).callTool(any(), any(), any(), any(), anyInt());
        verify(adapter, never()).invokeSkill(any(), any(), any(), any(), anyInt());
        verify(adapter, never()).getPrompt(any());
        verify(adapter, never()).readResource(any(), any(), any(), anyInt());
    }

    @Test
    @DisplayName("an allowed step in On whose decision can't be recorded: refused with its own code, nothing sent, "
            + "on every path, and the failure's own text never reaches the caller")
    void allowedRefused() {
        recordsLost();
        for (CapabilityType t : CapabilityType.stepKinds()) {
            Hop h = hop(t);
            String text = told(h, t == CapabilityType.TOOL || t == CapabilityType.SKILL);
            assertThat(text).startsWith("[" + GatewayErrorCode.RECORD_NOT_SAVED.getCode() + "]")
                    .contains("Nothing was sent").doesNotContain(LOST).doesNotContain("—");
            assertThat(h.recordNotSaved()).isTrue();
            assertThat(h.dispatched()).isFalse();
            verify(audit, times(1)).recordPdpDecisionNow(eq(AuditGapTracker.Reason.STEP_REFUSED), any(), any(),
                    any(), eq(name(t)), eq(action(t)), eq("ALLOW"), any(), any(), any(), any(), anyLong(), any(),
                    any(), any(), any(), any());
        }
        nothingSent();
        verify(audit, never()).auditPdpDecisionRendered(any(), any(), any(), any(), any(), any(), any(), any(), any(),
                any(), anyLong(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("a step the rules ask about, in On, whose decision can't be recorded: refused, no card is made")
    void askRefusedWithoutACard() {
        recordsLost();
        when(engine.evaluate(any(), any(), any(), any())).thenReturn(PolicyEvaluationResult.requireApproval(
                Set.of("ask-rule"), 1L));
        Hop h = hop(CapabilityType.TOOL);
        assertThat(told(h, true)).startsWith("[" + GatewayErrorCode.RECORD_NOT_SAVED.getCode() + "]");
        assertThat(h.recordNotSaved()).isTrue();
        verify(audit).recordPdpDecisionNow(eq(AuditGapTracker.Reason.STEP_REFUSED), any(), any(), any(), any(),
                any(), eq("REQUIRE_APPROVAL"), any(), any(), any(), any(), anyLong(), any(), any(), any(), any(),
                any());
        verify(holds, never()).hold(any());
        nothingSent();
    }

    @Test
    @DisplayName("a refusal in On whose record can't be saved stands, with the rule's own words; the loss is counted "
            + "as a lost record, not a refused step")
    void refusalStands() {
        recordsLost();
        when(engine.evaluate(any(), any(), any(), any())).thenReturn(PolicyEvaluationResult.deny(Set.of("no"),
                "Not for this agent", 1L));
        for (CapabilityType t : CapabilityType.stepKinds()) {
            Hop h = hop(t);
            assertThat(told(h, false)).startsWith("[" + GatewayErrorCode.PDP_DENIED.getCode() + "]");
            assertThat(h.recordNotSaved()).isFalse();
            verify(audit).recordPdpDecisionNow(eq(AuditGapTracker.Reason.SAVE_FAILED), any(), any(), any(),
                    eq(name(t)), eq(action(t)), eq("DENY"), any(), any(), any(), any(), anyLong(), any(), any(),
                    any(), any(), any());
        }
        nothingSent();
    }

    @Test
    @DisplayName("Off and Watch only: the decision is still written in the background and the step acts as before, "
            + "even when that write fails")
    void offAndWatchUnchanged() {
        doThrow(new IllegalStateException(LOST)).when(audit).auditPdpDecisionRendered(any(), any(), any(), any(),
                any(), any(), any(), any(), any(), any(), anyLong(), any(), any(), any(), any());
        Hop off = hop(CapabilityType.TOOL);
        off.stampMode(new StepMode("acme", IntentMode.OFF, 1L, StepMode.Source.STORED));
        CapabilityResult r = orchestrator.handle(off);
        assertThat(r.error()).isFalse();
        assertThat(off.recordNotSaved()).isFalse();
        verify(adapter).callTool(eq(off), any(), any(), any(), anyInt());
        verify(audit).auditPdpDecisionRendered(any(), any(), any(), eq(name(CapabilityType.TOOL)), eq("toolCall"),
                eq("ALLOW"), any(), any(), any(), any(), anyLong(), any(), any(), any(), any());
        verify(audit, never()).recordPdpDecisionNow(any(), any(), any(), any(), any(), any(), any(), any(), any(),
                any(), any(), anyLong(), any(), any(), any(), any(), any());
    }

    @Test
    @DisplayName("a saved decision record lets the step go ahead as before")
    void savedGoesAhead() {
        Hop h = hop(CapabilityType.TOOL);
        CapabilityResult r = orchestrator.handle(h);
        assertThat(r.error()).isFalse();
        assertThat(h.recordNotSaved()).isFalse();
        verify(adapter).callTool(eq(h), any(), any(), any(), anyInt());
        verify(holds, never()).hold(any());
    }
}
