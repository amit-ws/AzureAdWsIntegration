package com.ws.wsAgenticSecurityGateway.orchestration;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.orchestration.adapter.ProtocolAdapter;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityResult;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestContext;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import com.ws.wsAgenticSecurityGateway.pdp.service.CedarPolicyEngine;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyContextBuilder;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import com.ws.wsAgenticSecurityGateway.sts.service.ActChainBuilder;
import com.ws.wsAgenticSecurityGateway.sts.service.HopTokenMinter;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The skill's returned record carries the other agent's own outcome (engine plan M2 Stage 8): when the other agent
 * didn't finish the task, the orchestrator hands that mark to the record, which is how Runs and the read-out can say
 * "Sent; the other agent reported a problem". A finished reply carries no mark.
 */
class SkillHandoverMarkTest {

    private final CapabilityRegistryService registryService = mock(CapabilityRegistryService.class);
    private final GatewayAuditService auditService = mock(GatewayAuditService.class);
    private final ProtocolAdapter adapter = mock(ProtocolAdapter.class);
    private final CedarPolicyEngine cedarPolicyEngine = mock(CedarPolicyEngine.class);
    private final PolicyContextBuilder policyContextBuilder = mock(PolicyContextBuilder.class);
    private final AgentRegistryService agentRegistryService = mock(AgentRegistryService.class);

    private HopOrchestrator hopOrchestrator;

    private static final String SKILL = "market-data.quote";
    private static final String UNFINISHED = "The other agent needs more information and did not finish.\nWhich market?";

    @BeforeEach
    void setUp() {
        when(adapter.protocol()).thenReturn("A2A");
        when(adapter.isTargetConnected(any())).thenReturn(true);
        ActChainBuilder actChainBuilder = mock(ActChainBuilder.class);
        when(actChainBuilder.fromTransportContext(any(), any())).thenReturn(new ActChain(List.of()));
        hopOrchestrator = new HopOrchestrator(registryService, auditService, mock(InFlightRequestRegistry.class),
                new ObjectMapper(), agentRegistryService, mock(AgentCapabilityFilterService.class), cedarPolicyEngine,
                policyContextBuilder, List.of(adapter), mock(HopTokenMinter.class), actChainBuilder,
                mock(com.ws.wsAgenticSecurityGateway.postprocessor.service.EgressClassificationService.class));
        when(registryService.lookupByPublicName(SKILL)).thenReturn(Optional.of(CapabilityDescriptor.builder()
                .publicName(SKILL).originalName("quote").serverConfigName("market-data").protocol("A2A")
                .type(CapabilityDescriptor.CapabilityType.SKILL).build()));
        when(policyContextBuilder.buildForSkillInvocation(any(), any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(PolicyEvaluationRequest.builder().agentName("advisor").build());
        when(cedarPolicyEngine.evaluate(any(), any(), any(), any()))
                .thenReturn(PolicyEvaluationResult.allow(Set.of("test-policy"), 1L));
    }

    private CapabilityResult ask(CapabilityResult reply) {
        when(adapter.invokeSkill(any(), any(), any(), any(), any(Integer.class))).thenReturn(reply);
        return hopOrchestrator.handle(new Hop(CapabilityType.SKILL, SKILL, Map.of("input", "price?"), null,
                RequestContext.empty()));
    }

    @Test
    @DisplayName("the other agent didn't finish: the returned record carries the mark, with the whole reply's text")
    void unfinishedReplyMarked() {
        CapabilityResult result = ask(CapabilityResult.ok(Map.of(), "Which market?", UNFINISHED, 1, "TASK")
                .withDownstreamFailed(true));
        assertThat(result.downstreamFailed()).isTrue();
        verify(auditService).auditOrchestrationCallForwarded(anyString(), any(), eq("market-data"), eq("quote"),
                anyLong(), any(), any(), any(), any(), eq("SKILL"), eq(UNFINISHED), eq(true));
    }

    @Test
    @DisplayName("a finished reply carries no mark")
    void finishedReplyUnmarked() {
        ask(CapabilityResult.ok(Map.of(), "AAPL 200.10", "AAPL 200.10", 1, "MESSAGE"));
        verify(auditService).auditOrchestrationCallForwarded(anyString(), any(), eq("market-data"), eq("quote"),
                anyLong(), any(), any(), any(), any(), eq("SKILL"), eq("AAPL 200.10"), eq(false));
    }
}
