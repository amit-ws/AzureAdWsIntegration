package com.ws.wsAgenticSecurityGateway.orchestration;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.orchestration.adapter.McpAdapter;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityResult;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.ClientInfo;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestContext;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import com.ws.wsAgenticSecurityGateway.pdp.service.CedarPolicyEngine;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyContextBuilder;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.A2aIngestionForTests;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.AgentCardStates;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSessionManager;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.service.McpClientService;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import com.ws.wsAgenticSecurityGateway.sts.service.ActChainBuilder;
import com.ws.wsAgenticSecurityGateway.sts.service.HopTokenMinter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * A skill whose agent's card hasn't been read yet, or failed its signature check, is answered with that (engine plan
 * Step 40), never "not allowed" or "not found": the gateway's own code, the agent's name, and the reason or when it
 * tries again. Nothing is sent and no policy runs. A skill still served from an earlier good read goes on as usual.
 */
class SkillCardStateTest {

    private static final String TENANT = "tenant-a";
    private static final String SKILL = "news.headlines";

    private final CapabilityRegistryService registry = mock(CapabilityRegistryService.class);
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final AgentRegistryService agents = mock(AgentRegistryService.class);
    private final AgentCapabilityFilterService filter = mock(AgentCapabilityFilterService.class);
    private final CedarPolicyEngine pdp = mock(CedarPolicyEngine.class);
    private final PolicyContextBuilder contexts = mock(PolicyContextBuilder.class);
    private final McpClientService mcp = mock(McpClientService.class);
    private final AgentCardStates states = new AgentCardStates();
    private final ActChainBuilder chains = mock(ActChainBuilder.class);
    private HopOrchestrator hops;

    @BeforeEach
    void setUp() {
        when(chains.fromTransportContext(any(), any())).thenReturn(new ActChain(List.of()));
        hops = new HopOrchestrator(registry, audit, mock(InFlightRequestRegistry.class), new ObjectMapper(), agents,
                filter, pdp, contexts, List.of(new McpAdapter(mcp, mock(McpSessionManager.class))),
                mock(HopTokenMinter.class), chains,
                mock(com.ws.wsAgenticSecurityGateway.postprocessor.service.EgressClassificationService.class));
        hops.setAgentCardStates(states);
        when(pdp.evaluate(any(), any(), any(), any())).thenReturn(PolicyEvaluationResult.allow(Set.of("p"), 1L));
        when(contexts.buildForSkillInvocation(any(), any(), any(), any(), any(), any(), any(), any()))
                .thenReturn(PolicyEvaluationRequest.builder().agentName("advisor").build());
        when(registry.lookupByPublicName(anyString())).thenReturn(Optional.empty());
        TenantContext.set(TENANT);
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    @Test
    void aSkillWhoseAgentIsStillBeingReadIsToldSoWithTheNextTry() {
        A2aIngestionForTests.waiting(states, TENANT, "news", "The agent didn't answer.",
                Instant.parse("2026-12-20T09:00:05Z"));

        CapabilityResult r = hops.handle(skillHop(SKILL, "advisor"));

        assertThat(r.error()).isTrue();
        assertThat(r.summary()).startsWith("[" + GatewayErrorCode.AGENT_CARD_NOT_READ.getCode() + "] "
                + GatewayErrorCode.AGENT_CARD_NOT_READ.getMessage() + ": skill '" + SKILL + "' on server 'news'");
        assertThat(r.summary()).contains("The agent didn't answer. The gateway tries again by itself, next at "
                + "09:00:05 UTC.");
        verify(audit).auditOrchestrationError(anyString(), any(), eq(null), eq(SKILL),
                eq(GatewayErrorCode.AGENT_CARD_NOT_READ), anyString(), any(), any(), any(), any());
        verify(pdp, never()).evaluate(any(), any(), any(), any());
        verifyNoInteractions(filter, mcp);
    }

    @Test
    void aSkillWhoseAgentsCardFailedItsSignatureCheckIsBlockedWithTheReason() {
        A2aIngestionForTests.rejected(states, TENANT, "news", "The card doesn't match its signature.");

        CapabilityResult r = hops.handle(skillHop(SKILL, "advisor"));

        assertThat(r.summary()).startsWith("[" + GatewayErrorCode.AGENT_CARD_SIGNATURE_BAD.getCode() + "]");
        assertThat(r.summary()).endsWith("The card doesn't match its signature.");
        verify(audit).auditOrchestrationError(anyString(), any(), eq(null), eq(SKILL),
                eq(GatewayErrorCode.AGENT_CARD_SIGNATURE_BAD), anyString(), any(), any(), any(), any());
        verify(pdp, never()).evaluate(any(), any(), any(), any());
    }

    @Test
    void aSkillStillServedFromAnEarlierReadGoesOnAsUsual() {
        A2aIngestionForTests.waiting(states, TENANT, "news", "The agent didn't answer.", Instant.now());
        when(registry.lookupByPublicName(SKILL)).thenReturn(Optional.of(CapabilityDescriptor.builder()
                .publicName(SKILL).originalName("headlines").serverConfigName("news")
                .type(CapabilityDescriptor.CapabilityType.SKILL).build()));
        when(agents.resolveAgentIdByName("advisor")).thenReturn(UUID.randomUUID());
        when(filter.isCapabilityAllowed(any(), eq(SKILL), eq("SKILL"))).thenReturn(true);

        hops.handle(skillHop(SKILL, "advisor"));

        verify(contexts).buildForSkillInvocation(any(), eq(SKILL), eq("news"), eq("headlines"), any(), any(), any(),
                any());
        verify(audit, never()).auditOrchestrationError(anyString(), any(), any(), anyString(),
                eq(GatewayErrorCode.AGENT_CARD_NOT_READ), anyString(), any(), any(), any(), any());
    }

    @Test
    void anotherTenantsAgentOrAReadCardOrAnUnknownNameGetTheUsualAnswer() {
        A2aIngestionForTests.waiting(states, "tenant-b", "news", "down", Instant.now());
        A2aIngestionForTests.read(states, TENANT, "market-data");

        for (String name : List.of(SKILL, "market-data.quote", "nobody.anything", "news")) {
            CapabilityResult r = hops.handle(skillHop(name, null));
            assertThat(r.summary()).as(name).startsWith("[" + GatewayErrorCode.CAPABILITY_NOT_FOUND.getCode() + "]");
        }
        verify(audit, never()).auditOrchestrationError(anyString(), any(), any(), anyString(),
                eq(GatewayErrorCode.AGENT_CARD_NOT_READ), anyString(), any(), any(), any(), any());
    }

    @Test
    void theLongestAgentNameOwnsTheSkill() {
        A2aIngestionForTests.read(states, TENANT, "news");
        A2aIngestionForTests.waiting(states, TENANT, "news.eu", "down", null);
        assertThat(states.forSkill("news.eu.headlines")).map(AgentCardStates.CardState::agentName).contains("news.eu");
        assertThat(states.forSkill("news.headlines")).map(AgentCardStates.CardState::agentName).contains("news");
        assertThat(hops.handle(skillHop("news.eu.headlines", null)).summary())
                .startsWith("[" + GatewayErrorCode.AGENT_CARD_NOT_READ.getCode() + "]")
                .endsWith("down The gateway tries again by itself.");
    }

    @Test
    void withoutCardStatesEverythingIsAsBefore() {
        HopOrchestrator plain = new HopOrchestrator(registry, audit, mock(InFlightRequestRegistry.class),
                new ObjectMapper(), agents, filter, pdp, contexts, List.of(), mock(HopTokenMinter.class), chains,
                mock(com.ws.wsAgenticSecurityGateway.postprocessor.service.EgressClassificationService.class));
        A2aIngestionForTests.waiting(states, TENANT, "news", "down", Instant.now());
        CapabilityResult r = plain.handle(skillHop(SKILL, null));
        assertThat(r.summary()).startsWith("[" + GatewayErrorCode.CAPABILITY_NOT_FOUND.getCode() + "]");
    }

    private static Hop skillHop(String name, String caller) {
        RequestContext rc = caller == null ? RequestContext.empty()
                : new RequestContext(new ClientInfo(caller, null), null, null);
        return new Hop(CapabilityType.SKILL, name, Map.of("input", "x"), null, rc);
    }
}
