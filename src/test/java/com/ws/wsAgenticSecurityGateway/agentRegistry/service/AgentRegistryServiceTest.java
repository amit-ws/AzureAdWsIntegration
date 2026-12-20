package com.ws.wsAgenticSecurityGateway.agentRegistry.service;

import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentSessionEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.event.BlockedSessionEvent;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayAgentRepository;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayAgentSessionRepository;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayHumanUserRepository;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayNhiRepository;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import org.junit.jupiter.api.Test;
import org.springframework.context.ApplicationEventPublisher;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Governance-enforcement tests for the Stage-2 deprovision lifecycle (2a.2): deprovisioning sets the
 * terminal {@code status=DEPROVISIONED}, tears down live sessions (so in-flight requests are refused), and
 * exposes the lifecycle status for the request-time guard.
 */
class AgentRegistryServiceTest {

    private final GatewayAgentRepository agentRepository = mock(GatewayAgentRepository.class);
    private final GatewayAgentSessionRepository sessionRepository = mock(GatewayAgentSessionRepository.class);
    private final GatewayHumanUserRepository humanUserRepository = mock(GatewayHumanUserRepository.class);
    private final GatewayNhiRepository nhiRepository = mock(GatewayNhiRepository.class);
    private final GatewayAuditService auditService = mock(GatewayAuditService.class);
    private final ApplicationEventPublisher eventPublisher = mock(ApplicationEventPublisher.class);
    private final CapabilityRegistryService capabilityRegistryService = mock(CapabilityRegistryService.class);
    private final AgentCapabilityFilterService capabilityFilterService = mock(AgentCapabilityFilterService.class);

    private final AgentRegistryService service = new AgentRegistryService(
            agentRepository, sessionRepository, humanUserRepository, nhiRepository, auditService, eventPublisher,
            capabilityRegistryService, capabilityFilterService);

    @Test
    void deprovision_setsTerminalStatus_terminatesSessions_andAudits() {
        UUID agentId = UUID.randomUUID();
        GatewayAgentEntity agent = GatewayAgentEntity.builder()
                .id(agentId).agentName("claude-desktop").agentVersion("1.0").status("ACTIVE").build();
        when(agentRepository.findById(agentId)).thenReturn(Optional.of(agent));
        when(agentRepository.saveAndFlush(agent)).thenReturn(agent);

        GatewayAgentSessionEntity session = mock(GatewayAgentSessionEntity.class);
        when(session.getSessionId()).thenReturn("s1");
        when(sessionRepository.findConnectedByAgentId(agentId)).thenReturn(List.of(session));

        AgentRegistryService.AgentBlockResult result =
                service.deprovisionAgent(agentId, "admin@ws", "10.0.0.1");

        assertThat(agent.getStatus()).isEqualTo("DEPROVISIONED");
        assertThat(result.sessionsTerminated()).isEqualTo(1);
        verify(sessionRepository).markDisconnected("s1");
        verify(eventPublisher).publishEvent(any(BlockedSessionEvent.class));
        verify(auditService).auditAgentDeprovisioned(
                eq(agentId), eq("claude-desktop"), eq("1.0"), eq("ACTIVE"), eq("admin@ws"), eq("10.0.0.1"), eq(1));
    }

    @Test
    void deprovision_throwsWhenAgentNotFound() {
        UUID missing = UUID.randomUUID();
        when(agentRepository.findById(missing)).thenReturn(Optional.empty());

        assertThatThrownBy(() -> service.deprovisionAgent(missing, "admin", "ip"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void lifecycleStatusForSession_fallsBackToDb_whenNotCached() {
        when(sessionRepository.findAgentStatusBySessionId("s1")).thenReturn(Optional.of("DEPROVISIONED"));

        assertThat(service.getAgentLifecycleStatusForSession("s1")).isEqualTo("DEPROVISIONED");
    }

    @Test
    void lifecycleStatusForSession_isNullForNullSession() {
        assertThat(service.getAgentLifecycleStatusForSession(null)).isNull();
    }

    // ── The agent a request with no session acts as (the stateless door's lists, M1) ──────────────────────────────

    private static GatewayAgentEntity agent(UUID id, String status, String approval) {
        return GatewayAgentEntity.builder().id(id).agentName("market-data").wsTenantName("t1")
                .status(status).approvalStatus(approval).build();
    }

    @Test
    void listStanding_isTheApprovedAgentOfThatNameInThatTenant_readWithoutWriting() {
        UUID id = UUID.randomUUID();
        when(agentRepository.findByAgentNameAndWsTenantName("market-data", "t1"))
                .thenReturn(List.of(agent(id, "ACTIVE", "APPROVED")));

        AgentRegistryService.ListStanding standing = service.listStanding("market-data", "t1");

        assertThat(standing.agentId()).isEqualTo(id);
        assertThat(standing.refusalCode()).isNull();
        assertThat(standing.nothingBecause()).isNull();
        verify(agentRepository, never()).saveAndFlush(any());
        verify(agentRepository, never()).save(any());
    }

    @Test
    void listStanding_refusesADeprovisionedOrBlockedAgent_inTheSessionDoorsWords_deprovisionedFirst() {
        when(agentRepository.findByAgentNameAndWsTenantName("market-data", "t1"))
                .thenReturn(List.of(agent(UUID.randomUUID(), "DEPROVISIONED", "BLOCKED")));
        AgentRegistryService.ListStanding gone = service.listStanding("market-data", "t1");
        assertThat(gone.refusalCode()).isEqualTo(GatewayErrorCode.AGENT_DEPROVISIONED);
        assertThat(gone.refusal()).isEqualTo("Agent 'market-data' has been deprovisioned by an administrator and can "
                + "no longer operate through this gateway.");
        assertThat(gone.recordReason()).isEqualTo("Agent 'market-data' has been deprovisioned");
        assertThat(gone.agentId()).isNull();

        when(agentRepository.findByAgentNameAndWsTenantName("market-data", "t1"))
                .thenReturn(List.of(agent(UUID.randomUUID(), "ACTIVE", "BLOCKED")));
        AgentRegistryService.ListStanding blocked = service.listStanding("market-data", "t1");
        assertThat(blocked.refusalCode()).isEqualTo(GatewayErrorCode.AGENT_BLOCKED);
        assertThat(blocked.refusal()).isEqualTo("Agent 'market-data' is blocked by admin. Contact your gateway "
                + "administrator.");
        assertThat(blocked.recordReason()).isEqualTo("Agent 'market-data' is BLOCKED");
        assertThat(blocked.agentId()).isNull();
    }

    @Test
    void listStanding_showsNothing_forAnAgentNotApprovedYet_orUnknown_andSaysWhy() {
        for (String approval : new String[] {"PENDING", null}) {
            when(agentRepository.findByAgentNameAndWsTenantName("market-data", "t1"))
                    .thenReturn(List.of(agent(UUID.randomUUID(), "ACTIVE", approval)));
            AgentRegistryService.ListStanding waiting = service.listStanding("market-data", "t1");
            assertThat(waiting.agentId()).as(approval).isNull();
            assertThat(waiting.refusalCode()).as(approval).isNull();
            assertThat(waiting.nothingBecause()).as(approval).isEqualTo("The agent isn't approved yet");
        }
        when(agentRepository.findByAgentNameAndWsTenantName("someone-else", "t1")).thenReturn(List.of());
        assertThat(service.listStanding("someone-else", "t1").nothingBecause())
                .isEqualTo("No agent is known by this client id in the tenant");
    }

    @Test
    void listStanding_judgesTheRowACallWouldActAs_theFirst_notTheFirstApproved() {
        when(agentRepository.findByAgentNameAndWsTenantName("market-data", "t1")).thenReturn(List.of(
                agent(UUID.randomUUID(), "ACTIVE", "BLOCKED"), agent(UUID.randomUUID(), "ACTIVE", "APPROVED")));

        assertThat(service.listStanding("market-data", "t1").refusalCode()).isEqualTo(GatewayErrorCode.AGENT_BLOCKED);
    }

    @Test
    void listStanding_needsANameAndATenant() {
        for (String[] input : new String[][] {{null, "t1"}, {" ", "t1"}, {"market-data", null}, {"market-data", ""}}) {
            AgentRegistryService.ListStanding standing = service.listStanding(input[0], input[1]);
            assertThat(standing.agentId()).isNull();
            assertThat(standing.refusalCode()).isNull();
            assertThat(standing.nothingBecause()).isEqualTo("The sign-in names no agent");
        }
        verify(agentRepository, never()).findByAgentNameAndWsTenantName(any(), any());
    }

    /**
     * The standing comes from the copy of the agent the gateway acts on, as discoverAgent and the session door read it
     * (M1 re-review): while an administrator's block is still being saved, that copy already says blocked, and a call
     * read the saved row as approved, then got discoverAgent's other words and no record.
     */
    @Test
    @SuppressWarnings("unchecked")
    void listStanding_readsTheCopyTheGatewayActsOn_first() {
        UUID id = UUID.randomUUID();
        when(agentRepository.findByAgentNameAndWsTenantName("market-data", "t1"))
                .thenReturn(List.of(agent(id, "ACTIVE", "APPROVED")));
        java.util.Map<String, GatewayAgentEntity> cache = (java.util.Map<String, GatewayAgentEntity>)
                org.springframework.test.util.ReflectionTestUtils.getField(service, "agentCache");

        cache.put("t1|market-data", agent(id, "ACTIVE", "BLOCKED"));
        assertThat(service.listStanding("market-data", "t1").refusalCode()).isEqualTo(GatewayErrorCode.AGENT_BLOCKED);

        cache.put("t1|market-data", agent(id, "DEPROVISIONED", "APPROVED"));
        assertThat(service.listStanding("market-data", "t1").refusalCode())
                .isEqualTo(GatewayErrorCode.AGENT_DEPROVISIONED);

        cache.put("t1|market-data", agent(id, "ACTIVE", "APPROVED"));
        assertThat(service.listStanding("market-data", "t1").agentId()).isEqualTo(id);

        cache.clear();
        assertThat(service.listStanding("market-data", "t1").agentId()).as("the saved row, when there's no copy")
                .isEqualTo(id);
    }

    // ── A reconnect replaces only the sessions that opened before it ───────────────────────────────────────────
    // Two sessions of the same person with the same agent opening at the same moment used to end each other.

    private static final LocalDateTime T0 = LocalDateTime.of(2026, 12, 14, 8, 0, 0);

    private static GatewayAgentSessionEntity opened(String sessionId, LocalDateTime at, UUID rowId) {
        return GatewayAgentSessionEntity.builder()
                .id(rowId).sessionId(sessionId).connectedAt(at).status("CONNECTED").build();
    }

    @Test
    void reconnect_replacesASessionThatOpenedEarlier() {
        UUID agentId = UUID.randomUUID();
        UUID person = UUID.randomUUID();
        GatewayAgentSessionEntity older = opened("old", T0, UUID.randomUUID());
        GatewayAgentSessionEntity opening = opened("new", T0.plusSeconds(1), UUID.randomUUID());
        when(sessionRepository.findActiveSessionsForAgentAndHumanUser(agentId, person, "new"))
                .thenReturn(List.of(older));
        when(sessionRepository.findBySessionId("new")).thenReturn(Optional.of(opening));

        List<String> replaced = service.disconnectExistingSessionsForIdentity(agentId, person, null, "sub", "new");

        assertThat(replaced).containsExactly("old");
        verify(sessionRepository).markDisconnected("old");
        // Build order step 56: in the background, never in the opening's transaction.
        verify(auditService).auditServerSessionDisconnected(eq("old"), any());
        verify(auditService, never()).auditServerSessionDisconnectedSync(any(), any());
    }

    @Test
    void reconnect_leavesASessionThatOpenedLaterAlone() {
        UUID agentId = UUID.randomUUID();
        UUID person = UUID.randomUUID();
        GatewayAgentSessionEntity opening = opened("first", T0, UUID.randomUUID());
        GatewayAgentSessionEntity later = opened("second", T0.plusNanos(1_000), UUID.randomUUID());
        when(sessionRepository.findActiveSessionsForAgentAndHumanUser(agentId, person, "first"))
                .thenReturn(List.of(later));
        when(sessionRepository.findBySessionId("first")).thenReturn(Optional.of(opening));

        List<String> replaced = service.disconnectExistingSessionsForIdentity(agentId, person, null, "sub", "first");

        assertThat(replaced).isEmpty();
        verify(sessionRepository, never()).markDisconnected("second");
        verify(auditService, never()).auditServerSessionDisconnected(eq("second"), any());
    }

    @Test
    void twoSessionsOpeningAtTheSameMoment_exactlyOneIsReplaced_theOneWithTheLowerId() {
        UUID agentId = UUID.randomUUID();
        UUID person = UUID.randomUUID();
        GatewayAgentSessionEntity a = opened("a", T0, new UUID(0, 2));
        GatewayAgentSessionEntity b = opened("b", T0, new UUID(0, 1));
        when(sessionRepository.findActiveSessionsForAgentAndHumanUser(agentId, person, "a")).thenReturn(List.of(b));
        when(sessionRepository.findActiveSessionsForAgentAndHumanUser(agentId, person, "b")).thenReturn(List.of(a));
        when(sessionRepository.findBySessionId("a")).thenReturn(Optional.of(a));
        when(sessionRepository.findBySessionId("b")).thenReturn(Optional.of(b));

        List<String> all = new ArrayList<>();
        all.addAll(service.disconnectExistingSessionsForIdentity(agentId, person, null, "sub", "a"));
        all.addAll(service.disconnectExistingSessionsForIdentity(agentId, person, null, "sub", "b"));

        assertThat(all).containsExactly("b");
        verify(sessionRepository).markDisconnected("b");
        verify(sessionRepository, never()).markDisconnected("a");
    }

    @Test
    void theSameRuleHoldsForAServiceIdentityAndForASignInWithNoPersonOrService() {
        UUID agentId = UUID.randomUUID();
        UUID nhi = UUID.randomUUID();
        GatewayAgentSessionEntity opening = opened("first", T0, UUID.randomUUID());
        GatewayAgentSessionEntity later = opened("second", T0.plusSeconds(2), UUID.randomUUID());
        when(sessionRepository.findBySessionId("first")).thenReturn(Optional.of(opening));
        when(sessionRepository.findActiveSessionsForAgentAndNhi(agentId, nhi, "first")).thenReturn(List.of(later));
        when(sessionRepository.findActiveSessionsForAgentAndAuthIdentity(agentId, "sub", "first"))
                .thenReturn(List.of(later));

        assertThat(service.disconnectExistingSessionsForIdentity(agentId, null, nhi, "sub", "first")).isEmpty();
        assertThat(service.disconnectExistingSessionsForIdentity(agentId, null, null, "sub", "first")).isEmpty();
        verify(sessionRepository, never()).markDisconnected("second");
    }

    @Test
    void openingSessionNotReadable_everyOtherSessionIsReplacedAsBefore() {
        UUID agentId = UUID.randomUUID();
        UUID person = UUID.randomUUID();
        GatewayAgentSessionEntity x = opened("x", T0.plusSeconds(5), UUID.randomUUID());
        GatewayAgentSessionEntity y = opened("y", T0.minusSeconds(5), UUID.randomUUID());
        when(sessionRepository.findActiveSessionsForAgentAndHumanUser(agentId, person, "new"))
                .thenReturn(List.of(x, y));
        when(sessionRepository.findBySessionId("new")).thenReturn(Optional.empty());

        assertThat(service.disconnectExistingSessionsForIdentity(agentId, person, null, "sub", "new"))
                .containsExactly("x", "y");

        when(sessionRepository.findBySessionId("new")).thenThrow(new IllegalStateException("two rows"));
        assertThat(service.disconnectExistingSessionsForIdentity(agentId, person, null, "sub", "new"))
                .containsExactly("x", "y");
    }

    @Test
    void openedBefore_isATotalOrder() {
        GatewayAgentSessionEntity early = opened("e", T0, new UUID(0, 9));
        GatewayAgentSessionEntity late = opened("l", T0.plusNanos(1_000), new UUID(0, 1));
        GatewayAgentSessionEntity twin = opened("t", T0, new UUID(0, 10));
        assertThat(AgentRegistryService.openedBefore(early, late)).isTrue();
        assertThat(AgentRegistryService.openedBefore(late, early)).isFalse();
        assertThat(AgentRegistryService.openedBefore(early, twin)).isTrue();
        assertThat(AgentRegistryService.openedBefore(twin, early)).isFalse();
        assertThat(AgentRegistryService.openedBefore(early, early)).isFalse();
    }

    @Test
    @SuppressWarnings("unchecked")
    void step51_aRemovedAgentIsRefusedAsRemoved_aBlockedOneAsBlocked() {
        UUID id = UUID.randomUUID();
        when(agentRepository.findByAgentNameAndWsTenantName("market-data", "t1"))
                .thenReturn(List.of(agent(id, "DEPROVISIONED", "APPROVED")));
        assertThatThrownBy(() -> service.discoverAgent("market-data", "1.0", "2025-03-26", null, "market-data",
                "AUTOMATED_AGENT", "t1"))
                .isInstanceOfSatisfying(AgentRegistryService.AgentBlockedException.class,
                        e -> assertThat(e.code()).isEqualTo(GatewayErrorCode.AGENT_DEPROVISIONED));

        java.util.Map<String, GatewayAgentEntity> cache = (java.util.Map<String, GatewayAgentEntity>)
                org.springframework.test.util.ReflectionTestUtils.getField(service, "agentCache");
        cache.put("t1|market-data", agent(id, "DEPROVISIONED", "APPROVED"));
        assertThatThrownBy(() -> service.discoverAgent("market-data", "1.0", "2025-03-26", null, "market-data",
                "AUTOMATED_AGENT", "t1"))
                .isInstanceOfSatisfying(AgentRegistryService.AgentBlockedException.class,
                        e -> assertThat(e.code()).as("the kept copy too").isEqualTo(GatewayErrorCode.AGENT_DEPROVISIONED));

        cache.put("t1|market-data", agent(id, "ACTIVE", "BLOCKED"));
        assertThatThrownBy(() -> service.discoverAgent("market-data", "1.0", "2025-03-26", null, "market-data",
                "AUTOMATED_AGENT", "t1"))
                .isInstanceOfSatisfying(AgentRegistryService.AgentBlockedException.class,
                        e -> assertThat(e.code()).isEqualTo(GatewayErrorCode.AGENT_BLOCKED));
        assertThat(new AgentRegistryService.AgentBlockedException("blocked").code())
                .isEqualTo(GatewayErrorCode.AGENT_BLOCKED);
    }

    @Test
    void step51_theSessionsOfARemovedAgentAreToldItWasRemoved() {
        UUID agentId = UUID.randomUUID();
        GatewayAgentEntity agent = GatewayAgentEntity.builder()
                .id(agentId).agentName("claude-desktop").agentVersion("1.0").status("ACTIVE").build();
        when(agentRepository.findById(agentId)).thenReturn(Optional.of(agent));
        when(agentRepository.saveAndFlush(agent)).thenReturn(agent);
        GatewayAgentSessionEntity session = mock(GatewayAgentSessionEntity.class);
        when(session.getSessionId()).thenReturn("s1");
        when(sessionRepository.findConnectedByAgentId(agentId)).thenReturn(List.of(session));

        service.deprovisionAgent(agentId, "admin@ws", "10.0.0.1");

        org.mockito.ArgumentCaptor<BlockedSessionEvent> event = org.mockito.ArgumentCaptor.forClass(
                BlockedSessionEvent.class);
        verify(eventPublisher).publishEvent(event.capture());
        assertThat(event.getValue().sessionId()).isEqualTo("s1");
        assertThat(event.getValue().code()).isEqualTo(GatewayErrorCode.AGENT_DEPROVISIONED);
    }

    @Test
    void step51_aBlockEventSaysWhoWasBlocked() {
        assertThat(new BlockedSessionEvent("s", "HUMAN", "bob").code()).isEqualTo(GatewayErrorCode.HUMAN_BLOCKED);
        assertThat(new BlockedSessionEvent("s", "NHI", "bot").code()).isEqualTo(GatewayErrorCode.NHI_BLOCKED);
        assertThat(new BlockedSessionEvent("s", "AGENT", "news").code()).isEqualTo(GatewayErrorCode.AGENT_BLOCKED);
    }
}
