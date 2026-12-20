package com.ws.wsAgenticSecurityGateway.ciso.service;

import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.ciso.dto.PointInTimeEvents;
import com.ws.wsAgenticSecurityGateway.ciso.dto.PointInTimeSnapshot;
import com.ws.wsAgenticSecurityGateway.ciso.dto.PointInTimeSnapshot.PolicyInForce;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.intent.door.DoorRegistry;
import com.ws.wsAgenticSecurityGateway.intent.door.DoorSetting;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeSource;
import com.ws.wsAgenticSecurityGateway.intent.mode.StepMode;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentRuleSet;
import com.ws.wsAgenticSecurityGateway.pdp.service.CedarPolicyEngine;
import com.ws.wsAgenticSecurityGateway.pdp.entity.GatewayPolicyEntity;
import com.ws.wsAgenticSecurityGateway.pdp.repository.GatewayPolicyRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.sql.Timestamp;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Point-in-time reconstruction: window aggregates (enforcement, agents, effective policies, accountability) come
 * from the time-bounded ledger queries; effective policies are cross-checked against current state (present/enabled);
 * unrooted = governed − accountable; and the window defaults to the ledger span. Pins the replay.
 */
class PointInTimeServiceTest {

    private final PdpAuditLogRepository pdpRepo = mock(PdpAuditLogRepository.class);
    private final GatewayPolicyRepository policyRepo = mock(GatewayPolicyRepository.class);
    private final PointInTimeService service = new PointInTimeService(pdpRepo, policyRepo);

    @BeforeEach
    void setUp() {
        TenantContext.set("acme");
        when(pdpRepo.ledgerSpan("acme")).thenReturn(List.<Object[]>of(new Object[]{
                Timestamp.valueOf(LocalDateTime.of(2026, 7, 24, 9, 0)),
                Timestamp.valueOf(LocalDateTime.of(2026, 8, 13, 18, 0)) }));
        // [decision, basis, count, approved run]: four steps waited for the person, and one of them ran on approval.
        when(pdpRepo.windowEnforcement(eq("acme"), any(), any())).thenReturn(List.of(
                new Object[]{ "ALLOW", "POLICY_MATCH", 100L, false },
                new Object[]{ "DENY", "DEFAULT_DENY", 2L, false },
                new Object[]{ "DENY", "POLICY_MATCH", 3L, false },
                new Object[]{ "REQUIRE_APPROVAL", "POLICY_MATCH", 4L, false },
                new Object[]{ "REQUIRE_APPROVAL", "POLICY_MATCH", 1L, true }));
        // [agent, total, allowed, denied, distinct resources, held, approved runs]
        when(pdpRepo.windowAgentActivity(eq("acme"), any(), any())).thenReturn(List.of(
                new Object[]{ "advisor", 55L, 48L, 2L, 5L, 4L, 1L },
                new Object[]{ "billing", 5L, 0L, 5L, 1L, 0L, 0L }));
        // [policy, decisions, allowed, denied, held, approved runs]
        when(pdpRepo.windowPolicyActivity(eq("acme"), any(), any())).thenReturn(List.of(
                new Object[]{ "financial-desk-grant", 40L, 40L, 0L, 0L, 0L },
                new Object[]{ "retired-grant", 3L, 0L, 3L, 0L, 0L }));
        when(pdpRepo.windowAccountability(eq("acme"), any(), any())).thenReturn(List.<Object[]>of(
                new Object[]{ 100L, 97L, 1L }));   // total, accountable, distinct humans
        when(policyRepo.findAllByWsTenantName("acme")).thenReturn(List.of(
                GatewayPolicyEntity.builder().policyName("Financial desk grant").cedarPolicyId("financial-desk-grant")
                        .enabled(true).build()));
        // Evidence rows: one human-attributed ALLOW, one anonymous DENY (null human).
        when(pdpRepo.windowEvents(eq("acme"), any(), any(), anyString(), anyString(), anyInt(), anyInt())).thenReturn(List.of(
                new Object[]{ Timestamp.valueOf(LocalDateTime.of(2026, 8, 6, 14, 3)), "advisor", "amit",
                        "skillInvocation", "market-data.quote", "ALLOW", "financial-desk-grant", "c1", false },
                new Object[]{ Timestamp.valueOf(LocalDateTime.of(2026, 8, 6, 14, 2)), "unknown", null,
                        "skillInvocation", "billing.get_quote", "DENY", "-", "c2", false }));
        when(pdpRepo.windowEventsCount(eq("acme"), any(), any(), anyString(), anyString())).thenReturn(2L);
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    @Test
    void reconstructsWindow_enforcement_agents_effectivePolicies_accountability() {
        PointInTimeSnapshot s = service.getSnapshot(LocalDate.of(2026, 7, 24), LocalDate.of(2026, 8, 13));

        assertThat(s.windowFrom()).isEqualTo(LocalDate.of(2026, 7, 24));
        assertThat(s.windowTo()).isEqualTo(LocalDate.of(2026, 8, 13));
        assertThat(s.ledgerStart()).isEqualTo(LocalDate.of(2026, 7, 24));
        assertThat(s.ledgerEnd()).isEqualTo(LocalDate.of(2026, 8, 13));

        PointInTimeSnapshot.Summary sum = s.summary();
        assertThat(sum.decisions()).isEqualTo(110);
        assertThat(sum.allowed()).isEqualTo(100);
        assertThat(sum.denied()).isEqualTo(5);            // a step that waited for the person is never denied
        assertThat(sum.held()).isEqualTo(4);
        assertThat(sum.approvedRuns()).isEqualTo(1);      // its run is counted once, not as held again
        assertThat(sum.defaultDeny()).isEqualTo(2);
        assertThat(sum.forbidDeny()).isEqualTo(3);
        assertThat(sum.activeAgents()).isEqualTo(2);
        assertThat(sum.governedEvaluations()).isEqualTo(100);
        assertThat(sum.distinctHumans()).isEqualTo(1);
        assertThat(sum.accountable()).isEqualTo(97);
        assertThat(sum.unrooted()).isEqualTo(3);          // 100 − 97
        assertThat(sum.effectivePolicies()).isEqualTo(2);

        // Effective policies cross-checked against current state.
        PolicyInForce live = s.effectivePolicies().stream()
                .filter(p -> p.policyId().equals("financial-desk-grant")).findFirst().orElseThrow();
        assertThat(live.decisions()).isEqualTo(40);
        assertThat(live.allowed()).isEqualTo(40);
        assertThat(live.title()).isEqualTo("Financial desk grant");
        assertThat(live.kind()).isEqualTo("Policy");
        assertThat(live.state()).isEqualTo("Enabled");
        assertThat(live.stillPresent()).isTrue();
        assertThat(live.stillEnabled()).isTrue();
        PolicyInForce gone = s.effectivePolicies().stream()
                .filter(p -> p.policyId().equals("retired-grant")).findFirst().orElseThrow();
        assertThat(gone.stillPresent()).isFalse();        // decided then, not in the registry now
        assertThat(gone.stillEnabled()).isFalse();
        assertThat(gone.title()).isEqualTo("retired-grant");
        assertThat(gone.state()).isEqualTo("Removed");
        assertThat(gone.denied()).isEqualTo(3);

        assertThat(s.agents()).extracting(PointInTimeSnapshot.AgentSnapshot::agentName)
                .containsExactly("advisor", "billing");
        assertThat(s.agents().get(0).allowed()).isEqualTo(48);
        assertThat(s.agents().get(0).denied()).isEqualTo(2);
        assertThat(s.agents().get(0).held()).isEqualTo(4);
        assertThat(s.agents().get(0).approvedRuns()).isEqualTo(1);
        assertThat(s.agents().get(0).distinctResources()).isEqualTo(5);

        assertThat(s.notes()).anyMatch(n -> n.contains("recorded authorization decisions"));
        assertThat(s.notes()).anyMatch(n -> n.contains("counted as held, not denied"));

        // The overview carries a small evidence sample so it tells a story on its own.
        assertThat(s.recentEvents()).hasSize(2);
        assertThat(s.recentEvents().get(0).agent()).isEqualTo("advisor");
        assertThat(s.recentEvents().get(0).human()).isEqualTo("amit");
        assertThat(s.recentEvents().get(1).human()).isNull();   // anonymous caller → null human, honestly
        assertThat(s.recentEvents().get(0).approvedRun()).isFalse();
    }

    @Test
    void anApprovedCardsRun_isMarkedOnItsEvidenceRow() {
        when(pdpRepo.windowEvents(eq("acme"), any(), any(), anyString(), anyString(), anyInt(), anyInt())).thenReturn(List.of(
                new Object[]{ Timestamp.valueOf(LocalDateTime.of(2026, 8, 6, 14, 5)), "advisor", "amit",
                        "toolCall", "broker.place_order", "REQUIRE_APPROVAL", "ask-orders", "c3", true },
                new Object[]{ Timestamp.valueOf(LocalDateTime.of(2026, 8, 6, 14, 4)), "advisor", "amit",
                        "toolCall", "broker.place_order", "REQUIRE_APPROVAL", "ask-orders", "c4", false }));
        List<com.ws.wsAgenticSecurityGateway.ciso.dto.DecisionEvent> rows =
                service.getEvents(null, null, null, null, 0, 50).events();
        assertThat(rows.get(0).approvedRun()).isTrue();       // the run of the approved step
        assertThat(rows.get(1).approvedRun()).isFalse();      // the step that waited for the person
    }

    @Test
    void intentRules_showTheirTitleAndTheTenantsIntentStateNow_offAsNotInUse() {
        IntentRuleSet rules = new IntentRuleSet(new CedarPolicyEngine());
        service.setIntentRuleSet(rules);
        IntentModeSource modes = mock(IntentModeSource.class);
        service.setIntentModeSource(modes);
        when(pdpRepo.windowPolicyActivity(eq("acme"), any(), any())).thenReturn(List.<Object[]>of(
                new Object[]{ "intent-change-not-confirmed", 9L, 0L, 0L, 6L, 3L },
                new Object[]{ "intent-retired-rule", 2L, 0L, 2L, 0L, 0L }));
        String title = rules.listedRows("acme", IntentMode.ON).stream()
                .filter(r -> r.id().equals("intent-change-not-confirmed")).findFirst().orElseThrow().title();

        when(modes.modeFor("acme")).thenReturn(new StepMode("acme", IntentMode.OFF, 7L, StepMode.Source.STORED));
        List<PolicyInForce> off = service.getSnapshot(LocalDate.of(2026, 7, 24), LocalDate.of(2026, 8, 13))
                .effectivePolicies();
        PolicyInForce rule = off.get(0);
        assertThat(rule.title()).isEqualTo(title).isNotEqualTo("intent-change-not-confirmed");
        assertThat(rule.kind()).isEqualTo("Intent rule");
        assertThat(rule.state()).isEqualTo("Not in use (intent is off)");
        assertThat(rule.stillEnabled()).isFalse();            // never "enabled" while intent is Off
        assertThat(rule.stillPresent()).isTrue();
        assertThat(rule.held()).isEqualTo(6);
        assertThat(rule.approvedRuns()).isEqualTo(3);
        assertThat(rule.denied()).isZero();
        // A rule the gateway no longer has is named by its id, as removed, and still reads as an intent rule.
        assertThat(off.get(1).kind()).isEqualTo("Intent rule");
        assertThat(off.get(1).state()).isEqualTo("Removed");
        assertThat(off.get(1).stillPresent()).isFalse();

        when(modes.modeFor("acme")).thenReturn(new StepMode("acme", IntentMode.WATCH, 8L, StepMode.Source.STORED));
        PolicyInForce watched = service.getSnapshot(LocalDate.of(2026, 7, 24), LocalDate.of(2026, 8, 13))
                .effectivePolicies().get(0);
        assertThat(watched.state()).isEqualTo("Watched, not enforced");
        assertThat(watched.stillEnabled()).isFalse();

        when(modes.modeFor("acme")).thenReturn(new StepMode("acme", IntentMode.ON, 9L, StepMode.Source.STORED));
        PolicyInForce on = service.getSnapshot(LocalDate.of(2026, 7, 24), LocalDate.of(2026, 8, 13))
                .effectivePolicies().get(0);
        assertThat(on.state()).isEqualTo("Enforced");
        assertThat(on.stillEnabled()).isTrue();
    }

    /** A door of the tenant with this setting. */
    private static DoorRegistry.Door door(String app, String name, DoorSetting setting) {
        return new DoorRegistry.Door(java.util.UUID.nameUUIDFromBytes(app.getBytes()), "acme", app, name, false,
                "agent-console", setting, true, 1L, java.time.Instant.parse("2026-12-20T04:00:00Z"), "sub-admin",
                "gw-admin", "A reason long enough", true);
    }

    @Test
    void doors_inTheirOwnState_areNamedFirst_soARuleShownEnforcedIsNotTakenForEveryDoor() {
        IntentModeSource modes = mock(IntentModeSource.class);
        service.setIntentModeSource(modes);
        DoorRegistry doors = mock(DoorRegistry.class);
        service.setDoorRegistry(doors);
        when(modes.modeFor("acme")).thenReturn(new StepMode("acme", IntentMode.ON, 9L, StepMode.Source.STORED));
        when(doors.doors("acme")).thenReturn(List.of(door("agent-console", "Agent console", DoorSetting.WATCH),
                door("mcp-client-stateful", "Direct tool calls", DoorSetting.FOLLOW),
                door("support-portal", "Support portal", DoorSetting.ON)));
        LocalDate from = LocalDate.of(2026, 7, 24), to = LocalDate.of(2026, 8, 13);
        assertThat(service.getSnapshot(from, to).notes().get(0)).isEqualTo("Intent rules show the tenant's intent "
                + "state now (On). One door runs in its own state: Agent console in Watch only.");

        when(modes.modeFor("acme")).thenReturn(new StepMode("acme", IntentMode.WATCH, 10L, StepMode.Source.STORED));
        when(doors.doors("acme")).thenReturn(List.of(door("agent-console", "Agent console", DoorSetting.WATCH),
                door("support-portal", "Support portal", DoorSetting.ON),
                door("old-portal", "Old portal", DoorSetting.OFF)));
        assertThat(service.getSnapshot(from, to).notes().get(0)).isEqualTo("Intent rules show the tenant's intent "
                + "state now (Watch only). 2 doors run in their own state: Support portal in On; Old portal in Off.");

        // every door follows the tenant or matches it: no door note
        when(doors.doors("acme")).thenReturn(List.of(door("agent-console", "Agent console", DoorSetting.FOLLOW),
                door("support-portal", "Support portal", DoorSetting.WATCH)));
        assertThat(service.getSnapshot(from, to).notes()).noneMatch(n -> n.contains("own state"));

        // doors that can't be read are said to be unread, and the snapshot still comes back
        when(doors.doors("acme")).thenThrow(new IllegalStateException("database down"));
        assertThat(service.getSnapshot(from, to).notes().get(0)).isEqualTo("The doors' own intent settings could not "
                + "be read, so the intent rules here show the tenant's state only.");
    }

    @Test
    void intentRules_decidedButNeverStored_keepTheirNameInEveryState() {
        when(pdpRepo.windowPolicyActivity(eq("acme"), any(), any())).thenReturn(List.<Object[]>of(
                new Object[]{ "intent-off-task", 7L, 0L, 7L, 0L, 0L }));
        // The names come from the rules the engine compiles, which don't depend on any intent state: a past decision
        // by an intent rule keeps its name whatever state its tenant is in now.
        service.setIntentRuleSet(new com.ws.wsAgenticSecurityGateway.intent.service.IntentRuleSet(
                new com.ws.wsAgenticSecurityGateway.pdp.service.CedarPolicyEngine()));
        PolicyInForce rule = service.getSnapshot(LocalDate.of(2026, 7, 24), LocalDate.of(2026, 8, 13))
                .effectivePolicies().get(0);
        assertThat(rule.policyId()).isEqualTo("intent-off-task");
        assertThat(rule.stillPresent()).isTrue();
        assertThat(rule.stillEnabled()).isTrue();
    }

    @Test
    void events_drillDown_filtersNormalized_humanPerRow_paginated() {
        PointInTimeEvents e = service.getEvents(LocalDate.of(2026, 7, 24), LocalDate.of(2026, 8, 13),
                "advisor", "allow", 0, 50);

        assertThat(e.agentFilter()).isEqualTo("advisor");
        assertThat(e.decisionFilter()).isEqualTo("ALLOW");     // normalized to upper-case
        assertThat(e.totalEvents()).isEqualTo(2);
        assertThat(e.events()).hasSize(2);
        assertThat(e.events().get(0).at()).isEqualTo(LocalDateTime.of(2026, 8, 6, 14, 3));
        assertThat(e.events().get(0).human()).isEqualTo("amit");
        assertThat(e.events().get(0).decision()).isEqualTo("ALLOW");
        assertThat(e.hasNext()).isFalse();                     // 2 rows fit in one page of 50
        assertThat(e.size()).isEqualTo(50);
    }

    @Test
    void events_pagination_hasNext_andSizeClamped() {
        PointInTimeEvents small = service.getEvents(null, null, null, null, 0, 1);
        assertThat(small.size()).isEqualTo(1);
        assertThat(small.totalEvents()).isEqualTo(2);
        assertThat(small.hasNext()).isTrue();                  // (0+1)*1 < 2

        PointInTimeEvents huge = service.getEvents(null, null, null, null, 0, 100_000);
        assertThat(huge.size()).isEqualTo(500);                // clamped to MAX_PAGE_SIZE
    }

    @Test
    void defaultsWindowToLedgerStart_whenFromNotGiven() {
        PointInTimeSnapshot s = service.getSnapshot(null, LocalDate.of(2026, 8, 1));
        assertThat(s.windowFrom()).isEqualTo(LocalDate.of(2026, 7, 24));   // = ledger start
        assertThat(s.windowTo()).isEqualTo(LocalDate.of(2026, 8, 1));
    }

    @Test
    void invertedWindow_isDefensivelyClamped_notSilentlyInverted() {
        // The controller rejects an explicit reversed window with 400; the service must never emit an inverted
        // (windowFrom > windowTo) snapshot — it clamps 'from' down to 'to'.
        PointInTimeSnapshot s = service.getSnapshot(LocalDate.of(2026, 8, 10), LocalDate.of(2026, 8, 1));
        assertThat(s.windowFrom()).isEqualTo(LocalDate.of(2026, 8, 1));
        assertThat(s.windowTo()).isEqualTo(LocalDate.of(2026, 8, 1));
        assertThat(s.windowFrom()).isBeforeOrEqualTo(s.windowTo());
    }
}
