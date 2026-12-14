package com.ws.wsAgenticSecurityGateway.pdp.service;

import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentRuleSet;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyActivityReport;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyActivityReport.PolicyActivity;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyActivityReport.Summary;
import com.ws.wsAgenticSecurityGateway.pdp.entity.GatewayPolicyEntity;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.sql.Timestamp;
import java.time.LocalDateTime;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Merge logic for the Policy-Activity report: ledger aggregates joined onto the policy catalog, dead-policy
 * detection, ordering, and coverage roll-up. The native SQL itself (multi-policy split via unnest) is validated
 * against the real database; here we pin the pure-Java merge so it can't silently regress.
 */
class PolicyActivityServiceTest {

    private final PdpAuditLogRepository pdpRepo = mock(PdpAuditLogRepository.class);
    private final PolicyService policyService = mock(PolicyService.class);
    private final PolicyActivityService service = new PolicyActivityService(pdpRepo, policyService);

    @BeforeEach
    void setTenant() {
        TenantContext.set("acme");
    }

    @AfterEach
    void clearTenant() {
        TenantContext.clear();
    }

    @Test
    void mergesLedgerActivityWithCatalog_flagsDeadPolicies_andRollsUpCoverage() {
        LocalDateTime fired = LocalDateTime.of(2026, 8, 13, 0, 31, 39);

        // Ledger [id, evaluations, allows, denies, last fired, held, approved runs]: 'grant' decided 87 (all ALLOW),
        // 'block' decided 8 (all DENY), 'ask-orders' asked the person 10 times and 3 of those ran on approval;
        // 'dormant' never appears → dead.
        when(pdpRepo.aggregatePolicyActivity(anyString())).thenReturn(List.of(
                new Object[]{ "grant", 87L, 87L, 0L, Timestamp.valueOf(fired), 0L, 0L },
                new Object[]{ "block", 8L, 0L, 8L, Timestamp.valueOf(fired), 0L, 0L },
                new Object[]{ "ask-orders", 10L, 0L, 0L, Timestamp.valueOf(fired), 7L, 3L }));
        // Coverage [total, allowed, denied, held, approved runs, by your policies, by intent rules, by removed
        // policies, no policy]: 120 decisions; 87 allowed, 13 denied, 15 held, 5 approved runs; 100 decided by the
        // tenant's policies, 12 by intent rules, 3 by a policy since removed, 5 by none.
        // (Explicit <Object[]> witness: List.of(singleArray) would otherwise spread it into List<Object>.)
        when(pdpRepo.policyReportCoverage(anyString(), anyString())).thenReturn(List.<Object[]>of(
                new Object[]{ 120L, 87L, 13L, 15L, 5L, 100L, 12L, 3L, 5L }));

        when(policyService.getAllPolicies()).thenReturn(List.of(
                policy("grant", "PERMIT", true),
                policy("block", "FORBID", false),
                policy("ask-orders", "FORBID", true),
                policy("dormant", "PERMIT", true)));

        PolicyActivityReport report = service.getPolicyActivity();

        // Most-active first, dead sinks to the bottom.
        assertThat(report.policies()).extracting(PolicyActivity::cedarPolicyId)
                .containsExactly("grant", "ask-orders", "block", "dormant");

        PolicyActivity grant = report.policies().get(0);
        assertThat(grant.evaluations()).isEqualTo(87);
        assertThat(grant.allows()).isEqualTo(87);
        assertThat(grant.denies()).isEqualTo(0);
        assertThat(grant.enabled()).isTrue();
        assertThat(grant.dead()).isFalse();
        assertThat(grant.lastFired()).isEqualTo(fired);

        PolicyActivity asks = report.policies().get(1);
        assertThat(asks.held()).isEqualTo(7);
        assertThat(asks.approvedRuns()).isEqualTo(3);
        assertThat(asks.denies()).isZero();                   // waiting for the person is not a denial
        assertThat(asks.allows()).isZero();

        PolicyActivity block = report.policies().get(2);
        assertThat(block.denies()).isEqualTo(8);
        assertThat(block.enabled()).isFalse();

        PolicyActivity dormant = report.policies().get(3);
        assertThat(dormant.dead()).isTrue();
        assertThat(dormant.evaluations()).isZero();
        assertThat(dormant.allows()).isZero();
        assertThat(dormant.held()).isZero();
        assertThat(dormant.lastFired()).isNull();

        Summary s = report.summary();
        assertThat(s.totalPolicies()).isEqualTo(4);
        assertThat(s.firedPolicies()).isEqualTo(3);
        assertThat(s.deadPolicies()).isEqualTo(1);
        assertThat(s.totalDecisions()).isEqualTo(120);
        assertThat(s.allows()).isEqualTo(87);
        assertThat(s.denies()).isEqualTo(13);
        assertThat(s.held()).isEqualTo(15);
        assertThat(s.approvedRuns()).isEqualTo(5);
        assertThat(s.byYourPolicies()).isEqualTo(100);
        assertThat(s.byIntentRules()).isEqualTo(12);
        assertThat(s.byRemovedPolicies()).isEqualTo(3);
        assertThat(s.noPolicy()).isEqualTo(5);
        assertThat(s.attributedDecisions()).isEqualTo(115);   // by a policy or rule, present or removed
        assertThat(s.unattributedDecisions()).isEqualTo(5);   // no policy matched: never "attributed"
    }

    @Test
    void theRollUpNamesTheGatewaysIntentRules_soTheirDecisionsAreNotCountedAsAnotherPolicys() {
        service.setIntentRuleSet(new IntentRuleSet(new CedarPolicyEngine()));
        when(pdpRepo.aggregatePolicyActivity(anyString())).thenReturn(List.of());
        when(policyService.getAllPolicies()).thenReturn(List.of());
        when(pdpRepo.policyReportCoverage(eq("acme"), anyString())).thenReturn(List.of());

        Summary s = service.getPolicyActivity().summary();

        org.mockito.ArgumentCaptor<String> rules = org.mockito.ArgumentCaptor.forClass(String.class);
        verify(pdpRepo).policyReportCoverage(eq("acme"), rules.capture());
        assertThat(List.of(rules.getValue().split(","))).contains("intent-off-task", "intent-change-not-confirmed")
                .allMatch(id -> id.startsWith("intent-"));
        // No rows (an empty ledger) reads as zero everywhere, never an error.
        assertThat(s.totalDecisions()).isZero();
        assertThat(s.noPolicy()).isZero();
    }

    @Test
    void withoutTheIntentRules_theRollUpStillRuns_withNoRuleIds() {
        when(pdpRepo.aggregatePolicyActivity(anyString())).thenReturn(List.of());
        when(policyService.getAllPolicies()).thenReturn(List.of());
        when(pdpRepo.policyReportCoverage(eq("acme"), eq(""))).thenReturn(List.<Object[]>of(
                new Object[]{ 4L, 4L, 0L, 0L, 0L, 0L, 0L, 4L, 0L }));
        assertThat(service.getPolicyActivity().summary().byRemovedPolicies()).isEqualTo(4);
    }

    private static GatewayPolicyEntity policy(String cedarId, String effect, boolean enabled) {
        return GatewayPolicyEntity.builder()
                .policyName(cedarId)
                .cedarPolicyId(cedarId)
                .effect(effect)
                .enabled(enabled)
                .build();
    }
}
