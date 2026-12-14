package com.ws.wsAgenticSecurityGateway.pdp.dto;

import java.time.LocalDateTime;
import java.util.List;

/**
 * CISO Policy-Activity report — per-policy decision stats plus a tenant coverage roll-up. Every value is derived
 * from the {@code pdp_audit_log} decision ledger (see {@code PolicyActivityService}); nothing is fabricated.
 */
public record PolicyActivityReport(List<PolicyActivity> policies, Summary summary) {

    /**
     * One policy's decision activity by outcome (a step held for the person is never counted as denied).
     * {@code dead == true} ⇒ the policy exists in the catalog but the ledger has
     * never attributed a decision to it (a candidate for review/removal). {@code lastFired} is null when dead.
     */
    public record PolicyActivity(
            String policyName,
            String cedarPolicyId,
            String effect,
            boolean enabled,
            long evaluations,
            long allows,
            long denies,
            long held,
            long approvedRuns,
            LocalDateTime lastFired,
            boolean dead) {}

    /**
     * Tenant roll-up: policy counts (total / fired / dead) and the tenant's decisions by outcome (allowed, denied,
     * held for the person, approved runs) and by what decided them: the tenant's own policies, the gateway's intent
     * rules, a policy since removed, or no policy (no match, no policies, or a failed check).
     * {@code attributedDecisions} is the first three together and {@code unattributedDecisions} the last.
     */
    public record Summary(
            int totalPolicies,
            int firedPolicies,
            int deadPolicies,
            long totalDecisions,
            long allows,
            long denies,
            long held,
            long approvedRuns,
            long attributedDecisions,
            long unattributedDecisions,
            long byYourPolicies,
            long byIntentRules,
            long byRemovedPolicies,
            long noPolicy) {}
}
