package com.ws.wsAgenticSecurityGateway.ciso.dto;

import java.time.LocalDate;
import java.time.LocalDateTime;
import java.util.List;

/**
 * A "time machine" reconstruction of governance as it was <em>observed</em> over a past window, replayed from the
 * timestamped decision ledger. It answers "as of / through date T: which agents were active, what did they do
 * (allow/deny), which policies were actually deciding, who was accountable, and what did the gate enforce?"
 *
 * <p><b>Observed, not declared.</b> The gateway does not version policies, so this reflects what was actually
 * exercised — not policy text that existed but was never triggered, and not a config diff over time. The window is
 * bounded to the ledger's coverage. (A true declared-config time machine needs the policy-versioning feature — see
 * {@code docs/policy-versioning-design.md}.) Read-only, tenant-scoped; every number is a real recorded decision.
 */
public record PointInTimeSnapshot(
        String tenant,
        LocalDateTime generatedAt,
        LocalDate windowFrom,
        LocalDate windowTo,
        LocalDate ledgerStart,
        LocalDate ledgerEnd,
        Summary summary,
        List<PolicyInForce> effectivePolicies,
        List<AgentSnapshot> agents,
        List<DecisionEvent> recentEvents,
        List<String> notes) {

    /**
     * The window's decisions by outcome: {@code allowed} went ahead, {@code denied} were blocked, {@code held} waited
     * for the person, and {@code approvedRuns} are the runs of held steps the person approved (each counted once).
     */
    public record Summary(
            long decisions,
            long allowed,
            long denied,
            long held,
            long approvedRuns,
            long defaultDeny,
            long forbidDeny,
            int activeAgents,
            long governedEvaluations,
            int distinctHumans,
            long accountable,
            long unrooted,
            int effectivePolicies) {}

    /**
     * A policy or intent rule observed deciding requests in the window, with its decisions by outcome. {@code title}
     * is the admin's name for a policy or the rule's title; {@code kind} says which it is ("Policy" or "Intent
     * rule"); {@code state} is how it stands now in plain words (a policy: "Enabled", "Disabled" or "Removed"; an
     * intent rule: "Enforced", "Watched, not enforced" or "Not in use (intent is off)"). {@code stillPresent} and
     * {@code stillEnabled} compare to now: an intent rule counts as enabled only while intent is On.
     */
    public record PolicyInForce(
            String policyId,
            String title,
            String kind,
            String state,
            long decisions,
            long allowed,
            long denied,
            long held,
            long approvedRuns,
            boolean stillPresent,
            boolean stillEnabled) {}

    /** One agent's observed footprint in the window, its decisions by outcome as in {@link Summary}. */
    public record AgentSnapshot(
            String agentName,
            long decisions,
            long allowed,
            long denied,
            long held,
            long approvedRuns,
            int distinctResources) {}
}
