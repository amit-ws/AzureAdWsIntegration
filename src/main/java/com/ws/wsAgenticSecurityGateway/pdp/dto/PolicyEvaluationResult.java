package com.ws.wsAgenticSecurityGateway.pdp.dto;

import com.fasterxml.jackson.annotation.JsonInclude;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.Set;

@Data
@NoArgsConstructor
@AllArgsConstructor
@Builder(toBuilder = true)
public class PolicyEvaluationResult {

    private String decision;

    private Set<String> matchedPolicies;

    private String reason;

    private long evaluationDurationMs;

    private boolean hasErrors;

    private String diagnostics;

    /**
     * Why this decision was reached, for the audit trail — used only when {@link #matchedPolicies} is empty
     * (no rule decided). One of: {@code POLICY_MATCH} (a policy in matchedPolicies decided), {@code DEFAULT_DENY}
     * (no permit matched), {@code NO_POLICIES} (empty policy set), {@code EVAL_ERROR} (fail-closed). Lets a
     * denial attribute to <em>something</em> instead of pointing at zero policies.
     */
    private String decisionBasis;

    /**
     * A plain notice beside the decision, for the person's trail and the agent, or null (never written then):
     * {@link #NOTICE_TOOL_CHANGED}, when a step in On was blocked or asked only because its tool changed beyond wording
     * since it was reviewed (build order step 41); {@link #NOTICE_HANDOVER_ADDRESS}, {@link #NOTICE_HANDOVER_UNCHECKED}
     * or {@link #NOTICE_HANDOVER_AMOUNT}, when a step in On that hands work to another agent was blocked only for what
     * its message carries (build order steps 63 and 66).
     */
    @JsonInclude(JsonInclude.Include.NON_NULL)
    private String notice;

    /** {@link #notice}: the step's tool changed since it was reviewed and needs an admin's approval. */
    public static final String NOTICE_TOOL_CHANGED = "TOOL_CHANGED";
    /** {@link #notice}: the message for another agent carries an address the person's request doesn't have. */
    public static final String NOTICE_HANDOVER_ADDRESS = "HANDOVER_ADDRESS";
    /** {@link #notice}: the message for another agent is too large or too deeply encoded to check. */
    public static final String NOTICE_HANDOVER_UNCHECKED = "HANDOVER_UNCHECKED";
    /** {@link #notice}: the message for another agent carries an amount of money the request doesn't allow. */
    public static final String NOTICE_HANDOVER_AMOUNT = "HANDOVER_AMOUNT";
    /** The notices a decision may carry, each a fixed word. */
    public static final java.util.Set<String> NOTICES = java.util.Set.of(NOTICE_TOOL_CHANGED, NOTICE_HANDOVER_ADDRESS,
            NOTICE_HANDOVER_UNCHECKED, NOTICE_HANDOVER_AMOUNT);

    public boolean isAllowed() {
        return "ALLOW".equalsIgnoreCase(decision);
    }

    public boolean isDenied() {
        return "DENY".equalsIgnoreCase(decision);
    }

    /**
     * The third answer (intent-authZ MVP): a permit matched, but an "ask" rule ({@code forbid} marked
     * {@code @outcome("approval")}) also matched, so the action may run only after a person approves it.
     * Callers must treat anything that is not {@link #isAllowed()} as a stop.
     */
    public boolean isApprovalRequired() {
        return "REQUIRE_APPROVAL".equalsIgnoreCase(decision);
    }

    /**
     * Stable attribution for the audit log: the deciding policy id(s) when a policy decided, else the synthetic
     * basis marker ({@code DEFAULT_DENY} / {@code NO_POLICIES} / {@code EVAL_ERROR}). Never null for a rendered
     * decision — so "which policy decided request R" always resolves to a concrete, queryable value.
     */
    public String decidedBy() {
        if (matchedPolicies != null && !matchedPolicies.isEmpty()) {
            return String.join(",", matchedPolicies);
        }
        if (decisionBasis != null && !decisionBasis.isBlank()) {
            return decisionBasis;
        }
        return hasErrors ? "EVAL_ERROR" : "DEFAULT_DENY";
    }

    public static PolicyEvaluationResult allow(Set<String> matchedPolicies, long durationMs) {
        return PolicyEvaluationResult.builder()
                .decision("ALLOW")
                .matchedPolicies(matchedPolicies)
                .reason("Permitted by policy: " + matchedPolicies)
                .decisionBasis("POLICY_MATCH")
                .evaluationDurationMs(durationMs)
                .build();
    }

    /**
     * A permit matched and one or more ask rules matched: the action needs a person's approval. The decision
     * string is exactly {@code REQUIRE_APPROVAL} (16 chars), which fits the audit timeline's
     * {@code pdp_decision varchar(16)} column; never lengthen it.
     */
    public static PolicyEvaluationResult requireApproval(Set<String> askPolicies, long durationMs) {
        return PolicyEvaluationResult.builder()
                .decision("REQUIRE_APPROVAL")
                .matchedPolicies(askPolicies)
                .reason("Approval required by policy: " + askPolicies)
                .decisionBasis("POLICY_MATCH")
                .evaluationDurationMs(durationMs)
                .build();
    }

    public static PolicyEvaluationResult deny(Set<String> matchedPolicies, String reason, long durationMs) {
        return PolicyEvaluationResult.builder()
                .decision("DENY")
                .matchedPolicies(matchedPolicies)
                .reason(reason)
                .decisionBasis((matchedPolicies == null || matchedPolicies.isEmpty()) ? "DEFAULT_DENY" : "POLICY_MATCH")
                .evaluationDurationMs(durationMs)
                .build();
    }

    public static PolicyEvaluationResult deny(Set<String> matchedPolicies, long durationMs) {
        String reason = matchedPolicies.isEmpty()
                ? "No matching permit policy (default deny)"
                : "Denied by policy: " + matchedPolicies;
        return deny(matchedPolicies, reason, durationMs);
    }

    public static PolicyEvaluationResult noPolicies(long durationMs) {
        return PolicyEvaluationResult.builder()
                .decision("DENY")
                .matchedPolicies(Set.of())
                .reason("No policies configured — default deny (add a permit policy to allow access)")
                .decisionBasis("NO_POLICIES")
                .evaluationDurationMs(durationMs)
                .build();
    }
}
