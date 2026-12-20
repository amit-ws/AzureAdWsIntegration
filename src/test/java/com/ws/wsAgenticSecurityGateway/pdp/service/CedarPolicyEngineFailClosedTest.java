package com.ws.wsAgenticSecurityGateway.pdp.service;

import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import com.ws.wsAgenticSecurityGateway.pdp.entity.GatewayPolicyEntity;
import com.ws.wsAgenticSecurityGateway.pdp.service.CedarPolicyEngine.PolicyAnswer;
import com.ws.wsAgenticSecurityGateway.pdp.service.CedarPolicyEngine.PolicyState;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A missing value fails closed (engine plan step 47, M6): a condition on a value the step doesn't have is neither true
 * nor false. A policy that couldn't be checked decides nothing on its own, but when the answer would change with it,
 * the step is refused with an error naming the policy and the value. Before, a missing value read as false, so a
 * forbid on one let the step through.
 */
class CedarPolicyEngineFailClosedTest {

    private static final String PERMIT_ALL = "@id(\"allow-all\") permit(principal, action, resource);";
    private static final String FORBID_RISK = "@id(\"block-risky\") forbid(principal, action, resource) "
            + "when { context.riskScore > 50 };";
    private static final String ASK_BIG = "@id(\"ask-big\") @outcome(\"approval\") @reason(\"A big amount needs a yes.\") "
            + "forbid(principal, action, resource) when { context.amount > 1000 };";

    private final CedarPolicyEngine engine = new CedarPolicyEngine();

    private PolicyEvaluationResult decide(Map<String, Object> values, String... texts) {
        return engine.evaluateEntities(rows(texts), request(values), Instant.now());
    }

    private static List<GatewayPolicyEntity> rows(String... texts) {
        List<GatewayPolicyEntity> rows = new ArrayList<>();
        for (int i = 0; i < texts.length; i++) {
            rows.add(GatewayPolicyEntity.builder().policyName("p" + i).policyText(texts[i]).enabled(true)
                    .priority(100).build());
        }
        return rows;
    }

    private static PolicyEvaluationRequest request(Map<String, Object> values) {
        PolicyEvaluationRequest r = PolicyEvaluationRequest.builder().agentName("advisor").action("toolCall")
                .resourceType("TOOL").resourceName("quote").customAttributes(values).build();
        r.setActChain(List.of(Map.of("type", "human", "id", "p", "verified", true),
                Map.of("type", "agent", "id", "advisor", "verified", true)));
        return r;
    }

    private static void refusedUnchecked(PolicyEvaluationResult r, String policy, String why) {
        assertThat(r.getDecision()).isEqualTo("DENY");
        assertThat(r.getDecisionBasis()).isEqualTo("EVAL_ERROR");
        assertThat(r.isHasErrors()).isTrue();
        assertThat(r.getMatchedPolicies()).isEmpty();
        assertThat(r.getReason()).isEqualTo("Policy '" + policy + "' couldn't be checked: " + why
                + ", so the request is denied (fail-closed).");
    }

    @Test
    @DisplayName("a forbid on a missing value, next to a permit: refused with an error naming the policy and value")
    void missingForbidRefuses() {
        PolicyEvaluationResult r = decide(Map.of(), PERMIT_ALL, FORBID_RISK);
        refusedUnchecked(r, "block-risky", "it reads context.riskScore, which this request doesn't have");
        assertThat(r.getDiagnostics()).isEqualTo("Couldn't be checked: policy 'block-risky' (it reads "
                + "context.riskScore, which this request doesn't have).");

        assertThat(decide(Map.of("riskScore", 70L), PERMIT_ALL, FORBID_RISK).decidedBy()).isEqualTo("block-risky");
        PolicyEvaluationResult low = decide(Map.of("riskScore", 10L), PERMIT_ALL, FORBID_RISK);
        assertThat(low.getDecision()).isEqualTo("ALLOW");
        assertThat(low.getDiagnostics()).isNull();
    }

    @Test
    @DisplayName("when the answer is the same either way it stands, with a note; a missing permit never grants")
    void sameAnswerEitherWay() {
        PolicyEvaluationResult noPermit = decide(Map.of(), FORBID_RISK);
        assertThat(noPermit.getDecision()).isEqualTo("DENY");
        assertThat(noPermit.getDecisionBasis()).isEqualTo("DEFAULT_DENY");
        assertThat(noPermit.isHasErrors()).isFalse();
        assertThat(noPermit.getDiagnostics()).startsWith("Couldn't be checked: policy 'block-risky'");

        String permitIfVip = "@id(\"vip-only\") permit(principal, action, resource) when { context.vip == true };";
        PolicyEvaluationResult missingPermit = decide(Map.of(), permitIfVip);
        assertThat(missingPermit.getDecision()).as("a permit that couldn't be checked never grants").isEqualTo("DENY");
        assertThat(missingPermit.getDecisionBasis()).isEqualTo("DEFAULT_DENY");
        assertThat(missingPermit.getDiagnostics()).contains("policy 'vip-only' (it reads context.vip");

        PolicyEvaluationResult otherPermit = decide(Map.of(), permitIfVip, PERMIT_ALL);
        assertThat(otherPermit.getDecision()).isEqualTo("ALLOW");
        assertThat(otherPermit.getMatchedPolicies()).containsExactly("allow-all");
        assertThat(otherPermit.getDiagnostics()).contains("policy 'vip-only'");
    }

    @Test
    @DisplayName("an ask that couldn't be checked refuses the step; one that holds still asks")
    void asks() {
        refusedUnchecked(decide(Map.of(), PERMIT_ALL, ASK_BIG), "ask-big",
                "it reads context.amount, which this request doesn't have");
        PolicyEvaluationResult big = decide(Map.of("amount", 5000L), PERMIT_ALL, ASK_BIG);
        assertThat(big.getDecision()).isEqualTo("REQUIRE_APPROVAL");
        assertThat(big.getMatchedPolicies()).containsExactly("ask-big");

        String askNight = "@id(\"ask-night\") @outcome(\"approval\") forbid(principal, action, resource) "
                + "when { context.night == true };";
        PolicyEvaluationResult stillAsks = decide(Map.of("amount", 5000L), PERMIT_ALL, ASK_BIG, askNight);
        assertThat(stillAsks.getDecision()).as("asked either way").isEqualTo("REQUIRE_APPROVAL");
        assertThat(stillAsks.getMatchedPolicies()).containsExactly("ask-big");
        assertThat(stillAsks.getDiagnostics()).contains("policy 'ask-night'");
    }

    @Test
    @DisplayName("a forbid that holds still decides at once, whatever couldn't be checked before it")
    void holdingForbidDecides() {
        String blockAll = "@id(\"block-all\") forbid(principal, action, resource) when { context.hour >= 0 };";
        PolicyEvaluationResult r = decide(Map.of(), PERMIT_ALL, FORBID_RISK, blockAll);
        assertThat(r.getDecision()).isEqualTo("DENY");
        assertThat(r.getMatchedPolicies()).containsExactly("block-all");
        assertThat(r.isHasErrors()).isFalse();
    }

    @Test
    @DisplayName("a number comparison on a value that isn't a number fails closed too")
    void notANumber() {
        refusedUnchecked(decide(Map.of("riskScore", "high"), PERMIT_ALL, FORBID_RISK), "block-risky",
                "it compares context.riskScore as a number, and this request's value isn't one");
    }

    @Test
    @DisplayName("unless and != on a missing value can't be told either; a false part still settles it")
    void unlessAndNotEqual() {
        String unlessCleared = "@id(\"needs-clearance\") forbid(principal, action, resource) "
                + "unless { context.cleared == true };";
        refusedUnchecked(decide(Map.of(), PERMIT_ALL, unlessCleared), "needs-clearance",
                "it reads context.cleared, which this request doesn't have");
        assertThat(decide(Map.of("cleared", true), PERMIT_ALL, unlessCleared).getDecision()).isEqualTo("ALLOW");
        assertThat(decide(Map.of("cleared", false), PERMIT_ALL, unlessCleared).decidedBy())
                .isEqualTo("needs-clearance");

        String notEu = "@id(\"not-eu\") forbid(principal, action, resource) when { context.region != \"eu\" };";
        refusedUnchecked(decide(Map.of(), PERMIT_ALL, notEu), "not-eu",
                "it reads context.region, which this request doesn't have");

        String both = "@id(\"both\") forbid(principal, action, resource) "
                + "when { context.hour > 25 && context.riskScore > 50 };";
        PolicyEvaluationResult settled = decide(Map.of(), PERMIT_ALL, both);
        assertThat(settled.getDecision()).as("its known part is false, so it never applies").isEqualTo("ALLOW");
        assertThat(settled.getDiagnostics()).isNull();
    }

    @Test
    @DisplayName("the gateway's own values are always there on a step with a chain, so its guards are told")
    void ownValuesAlwaysThere() {
        String guard = "@id(\"verified-root\") forbid(principal, action, resource) "
                + "when { context.rootVerified == false };";
        PolicyEvaluationResult r = decide(Map.of(), PERMIT_ALL, guard,
                "@id(\"office-hours\") forbid(principal, action, resource) when { context.hour > 23 };");
        assertThat(r.getDecision()).isEqualTo("ALLOW");
        assertThat(r.getDiagnostics()).isNull();
    }

    // ── Every policy's own answer ───────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("a dry run says how every policy answered, by the row it came from, not only the one that decided")
    void explainEveryPolicy() {
        List<GatewayPolicyEntity> set = rows(PERMIT_ALL, FORBID_RISK, ASK_BIG, "not a policy at all");
        set.get(1).setSystemRule(true);
        CedarPolicyEngine.Explained e = engine.explain(set, request(Map.of("amount", 5000L)), Instant.now());

        assertThat(e.result().getDecision()).as("decided exactly as a live step").isEqualTo("DENY");
        assertThat(e.result().getDecisionBasis()).isEqualTo("EVAL_ERROR");
        assertThat(e.answers()).extracting(PolicyAnswer::row).containsExactly(0, 1, 2);
        assertThat(e.answers()).extracting(PolicyAnswer::id).containsExactly("allow-all", "block-risky", "ask-big");
        assertThat(e.answers()).extracting(PolicyAnswer::state).containsExactly(PolicyState.APPLIES,
                PolicyState.COULD_NOT_CHECK, PolicyState.APPLIES);
        assertThat(e.answers()).extracting(PolicyAnswer::permit).containsExactly(true, false, false);
        assertThat(e.answers()).extracting(PolicyAnswer::asks).containsExactly(false, false, true);
        assertThat(e.answers()).extracting(PolicyAnswer::system).containsExactly(false, true, false);
        PolicyAnswer unchecked = e.answers().get(1);
        assertThat(unchecked.value()).isEqualTo("context.riskScore");
        assertThat(unchecked.notNumber()).isFalse();

        CedarPolicyEngine.Explained low = engine.explain(set, request(Map.of("amount", 5L, "riskScore", 1L)),
                Instant.now());
        assertThat(low.result().getDecision()).isEqualTo("ALLOW");
        assertThat(low.answers()).extracting(PolicyAnswer::state).containsExactly(PolicyState.APPLIES,
                PolicyState.DOES_NOT_APPLY, PolicyState.DOES_NOT_APPLY);
        assertThat(low.answers().get(1).value()).isNull();
    }

    @Test
    @DisplayName("a dry run decides the same as the live engine, policy for policy")
    void explainMatchesLive() {
        List<GatewayPolicyEntity> set = rows(PERMIT_ALL, FORBID_RISK, ASK_BIG);
        for (Map<String, Object> values : List.<Map<String, Object>>of(Map.of(), Map.of("riskScore", 99L),
                Map.of("riskScore", 1L), Map.of("riskScore", 1L, "amount", 5000L), Map.of("riskScore", "x"))) {
            PolicyEvaluationResult live = engine.evaluateEntities(set, request(values), Instant.now());
            PolicyEvaluationResult dry = engine.explain(set, request(values), Instant.now()).result();
            assertThat(dry.getDecision()).as(values.toString()).isEqualTo(live.getDecision());
            assertThat(dry.getMatchedPolicies()).as(values.toString()).isEqualTo(live.getMatchedPolicies());
            assertThat(dry.getDecisionBasis()).as(values.toString()).isEqualTo(live.getDecisionBasis());
            assertThat(dry.getReason()).as(values.toString()).isEqualTo(live.getReason());
        }
    }
}
