package com.ws.wsAgenticSecurityGateway.pdp.service;

import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import com.ws.wsAgenticSecurityGateway.pdp.entity.GatewayPolicyEntity;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The contract piece 12's rules rely on (intent-authZ MVP, piece 7): the facts reach the engine as
 * {@code context.intent*}, a yes/no rule fires only on {@code true}, the gate denies when its fact is false or missing,
 * and a value of the request never stands in for one the gateway sets itself (engine plan M1, item 7).
 */
class CedarPolicyEngineIntentFactsTest {

    private final CedarPolicyEngine engine = new CedarPolicyEngine();

    private static final String PERMIT_ALL = "permit(principal, action, resource);";

    private static GatewayPolicyEntity policy(String name, String text) {
        return GatewayPolicyEntity.builder().policyName(name).cedarPolicyId(name).policyText(text)
                .enabled(true).priority(100).build();
    }

    private static PolicyEvaluationRequest request(Map<String, Object> facts) {
        return PolicyEvaluationRequest.builder()
                .agentName("advisor").action("toolCall").resourceType("Tool").resourceName("alphavantage_GLOBAL_QUOTE")
                .customAttributes(new HashMap<>(facts))
                .build();
    }

    @Test
    @DisplayName("a 'context.intentOffTask == true' rule fires on true only, not on false or a missing fact")
    void yesNoRule() {
        engine.reloadPolicies(List.of(policy("allow", PERMIT_ALL), policy("off-task",
                "@id(\"off-task\")\nforbid(principal, action, resource) when { context.intentOffTask == true };")));
        assertThat(engine.evaluate(request(Map.of("intentOffTask", true))).isDenied()).isTrue();
        assertThat(engine.evaluate(request(Map.of("intentOffTask", false))).isAllowed()).isTrue();
        PolicyEvaluationResult missing = engine.evaluate(request(Map.of()));
        assertThat(missing.getDecision()).as("a missing value fails closed, it isn't read as false").isEqualTo("DENY");
        assertThat(missing.getDecisionBasis()).isEqualTo("EVAL_ERROR");
        assertThat(missing.getMatchedPolicies()).isEmpty();
    }

    @Test
    @DisplayName("the gate denies a step whose facts say 'no valid task', and allows a valid one")
    void gate() {
        engine.reloadPolicies(List.of(policy("allow", PERMIT_ALL), policy("gate",
                "@id(\"gate\")\nforbid(principal, action, resource) unless { context.intentTaskValid == true };")));
        assertThat(engine.evaluate(request(Map.of("intentOn", true, "intentTaskValid", false,
                "intentTaskStatus", "EXPIRED"))).isDenied()).isTrue();
        assertThat(engine.evaluate(request(Map.of("intentTaskValid", true))).isAllowed()).isTrue();
    }

    @Test
    @DisplayName("an ask rule on a fact gives REQUIRE_APPROVAL")
    void askRule() {
        engine.reloadPolicies(List.of(policy("allow", PERMIT_ALL), policy("research-only",
                "@id(\"research-only\")\n@outcome(\"approval\")\n"
                        + "forbid(principal, action, resource) when { context.intentChangeInResearch == true };")));
        assertThat(engine.evaluate(request(Map.of("intentChangeInResearch", true))).isApprovalRequired()).isTrue();
        assertThat(engine.evaluate(request(Map.of("intentChangeInResearch", false))).isAllowed()).isTrue();
    }

    @Test
    @DisplayName("number facts compare as their text; a same-named value never stands in for the gateway's own")
    void numbersAndNoOverride() {
        engine.reloadPolicies(List.of(policy("allow", PERMIT_ALL), policy("step-31",
                "@id(\"step-31\")\nforbid(principal, action, resource) when { context.intentStepsUsed == 31 };")));
        assertThat(engine.evaluate(request(Map.of("intentStepsUsed", 31L))).isDenied()).isTrue();
        assertThat(engine.evaluate(request(Map.of("intentStepsUsed", 30L))).isAllowed()).isTrue();

        engine.reloadPolicies(List.of(policy("allow", PERMIT_ALL), policy("needs-verified-root",
                "@id(\"needs-verified-root\")\n"
                        + "forbid(principal, action, resource) when { context.rootVerified == false };")));
        PolicyEvaluationRequest req = request(Map.of("rootVerified", false));
        req.setActChain(List.of(Map.of("type", "human", "id", "p", "verified", true)));
        assertThat(engine.evaluate(req).isAllowed()).as("the gateway's own value wins").isTrue();

        PolicyEvaluationRequest unset = request(Map.of("rootVerified", false, "hour", 3L));
        PolicyEvaluationResult notOverridden = engine.evaluate(unset);
        // Not even when the gateway left it unset on this step: the step's own value is missing, so the policy
        // couldn't be checked and the step is refused; the custom value never stood in for it.
        assertThat(notOverridden.getDecision()).isEqualTo("DENY");
        assertThat(notOverridden.getDecisionBasis()).isEqualTo("EVAL_ERROR");
        assertThat(notOverridden.getMatchedPolicies()).as("not denied by the policy reading the custom value")
                .isEmpty();
    }
}
