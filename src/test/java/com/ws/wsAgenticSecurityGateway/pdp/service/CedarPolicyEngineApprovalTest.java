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
 * The engine's third answer, REQUIRE_APPROVAL (intent-authZ MVP, piece 1).
 *
 * <p>A {@code forbid} marked {@code @outcome("approval")} is an "ask" rule: when it matches and a permit also
 * matches, the answer is REQUIRE_APPROVAL instead of DENY. A plain {@code forbid} stays a hard DENY that no
 * approval can lift, and it wins over any ask rule whatever the policy order. An ask rule can never create a
 * permission: with no matching permit the answer stays DENY.
 */
class CedarPolicyEngineApprovalTest {

    private final CedarPolicyEngine engine = new CedarPolicyEngine();

    private static final String PERMIT_ALL = "permit(principal, action, resource);";
    private static final String ASK_ON_WRITE =
            "@id(\"ask-on-write\")\n@outcome(\"approval\")\n"
                    + "forbid(principal, action, resource) when { context.actionKind == \"write\" };";
    private static final String HARD_OFF_TASK =
            "@id(\"off-task\")\n"
                    + "forbid(principal, action, resource) when { context.onTask == false };";

    @Test
    @DisplayName("permit + matching ask rule → REQUIRE_APPROVAL (not ALLOW, not DENY)")
    void permitPlusMatchingAskRule_requiresApproval() {
        engine.reloadPolicies(List.of(
                policy("allow-all", PERMIT_ALL),
                policy("ask-on-write", ASK_ON_WRITE)));

        PolicyEvaluationResult result = engine.evaluate(request(Map.of("actionKind", "write")));

        assertThat(result.getDecision()).isEqualTo("REQUIRE_APPROVAL");
        assertThat(result.isApprovalRequired()).isTrue();
        assertThat(result.isAllowed()).isFalse();
        assertThat(result.isDenied()).isFalse();
        assertThat(result.getMatchedPolicies()).containsExactly("ask-on-write");
        assertThat(result.decidedBy()).isEqualTo("ask-on-write");
    }

    @Test
    @DisplayName("ask rule that does not match → ALLOW as before")
    void askRuleNotMatching_allows() {
        engine.reloadPolicies(List.of(
                policy("allow-all", PERMIT_ALL),
                policy("ask-on-write", ASK_ON_WRITE)));

        PolicyEvaluationResult result = engine.evaluate(request(Map.of("actionKind", "read")));

        assertThat(result.isAllowed()).isTrue();
        assertThat(result.isApprovalRequired()).isFalse();
    }

    @Test
    @DisplayName("hard forbid beats an ask rule when the ask rule comes first")
    void hardForbidBeatsAskRule_askFirst() {
        engine.reloadPolicies(List.of(
                policy("allow-all", PERMIT_ALL),
                policy("ask-on-write", ASK_ON_WRITE),
                policy("off-task", HARD_OFF_TASK)));

        PolicyEvaluationResult result = engine.evaluate(request(Map.of("actionKind", "write", "onTask", false)));

        assertThat(result.isDenied()).isTrue();
        assertThat(result.getMatchedPolicies()).containsExactly("off-task");
    }

    @Test
    @DisplayName("hard forbid beats an ask rule when the hard forbid comes first")
    void hardForbidBeatsAskRule_hardFirst() {
        engine.reloadPolicies(List.of(
                policy("off-task", HARD_OFF_TASK),
                policy("allow-all", PERMIT_ALL),
                policy("ask-on-write", ASK_ON_WRITE)));

        PolicyEvaluationResult result = engine.evaluate(request(Map.of("actionKind", "write", "onTask", false)));

        assertThat(result.isDenied()).isTrue();
        assertThat(result.getMatchedPolicies()).containsExactly("off-task");
    }

    @Test
    @DisplayName("ask rule with no matching permit → DENY (an ask can never create a permission)")
    void askRuleWithoutPermit_isDeny() {
        engine.reloadPolicies(List.of(policy("ask-on-write", ASK_ON_WRITE)));

        PolicyEvaluationResult result = engine.evaluate(request(Map.of("actionKind", "write")));

        assertThat(result.isDenied()).isTrue();
        assertThat(result.isApprovalRequired()).isFalse();
    }

    @Test
    @DisplayName("two matching ask rules → REQUIRE_APPROVAL listing both, in policy order")
    void twoAskRules_bothListed() {
        String askOnSend = "@id(\"ask-on-send\")\n@outcome(\"approval\")\n"
                + "forbid(principal, action, resource) when { context.sendAsked == false };";
        engine.reloadPolicies(List.of(
                policy("allow-all", PERMIT_ALL),
                policy("ask-on-write", ASK_ON_WRITE),
                policy("ask-on-send", askOnSend)));

        PolicyEvaluationResult result = engine.evaluate(request(Map.of("actionKind", "write", "sendAsked", false)));

        assertThat(result.isApprovalRequired()).isTrue();
        assertThat(result.getMatchedPolicies()).containsExactly("ask-on-write", "ask-on-send");
    }

    @Test
    @DisplayName("@outcome(\"approval\") on a permit is ignored: the permit still allows")
    void outcomeAnnotationOnPermit_isIgnored() {
        engine.reloadPolicies(List.of(policy("odd-permit", "@outcome(\"approval\")\n" + PERMIT_ALL)));

        PolicyEvaluationResult result = engine.evaluate(request(Map.of()));

        assertThat(result.isAllowed()).isTrue();
    }

    @Test
    @DisplayName("@outcome annotation tolerates spaces")
    void outcomeAnnotation_toleratesSpaces() {
        String spaced = "@id(\"ask-spaced\") @outcome ( \"approval\" ) "
                + "forbid(principal, action, resource) when { context.actionKind == \"write\" };";
        engine.reloadPolicies(List.of(policy("allow-all", PERMIT_ALL), policy("ask-spaced", spaced)));

        PolicyEvaluationResult result = engine.evaluate(request(Map.of("actionKind", "write")));

        assertThat(result.isApprovalRequired()).isTrue();
    }

    @Test
    @DisplayName("a forbid without @outcome stays a hard DENY (unchanged behaviour)")
    void plainForbid_staysHardDeny() {
        engine.reloadPolicies(List.of(policy("allow-all", PERMIT_ALL), policy("off-task", HARD_OFF_TASK)));

        PolicyEvaluationResult result = engine.evaluate(request(Map.of("onTask", false)));

        assertThat(result.isDenied()).isTrue();
        assertThat(result.isApprovalRequired()).isFalse();
    }

    @Test
    @DisplayName("gate rule written with 'unless … == true' denies when the fact is missing (fail closed)")
    void unlessGate_missingFactDenies() {
        String gate = "@id(\"task-valid-gate\")\n"
                + "forbid(principal, action, resource) unless { context.intentTaskValid == true };";
        engine.reloadPolicies(List.of(policy("allow-all", PERMIT_ALL), policy("task-valid-gate", gate)));

        assertThat(engine.evaluate(request(Map.of())).isDenied()).isTrue();
        assertThat(engine.evaluate(request(Map.of("intentTaskValid", false))).isDenied()).isTrue();
        assertThat(engine.evaluate(request(Map.of("intentTaskValid", true))).isAllowed()).isTrue();
    }

    private static GatewayPolicyEntity policy(String name, String text) {
        return GatewayPolicyEntity.builder()
                .policyName(name)
                .cedarPolicyId(name)
                .policyText(text)
                .enabled(true)
                .priority(100)
                .build();
    }

    private static PolicyEvaluationRequest request(Map<String, Object> facts) {
        PolicyEvaluationRequest req = PolicyEvaluationRequest.builder()
                .agentName("test-agent")
                .action("toolCall")
                .resourceName("broker_place_order")
                .resourceType("TOOL")
                .build();
        req.setActChain(List.of(
                Map.of("type", "human", "id", "sarah", "verified", true),
                Map.of("type", "agent", "id", "advisor", "verified", true)));
        req.setCustomAttributes(new HashMap<>(facts));
        return req;
    }
}
