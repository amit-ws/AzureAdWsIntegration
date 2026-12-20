package com.ws.wsAgenticSecurityGateway.pdp.service;

import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import com.ws.wsAgenticSecurityGateway.pdp.entity.GatewayPolicyEntity;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyReadCheck.Names;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyReadCheck.Problem;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The presence test, Cedar's {@code has} (engine plan step 47, M6). A missing value fails closed, so a policy for steps
 * that have a value, such as an agent's version or a header attribute, tests for it first:
 * {@code context has region && context.region == "us"}. A has test is always told: it never leaves a policy unchecked,
 * so a step without the value is skipped by that policy instead of refused.
 */
class PolicyHasTest {

    private static final String HEAD = "forbid(principal, action, resource)";
    private static final Names NAMES = new Names(Set.of("region", "tier"), Set.of("legacy"),
            Map.of("region", PolicyValueType.TEXT, "tier", PolicyValueType.TEXT));

    private static List<Problem> check(String condition) {
        return PolicyReadCheck.check(HEAD + " when { " + condition + " };", NAMES);
    }

    private static String refused(String condition) {
        List<Problem> problems = check(condition);
        assertThat(problems).as(condition).hasSize(1);
        return problems.get(0).message();
    }

    @Test
    @DisplayName("saving: has on any value a policy may read, in lower case, and both readings agree")
    void savedWhenKnown() {
        for (String fine : new String[]{"context has region", "context has region && context.region == \"us\"",
                "(context has region) && context.region != \"eu\"", "principal has version", "resource has serverName",
                "context has sourceIp && context.sourceIp like \"10.*\"",
                "context.argumentsFlat == \"context has region\""}) {
            assertThat(check(fine)).as(fine).isEmpty();
        }
        assertThat(PolicyReadCheck.check(HEAD + " unless { context has region };", NAMES)).isEmpty();
        assertThat(refused("context Has region")).isEqualTo("Write \"Has\" in lower case.");
        assertThat(refused("context has")).contains("context has");
    }

    @Test
    @DisplayName("saving: an unknown or switched-off name in a has test is refused, since the test would always be false")
    void refusedWhenUnknown() {
        assertThat(refused("context has regoin")).isEqualTo("The gateway has no value called \"context.regoin\", so no "
                + "step has it and this test would always be false. Did you mean \"context has region\"?");
        assertThat(refused("principal has versoin")).startsWith("The gateway has no agent detail called "
                + "\"principal.versoin\", so no step has it and this test would always be false.")
                .endsWith("Did you mean \"principal has version\"?");
        assertThat(refused("resource has colour")).startsWith("The gateway has no resource detail called "
                + "\"resource.colour\", so no step has it and this test would always be false.");
        assertThat(refused("context has legacy")).isEqualTo("The custom attribute \"legacy\" is switched off, so no "
                + "step gets its value and this test would always be false. Switch it on first.");
        assertThat(refused("context.regoin == \"us\"")).as("a comparison keeps its own words")
                .contains("this condition could never be checked. Did you mean \"context.region\"?");
    }

    @Test
    @DisplayName("deciding: a policy that tests first skips a step without the value; one that doesn't refuses it")
    void skipsInsteadOfRefusing() {
        CedarPolicyEngine engine = new CedarPolicyEngine();
        GatewayPolicyEntity allow = row("allow-all", "@id(\"allow-all\") permit(principal, action, resource);");
        GatewayPolicyEntity tested = row("no-us", "@id(\"no-us\") forbid(principal, action, resource) "
                + "when { context has region && context.region == \"us\" };");
        GatewayPolicyEntity untested = row("no-us-untested", "@id(\"no-us-untested\") forbid(principal, action, "
                + "resource) when { context.region == \"us\" };");

        PolicyEvaluationResult skipped = engine.evaluateEntities(List.of(allow, tested), step(Map.of()), Instant.now());
        assertThat(skipped.getDecision()).isEqualTo("ALLOW");
        assertThat(skipped.getDecisionBasis()).isNotEqualTo("EVAL_ERROR");
        assertThat(engine.evaluateEntities(List.of(allow, tested), step(Map.of("region", "us")), Instant.now())
                .decidedBy()).isEqualTo("no-us");
        assertThat(engine.evaluateEntities(List.of(allow, tested), step(Map.of("region", "eu")), Instant.now())
                .getDecision()).isEqualTo("ALLOW");

        PolicyEvaluationResult refused = engine.evaluateEntities(List.of(allow, untested), step(Map.of()),
                Instant.now());
        assertThat(refused.getDecision()).isEqualTo("DENY");
        assertThat(refused.getDecisionBasis()).isEqualTo("EVAL_ERROR");
    }

    @Test
    @DisplayName("deciding: has is always told, as when or unless, on context and on the agent's details")
    void alwaysTold() {
        CedarPolicyEngine engine = new CedarPolicyEngine();
        GatewayPolicyEntity allow = row("allow-all", "@id(\"allow-all\") permit(principal, action, resource);");
        GatewayPolicyEntity needsRegion = row("needs-region", "@id(\"needs-region\") forbid(principal, action, "
                + "resource) unless { context has region };");
        PolicyEvaluationResult without = engine.evaluateEntities(List.of(allow, needsRegion), step(Map.of()),
                Instant.now());
        assertThat(without.decidedBy()).as("blocked by the policy itself, not as unchecked").isEqualTo("needs-region");
        assertThat(without.getDecisionBasis()).isNotEqualTo("EVAL_ERROR");
        assertThat(engine.evaluateEntities(List.of(allow, needsRegion), step(Map.of("region", "eu")), Instant.now())
                .getDecision()).isEqualTo("ALLOW");

        GatewayPolicyEntity oldVersion = row("old-version", "@id(\"old-version\") forbid(principal, action, resource) "
                + "when { principal has version && principal.version == \"0.9\" };");
        PolicyEvaluationRequest noVersion = step(Map.of());
        assertThat(engine.evaluateEntities(List.of(allow, oldVersion), noVersion, Instant.now()).getDecision())
                .as("an agent without a version is skipped, not refused").isEqualTo("ALLOW");
        PolicyEvaluationRequest old = step(Map.of());
        old.setAgentVersion("0.9");
        assertThat(engine.evaluateEntities(List.of(allow, oldVersion), old, Instant.now()).decidedBy())
                .isEqualTo("old-version");
    }

    @Test
    @DisplayName("a has test names the value: it counts for request values and for attributes a policy uses")
    void namesTheValue() {
        assertThat(PolicyReadCheck.namesAnyOf("forbid(principal, action, resource) when { context has region };",
                Set.of("region"))).isTrue();
        assertThat(PolicyReadCheck.namesAnyOf("forbid(principal, action, resource) when {\n  context  has\tregion\n};",
                Set.of("region"))).isTrue();
        assertThat(PolicyReadCheck.namesAnyOf("forbid(principal, action, resource) when { context.region == \"x\" };",
                Set.of("region"))).isTrue();
        assertThat(PolicyReadCheck.namesAnyOf("forbid(principal, action, resource) when { context has regionCode };",
                Set.of("region"))).isFalse();
        assertThat(PolicyReadCheck.namesAnyOf("// context has region\nforbid(principal, action, resource);",
                Set.of("region"))).as("a comment names nothing").isFalse();
        assertThat(PolicyReadCheck.namesAnyOf("forbid(principal, action, resource) when { principal has region };",
                Set.of("region"))).as("only context values").isFalse();
    }

    private static GatewayPolicyEntity row(String name, String text) {
        return GatewayPolicyEntity.builder().policyName(name).policyText(text).enabled(true).priority(100).build();
    }

    private static PolicyEvaluationRequest step(Map<String, Object> values) {
        PolicyEvaluationRequest r = PolicyEvaluationRequest.builder().agentName("advisor").action("toolCall")
                .resourceType("TOOL").resourceName("lookup").customAttributes(new HashMap<>(values)).build();
        r.setActChain(List.of(Map.of("type", "human", "id", "p", "verified", true),
                Map.of("type", "agent", "id", "advisor", "verified", true)));
        return r;
    }
}
