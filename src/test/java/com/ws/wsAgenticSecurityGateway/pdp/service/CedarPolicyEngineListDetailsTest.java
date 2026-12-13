package com.ws.wsAgenticSecurityGateway.pdp.service;

import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.entity.GatewayPolicyEntity;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * On the four list details (roles, realmRoles, clientRoles, groups), contains checks for one exact item, so "admin"
 * no longer matches "superadmin" (engine plan M1, D30). Every other value keeps its text match.
 */
class CedarPolicyEngineListDetailsTest {

    private final CedarPolicyEngine engine = new CedarPolicyEngine();

    private void only(String text) {
        engine.reloadPolicies(List.of(GatewayPolicyEntity.builder().policyName("p").cedarPolicyId("p")
                .policyText(text).enabled(true).priority(100).build()));
    }

    private static PolicyEvaluationRequest step(List<String> roles, List<String> groups) {
        return PolicyEvaluationRequest.builder().agentName("advisor").action("toolCall").resourceType("Tool")
                .resourceName("t").agentRoles(roles).realmRoles(roles).clientRoles(roles).agentGroups(groups)
                .arguments(Map.of("id", 7)).build();
    }

    @Test
    @DisplayName("contains on each list detail matches one exact item")
    void exactItem() {
        for (String list : List.of("roles", "realmRoles", "clientRoles", "groups")) {
            only("permit(principal, action, resource) when { principal." + list + ".contains(\"admin\") };");
            assertThat(engine.evaluate(step(List.of("superadmin", "admins"), List.of("superadmin", "admins")))
                    .isAllowed()).as(list).isFalse();
            assertThat(engine.evaluate(step(List.of("x", "admin"), List.of("x", "admin"))).isAllowed()).as(list).isTrue();
            assertThat(engine.evaluate(step(null, null)).isAllowed()).as(list).isFalse();
        }
    }

    @Test
    @DisplayName("contains on any other value keeps its text match")
    void otherValues() {
        only("permit(principal, action, resource) when { principal.name.contains(\"advis\") };");
        assertThat(engine.evaluate(step(null, null)).isAllowed()).isTrue();
        only("permit(principal, action, resource) when { context.argumentsFlat.contains(\"id=7\") };");
        assertThat(engine.evaluate(step(null, null)).isAllowed()).isTrue();
    }
}
