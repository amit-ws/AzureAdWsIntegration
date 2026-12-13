package com.ws.wsAgenticSecurityGateway.pdp.service;

import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The gateway's own value names (engine plan M1, item 7): the lists the save check and the reserved attribute names
 * use are exactly what the engine sets, and a custom value never replaces one of them, even one left unset.
 */
class EngineContextNamesTest {

    private final CedarPolicyEngine engine = new CedarPolicyEngine();

    private static PolicyEvaluationRequest everything() {
        PolicyEvaluationRequest r = PolicyEvaluationRequest.builder()
                .agentName("a").agentVersion("1").agentApprovalStatus("APPROVED").agentSessionId("s")
                .agentRoles(List.of("r")).realmRoles(List.of("rr")).clientRoles(List.of("cr"))
                .agentGroups(List.of("g")).action("toolCall").resourceName("t").serverName("srv").originalName("o")
                .resourceType("Tool").arguments(Map.of("k", "v")).correlationId("c").sourceIp("10.0.0.1").build();
        r.setActChain(List.of(Map.of("type", "human", "id", "p", "verified", true),
                Map.of("type", "agent", "id", "a", "verified", true)));
        return r;
    }

    @Test
    @DisplayName("the three name lists are exactly the names the engine sets")
    void namesMatchTheEngine() {
        CedarPolicyEngine.EvalContext ctx = engine.buildEvalContext(everything(), Instant.now());
        assertThat(ctx.contextAttrs.keySet()).isEqualTo(CedarPolicyEngine.CONTEXT_NAMES);
        assertThat(ctx.principalAttrs.keySet()).isEqualTo(CedarPolicyEngine.AGENT_DETAILS);
        assertThat(ctx.resourceAttrs.keySet()).isEqualTo(CedarPolicyEngine.RESOURCE_DETAILS);
        assertThat(ctx.principalLists.keySet()).isEqualTo(CedarPolicyEngine.LIST_DETAILS);
    }

    @Test
    @DisplayName("a custom value never replaces the gateway's own, even one it left unset on the step")
    void builtInWins() {
        PolicyEvaluationRequest r = everything();
        Map<String, Object> custom = new HashMap<>();
        for (String name : CedarPolicyEngine.CONTEXT_NAMES) {
            custom.put(name, "spoofed");
        }
        custom.put("riskScore", 70L);
        r.setCustomAttributes(custom);
        CedarPolicyEngine.EvalContext ctx = engine.buildEvalContext(r, Instant.now());
        for (String name : CedarPolicyEngine.CONTEXT_NAMES) {
            assertThat(ctx.contextAttrs.get(name)).as(name).isNotEqualTo("spoofed");
        }
        assertThat(ctx.contextAttrs).containsEntry("riskScore", 70L);

        PolicyEvaluationRequest bare = PolicyEvaluationRequest.builder()
                .agentName("a").action("toolCall").resourceName("t").build();
        bare.setCustomAttributes(new HashMap<>(Map.of("rootVerified", true, "actorVerified", true, "sourceIp", "1.2.3.4")));
        assertThat(engine.buildEvalContext(bare, Instant.now()).contextAttrs)
                .doesNotContainKeys("rootVerified", "actorVerified", "sourceIp");
    }
}
