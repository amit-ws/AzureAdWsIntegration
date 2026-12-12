package com.ws.wsAgenticSecurityGateway.pdp.dto;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** Watch only keeps the request as it was before the intent facts were added: a copy nothing can reach through. */
class PolicyEvaluationRequestCopyTest {

    @Test
    @DisplayName("a copy is equal to the request, and adding to the request's lists and maps later never changes it")
    void copyIsIndependent() {
        Map<String, Object> root = new HashMap<>(Map.of("type", "human", "verified", true));
        PolicyEvaluationRequest request = PolicyEvaluationRequest.builder()
                .agentName("advisor").action("toolCall").resourceName("quote").resourceType("TOOL")
                .agentRoles(new ArrayList<>(List.of("finance"))).agentGroups(new ArrayList<>(List.of("research")))
                .jwtCustomClaims(new HashMap<>(Map.of("dept", "markets")))
                .actChain(new ArrayList<>(List.of(root)))
                .arguments(new HashMap<>(Map.of("symbol", "TSLA")))
                .customAttributes(new HashMap<>(Map.of("existing", 1L)))
                .build();

        PolicyEvaluationRequest copy = request.copy();
        assertThat(copy).isEqualTo(request).isNotSameAs(request);

        request.getCustomAttributes().put("intentOffTask", true);
        request.getArguments().put("symbol", "AAPL");
        request.getAgentRoles().add("admin");
        request.getAgentGroups().add("ops");
        request.getJwtCustomClaims().put("dept", "ops");
        request.getActChain().get(0).put("verified", false);
        request.getActChain().add(Map.of("type", "agent"));

        assertThat(copy.getCustomAttributes()).containsExactly(Map.entry("existing", 1L));
        assertThat(copy.getArguments()).containsEntry("symbol", "TSLA");
        assertThat(copy.getAgentRoles()).containsExactly("finance");
        assertThat(copy.getAgentGroups()).containsExactly("research");
        assertThat(copy.getJwtCustomClaims()).containsEntry("dept", "markets");
        assertThat(copy.getActChain()).hasSize(1);
        assertThat(copy.getActChain().get(0)).containsEntry("verified", true);
    }

    @Test
    @DisplayName("missing lists and maps stay missing in the copy")
    void nullsStayNull() {
        PolicyEvaluationRequest copy = PolicyEvaluationRequest.builder().agentName("advisor").build().copy();
        assertThat(copy.getAgentName()).isEqualTo("advisor");
        assertThat(copy.getCustomAttributes()).isNull();
        assertThat(copy.getArguments()).isNull();
        assertThat(copy.getActChain()).isNull();
        assertThat(copy.getAgentRoles()).isNull();
        assertThat(copy.getJwtCustomClaims()).isNull();
    }
}
