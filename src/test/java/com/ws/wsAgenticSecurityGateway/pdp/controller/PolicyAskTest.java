package com.ws.wsAgenticSecurityGateway.pdp.controller;

import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentRuleSet;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyChatRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyDto;
import com.ws.wsAgenticSecurityGateway.pdp.entity.GatewayPolicyEntity;
import com.ws.wsAgenticSecurityGateway.pdp.repository.GatewayPolicyRepository;
import com.ws.wsAgenticSecurityGateway.pdp.service.CedarPolicyEngine;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyActivityService;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyLlmService;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.http.ResponseEntity;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Build order step 20: policies that ask the person, on the policy routes. A reason is saved with an ask policy and
 * shown on its row; a reason anywhere else, or one that reads like an id, is refused; the intent values are listed.
 */
class PolicyAskTest {

    private static final String TENANT = "amitdev.local";
    private static final String HEAD = "forbid(principal, action == Action::\"toolCall\", resource == Tool::\"broker_place_order\");";
    private static final String REASON = "Orders need your OK while we review trading limits.";

    private final GatewayPolicyRepository repository = mock(GatewayPolicyRepository.class);
    private final CedarPolicyEngine engine = new CedarPolicyEngine();
    private PolicyController controller;

    @BeforeEach
    void setUp() {
        PolicyService service = new PolicyService(repository, engine, mock(GatewayAuditService.class), false);
        service.setSystemRules(new IntentRuleSet(engine));
        service.setPolicyValueNames(List.of(new com.ws.wsAgenticSecurityGateway.intent.service.IntentValueNames()));
        when(repository.findDistinctWsTenantName()).thenReturn(List.of(TENANT));
        when(repository.findAll()).thenReturn(List.of());
        when(repository.findAllByWsTenantName(TENANT)).thenReturn(List.of());
        when(repository.findByEnabledTrueOrderByPriorityAsc()).thenReturn(List.of());
        when(repository.findByEnabledTrueAndWsTenantNameOrderByPriorityAsc(anyString())).thenReturn(List.of());
        when(repository.findByIdAndWsTenantName(any(), anyString())).thenReturn(Optional.empty());
        when(repository.findByPolicyNameAndWsTenantName(anyString(), anyString())).thenReturn(Optional.empty());
        when(repository.findByCedarPolicyIdAndWsTenantName(anyString(), anyString())).thenReturn(Optional.empty());
        when(repository.save(any(GatewayPolicyEntity.class))).thenAnswer(inv -> inv.getArgument(0));
        service.onStartup();
        controller = new PolicyController(service, mock(PolicyLlmService.class), engine, mock(GatewayAuditService.class),
                mock(AgentRegistryService.class), mock(CapabilityRegistryService.class), mock(PolicyActivityService.class));
        TenantContext.set(TENANT);
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    private ResponseEntity<Map<String, Object>> create(String name, String text) {
        PolicyDto dto = new PolicyDto();
        dto.setPolicyName(name);
        dto.setPolicyText(text);
        return controller.createPolicy(dto, null);
    }

    @Test
    @DisplayName("an ask policy with a reason is saved, and its row says it asks the person and gives the reason")
    void savedWithReason() {
        ResponseEntity<Map<String, Object>> r = create("orders-need-ok",
                "@id(\"orders-need-ok\")\n@outcome(\"approval\")\n@reason(\"" + REASON + "\")\n" + HEAD);
        assertThat(r.getStatusCode().value()).isEqualTo(200);
        assertThat(r.getBody()).containsEntry("asks", true).containsEntry("personReason", REASON);

        ResponseEntity<Map<String, Object>> plain = create("orders-blocked", "@id(\"orders-blocked\")\n" + HEAD);
        assertThat(plain.getBody()).containsEntry("asks", false).containsEntry("personReason", null);
    }

    @Test
    @DisplayName("a reason on a policy that doesn't ask, or one that reads like an id, is refused with 400")
    void refused() {
        ResponseEntity<Map<String, Object>> onBlock = create("orders-blocked",
                "@id(\"orders-blocked\")\n@reason(\"" + REASON + "\")\n" + HEAD);
        assertThat(onBlock.getStatusCode().value()).isEqualTo(400);
        assertThat((String) onBlock.getBody().get("error")).startsWith("Only a policy that asks the person can carry a reason for them.");

        ResponseEntity<Map<String, Object>> idLike = create("orders-need-ok",
                "@id(\"orders-need-ok\")\n@outcome(\"approval\")\n@reason(\"Asked by p11-advisor-orders.\")\n" + HEAD);
        assertThat(idLike.getStatusCode().value()).isEqualTo(400);
        assertThat((String) idLike.getBody().get("error")).contains("\"p11-advisor-orders\"").contains("plain words");
        org.mockito.Mockito.verify(repository, org.mockito.Mockito.never()).save(org.mockito.ArgumentMatchers.argThat(
                e -> e.getPolicyText() != null && e.getPolicyText().contains("p11-advisor")));
    }

    @Test
    @DisplayName("the intent values route lists every value with how to write it, and how a policy asks the person")
    @SuppressWarnings("unchecked")
    void intentValues() {
        Map<String, Object> body = controller.intentValues().getBody();
        List<Map<String, Object>> values = (List<Map<String, Object>>) body.get("values");
        assertThat(values).extracting(v -> v.get("name")).containsExactlyInAnyOrderElementsOf(IntentFacts.names());
        assertThat(values).allSatisfy(v -> assertThat(v).containsKeys("writeAs", "kind", "words", "meaning"));
        assertThat((String) body.get("howTo")).contains("context.");
        assertThat((String) body.get("askHowTo")).contains("@outcome(\"approval\")").contains("@reason(");
    }
}
