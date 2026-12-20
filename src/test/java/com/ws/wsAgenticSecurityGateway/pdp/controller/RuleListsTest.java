package com.ws.wsAgenticSecurityGateway.pdp.controller;

import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentRuleSet;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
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

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.when;

/**
 * Where the gateway's own intent rules show up on the open policy routes (M0b): nowhere, in any state. The policy
 * list, the per-agent list and the stats show the tenant's stored policies only, while the engine has the rules
 * compiled; every dry run carries the same note, so no answer on these routes says which state a tenant is in.
 * (Admins see the rules with their state on the Intent page, from a later step.)
 */
class RuleListsTest {

    private static final String TENANT = "amitdev.local";
    private static final String PERMIT_QUOTE = "@id(\"fin-advisor-to-av\")\npermit(principal == Agent::\"advisor\", "
            + "action == Action::\"toolCall\", resource == Tool::\"alphavantage_GLOBAL_QUOTE\");";

    private final GatewayPolicyRepository repository = mock(GatewayPolicyRepository.class);
    private final CedarPolicyEngine engine = new CedarPolicyEngine();
    private PolicyService service;
    private PolicyController controller;
    private GatewayPolicyEntity stored;

    @BeforeEach
    void setUp() {
        stored = GatewayPolicyEntity.builder().id(UUID.randomUUID()).wsTenantName(TENANT)
                .policyName("fin-advisor-to-av").cedarPolicyId("fin-advisor-to-av").policyText(PERMIT_QUOTE)
                .effect("PERMIT").enabled(true).priority(100).source("MANUAL").principalKind("AGENT")
                .principalId("advisor").build();
        service = new PolicyService(repository, engine, mock(GatewayAuditService.class), true);
        service.setSystemRules(new IntentRuleSet(engine));
        when(repository.findDistinctWsTenantName()).thenReturn(List.of(TENANT));
        when(repository.findByPolicyNameAndWsTenantName(anyString(), anyString()))
                .thenReturn(Optional.of(new GatewayPolicyEntity())); // the guardrails are already there
        when(repository.findByEnabledTrueOrderByPriorityAsc()).thenReturn(List.of(stored));
        when(repository.findByEnabledTrueAndWsTenantNameOrderByPriorityAsc(anyString())).thenReturn(List.of(stored));
        when(repository.findAllByWsTenantName(TENANT)).thenReturn(List.of(stored));
        when(repository.findByWsTenantNameAndPrincipalKindAndPrincipalId(TENANT, "AGENT", "advisor"))
                .thenReturn(List.of(stored));
        when(repository.findByWsTenantNameAndPrincipalKindIn(eq(TENANT), any())).thenReturn(List.of());
        when(repository.countByEnabledTrueAndWsTenantName(TENANT)).thenReturn(1L);
        when(repository.countByEffectAndWsTenantName("PERMIT", TENANT)).thenReturn(1L);
        when(repository.countByEffectAndWsTenantName("FORBID", TENANT)).thenReturn(0L);
        service.onStartup();
        controller = new PolicyController(service, mock(PolicyLlmService.class), engine,
                mock(GatewayAuditService.class), mock(AgentRegistryService.class),
                mock(CapabilityRegistryService.class), mock(PolicyActivityService.class));
        TenantContext.set(TENANT);
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    @Test
    @DisplayName("the engine has the intent rules compiled, so what the routes leave out is there")
    void rulesAreCompiled() {
        PolicyEvaluationRequest quote = PolicyEvaluationRequest.builder().agentName("advisor").action("toolCall")
                .resourceName("alphavantage_GLOBAL_QUOTE").resourceType("TOOL").build();
        quote.setActChain(List.of(Map.of("type", "human", "id", "sarah", "verified", true),
                Map.of("type", "agent", "id", "advisor", "verified", true)));
        quote.setCustomAttributes(Map.of(IntentFacts.TASK_VALID, false)); // a step with no valid task
        PolicyEvaluationResult r = engine.evaluate(TENANT, quote, CedarPolicyEngine.RuleView.FULL, Instant.now());
        assertThat(r.getDecision()).isEqualTo("DENY");
        assertThat(r.getMatchedPolicies()).containsExactly(IntentRules.NO_VALID_TASK);
    }

    @Test
    @DisplayName("the policy list and the per-agent list show the tenant's stored policies only")
    void lists() {
        List<Map<String, Object>> all = controller.listPolicies(null).getBody();
        assertThat(all).extracting(m -> m.get("policyName")).containsExactly("fin-advisor-to-av");
        List<Map<String, Object>> forAgent = controller.listPolicies("advisor").getBody();
        assertThat(forAgent).extracting(m -> m.get("policyName")).containsExactly("fin-advisor-to-av");
    }

    @Test
    @DisplayName("the stats count the stored policies only, and have no intent entry")
    void stats() {
        Map<String, Object> stats = controller.getStats().getBody();
        assertThat(stats).containsEntry("totalPolicies", 1).containsEntry("enabledPolicies", 1L)
                .containsEntry("forbidPolicies", 0L).doesNotContainKeys("intentRules", "intentMode", "intentState");
    }

    @Test
    @DisplayName("both dry runs carry the same note, which names no state")
    void dryRunNote() {
        PolicyService dry = spy(service);
        doReturn(PolicyEvaluationResult.allow(Set.of("fin-advisor-to-av"), 0L)).when(dry).testBaseline(any(), any());
        PolicyController c = new PolicyController(dry, mock(PolicyLlmService.class), engine,
                mock(GatewayAuditService.class), mock(AgentRegistryService.class),
                mock(CapabilityRegistryService.class), mock(PolicyActivityService.class));

        Object test = c.testPolicy(Map.of("draftPolicyText", PERMIT_QUOTE)).getBody().get("note");
        Object check = c.checkPolicy(Map.of("policyText", PERMIT_QUOTE)).getBody().get("note");
        assertThat(test).isEqualTo(PolicyController.INTENT_RULES_NOTE);
        assertThat(check).isEqualTo(PolicyController.INTENT_RULES_NOTE);
        assertThat(PolicyController.INTENT_RULES_NOTE)
                .isEqualTo("Add a person's request to a test run to see the intent rules.")
                .doesNotContainPattern("(?i)\\b(on|off|active|enabled|watch)\\b");
    }
    @Test
    @DisplayName("the admin rule list gives every intent rule a plain title, what it does, and its state in each setting")
    void adminRuleList() {
        IntentRuleSet rules = new IntentRuleSet(engine);
        for (IntentMode mode : IntentMode.values()) {
            List<IntentRuleSet.ListedRule> listed = rules.listedRows(TENANT, mode);
            assertThat(listed).as(mode.name()).hasSize(IntentRules.ALL.size());
            assertThat(listed).extracting(IntentRuleSet.ListedRule::id).doesNotHaveDuplicates();
            assertThat(listed).extracting(IntentRuleSet.ListedRule::title).doesNotHaveDuplicates()
                    .allSatisfy(t -> assertThat(t).isNotBlank().doesNotStartWith("intent-"));
            assertThat(listed).allSatisfy(r -> {
                assertThat(r.does()).isNotBlank().doesNotContain(IntentRules.APPLIES_NOTE);
                assertThat(r.kind()).isIn("Blocks", "Asks the person");
            });
            assertThat(listed).extracting(IntentRuleSet.ListedRule::state).containsOnly(switch (mode) {
                case OFF -> "Not in use (intent is off)";
                case WATCH -> "Watched, not enforced";
                case ON -> "Enforced";
            });
        }
    }
}
