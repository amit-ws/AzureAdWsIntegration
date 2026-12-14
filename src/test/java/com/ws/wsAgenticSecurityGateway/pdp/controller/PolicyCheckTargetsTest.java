package com.ws.wsAgenticSecurityGateway.pdp.controller;

import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentRuleSet;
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

import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The policy check (the Review box on Policies) for a policy that names several targets, a list, which the engine
 * reads item by item: every listed target is checked against the registry, so a misspelt one is caught; each is
 * decided as a live step for it is (its own type, and the action a live step of that type carries when the policy
 * names none); and the overall answer is the first target the policy doesn't take effect for, so one target's problem
 * is never hidden behind the others. Before, a list read as naming no target at all: "Never matches", and no listed
 * tool was checked.
 */
class PolicyCheckTargetsTest {

    private static final String TENANT = "amitdev.local";
    private static final String QUOTE = "alphavantage_GLOBAL_QUOTE";
    private static final String DAILY = "alphavantage_TIME_SERIES_DAILY";
    private static final String INTRADAY = "alphavantage_TIME_SERIES_INTRADAY";
    private static final String NEWS_TOOL = "alphavantage_NEWS_SENTIMENT";
    private static final Set<String> KNOWN = Set.of(QUOTE, DAILY, INTRADAY, NEWS_TOOL, "market-data.quote",
            "news.sentiment");

    private final GatewayPolicyRepository repository = mock(GatewayPolicyRepository.class);
    private final CedarPolicyEngine engine = new CedarPolicyEngine();
    private final AgentRegistryService agents = mock(AgentRegistryService.class);
    private final CapabilityRegistryService registry = mock(CapabilityRegistryService.class);
    private PolicyController controller;

    @BeforeEach
    void setUp() {
        List<GatewayPolicyEntity> saved = List.of(
                row("quote-ok", "@id(\"quote-ok\")\npermit(principal == Agent::\"market-data\", action == "
                        + "Action::\"toolCall\", resource == Tool::\"" + QUOTE + "\");", "PERMIT"),
                row("no-daily", "@id(\"no-daily\")\nforbid(principal, action == Action::\"toolCall\", "
                        + "resource == Tool::\"" + DAILY + "\");", "FORBID"),
                row("no-news-skill", "@id(\"no-news-skill\")\nforbid(principal, action == Action::\"skillInvocation\", "
                        + "resource == Skill::\"news.sentiment\");", "FORBID"),
                row("no-av-for-news", "@id(\"no-av-for-news\")\nforbid(principal == Agent::\"news\", action, resource) "
                        + "when { resource in Server::\"alphavantage\" };", "FORBID"));
        PolicyService service = new PolicyService(repository, engine, mock(GatewayAuditService.class), false);
        service.setIntentRuleSet(new IntentRuleSet(engine));
        service.setPolicyValueNames(List.of(IntentFacts::names));
        when(repository.findDistinctWsTenantName()).thenReturn(List.of(TENANT));
        when(repository.findAll()).thenReturn(saved);
        when(repository.findAllByWsTenantName(TENANT)).thenReturn(saved);
        when(repository.findByEnabledTrueOrderByPriorityAsc()).thenReturn(saved);
        when(repository.findByEnabledTrueAndWsTenantNameOrderByPriorityAsc(anyString())).thenReturn(saved);
        when(repository.findByIdAndWsTenantName(any(), anyString())).thenReturn(Optional.empty());
        when(repository.findByPolicyNameAndWsTenantName(anyString(), anyString())).thenReturn(Optional.empty());
        when(repository.findByCedarPolicyIdAndWsTenantName(anyString(), anyString())).thenReturn(Optional.empty());
        service.onStartup();

        when(agents.findAgentsByName(anyString())).thenReturn(List.of(new GatewayAgentEntity()));
        when(registry.exists(anyString())).thenAnswer(inv -> KNOWN.contains(inv.<String>getArgument(0)));
        when(registry.getRegisteredServerNames()).thenReturn(Set.of("alphavantage"));
        when(registry.lookupByPublicName(anyString())).thenAnswer(inv -> {
            String name = inv.getArgument(0);
            return name.startsWith("alphavantage_") && KNOWN.contains(name)
                    ? Optional.of(CapabilityDescriptor.builder().publicName(name).serverConfigName("alphavantage").build())
                    : Optional.empty();
        });
        controller = new PolicyController(service, mock(PolicyLlmService.class), engine,
                mock(GatewayAuditService.class), agents, registry, mock(PolicyActivityService.class));
        TenantContext.set(TENANT);
    }

    @AfterEach
    void tearDown() {
        TenantContext.clear();
    }

    private static GatewayPolicyEntity row(String id, String text, String effect) {
        return GatewayPolicyEntity.builder().id(UUID.randomUUID()).wsTenantName(TENANT).policyName(id)
                .cedarPolicyId(id).policyText(text).effect(effect).enabled(true).priority(100).source("MANUAL")
                .build();
    }

    private Map<String, Object> check(String text) {
        return controller.checkPolicy(Map.of("policyText", text)).getBody();
    }

    private static String permit(String agent, String action, String resource) {
        return "@id(\"draft\")\npermit(principal == Agent::\"" + agent + "\", " + action + ", " + resource + ");";
    }

    private static String tools(String... names) {
        StringBuilder sb = new StringBuilder("resource in [");
        for (int i = 0; i < names.length; i++) {
            sb.append(i == 0 ? "" : ", ").append("Tool::\"").append(names[i]).append('"');
        }
        return sb.append(']').toString();
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> targets(Map<String, Object> c) {
        return (List<Map<String, Object>>) c.get("targets");
    }

    @SuppressWarnings("unchecked")
    private static Collection<String> names(Object policies) {
        return (Collection<String>) policies;
    }

    @Test
    @DisplayName("every listed target is checked against the registry, so a misspelt one is caught")
    @SuppressWarnings("unchecked")
    void listedTargetsAreReferences() {
        Map<String, Object> c = check(permit("market-data", "action == Action::\"toolCall\"",
                tools(INTRADAY, "alphavantage_TIME_SERIES_INTRADAYY")));
        assertThat((List<Map<String, Object>>) c.get("references")).containsExactly(
                Map.of("kind", "agent", "value", "market-data", "known", true),
                Map.of("kind", "tool", "value", INTRADAY, "known", true),
                Map.of("kind", "tool", "value", "alphavantage_TIME_SERIES_INTRADAYY", "known", false));
        assertThat(c).containsEntry("allReferencesKnown", false).doesNotContainKey("baselineDecision");
    }

    @Test
    @DisplayName("a list the policy grants in full takes effect, and each target is named with its answer")
    void listGrantedInFull() {
        Map<String, Object> c = check(permit("market-data", "action == Action::\"toolCall\"", tools(INTRADAY, QUOTE)));
        assertThat(c).containsEntry("allReferencesKnown", true).containsEntry("decision", "ALLOW");
        assertThat(targets(c)).hasSize(2);
        assertThat(targets(c)).extracting(t -> t.get("name")).containsExactly(INTRADAY, QUOTE);
        assertThat(targets(c)).allSatisfy(t -> {
            assertThat(t).containsEntry("kind", "tool").containsEntry("action", "toolCall")
                    .containsEntry("decision", "ALLOW");
            assertThat(names(t.get("matchedPolicies"))).contains("draft");
        });
    }

    @Test
    @DisplayName("a forbid overriding one listed target is the overall answer, not hidden behind the others")
    void overriddenTargetIsTheAnswer() {
        Map<String, Object> c = check(permit("market-data", "action == Action::\"toolCall\"", tools(INTRADAY, DAILY)));
        assertThat(c).containsEntry("decision", "DENY");
        assertThat(names(c.get("matchedPolicies"))).containsExactly("no-daily");
        assertThat(targets(c).get(0)).containsEntry("name", INTRADAY).containsEntry("decision", "ALLOW");
        assertThat(targets(c).get(1)).containsEntry("name", DAILY).containsEntry("decision", "DENY");
    }

    @Test
    @DisplayName("a permit is redundant only when every listed target was already allowed without it")
    void redundantOnlyWhenAllAre() {
        Map<String, Object> some = check(permit("market-data", "action == Action::\"toolCall\"",
                tools(QUOTE, INTRADAY)));
        assertThat(some).containsEntry("decision", "ALLOW").containsEntry("baselineDecision", "DENY");
        assertThat(targets(some).get(0)).containsEntry("baselineDecision", "ALLOW");
        assertThat(names(targets(some).get(0).get("baselineMatched"))).containsExactly("quote-ok");

        Map<String, Object> all = check(permit("market-data", "action == Action::\"toolCall\"", tools(QUOTE)));
        assertThat(all).containsEntry("decision", "ALLOW").containsEntry("baselineDecision", "ALLOW");
        assertThat(names(all.get("baselineMatched"))).containsExactly("quote-ok");

        // the single-target form reads as it always did
        Map<String, Object> one = check(permit("market-data", "action == Action::\"toolCall\"",
                "resource == Tool::\"" + QUOTE + "\""));
        assertThat(one).containsEntry("decision", "ALLOW").containsEntry("baselineDecision", "ALLOW");
        assertThat(names(one.get("baselineMatched"))).containsExactly("quote-ok");
        assertThat(targets(one)).hasSize(1);
    }

    @Test
    @DisplayName("a forbid over a list takes effect when it blocks each target, and overriding a permit on any is said")
    void forbidOverList() {
        Map<String, Object> c = check("@id(\"draft\")\nforbid(principal == Agent::\"market-data\", action == "
                + "Action::\"toolCall\", " + tools(INTRADAY, QUOTE) + ");");
        assertThat(c).containsEntry("effect", "FORBID").containsEntry("decision", "DENY")
                .containsEntry("baselineDecision", "ALLOW");
        assertThat(names(c.get("baselineMatched"))).containsExactly("quote-ok");
        assertThat(targets(c)).allSatisfy(t -> assertThat(t).containsEntry("decision", "DENY"));
    }

    @Test
    @DisplayName("a skill is checked as a live skill call, so a forbid on skill calls is seen")
    void skillIsCheckedAsASkillCall() {
        Map<String, Object> c = check(permit("advisor", "action",
                "resource in [Skill::\"market-data.quote\", Skill::\"news.sentiment\"]"));
        assertThat(targets(c)).extracting(t -> t.get("action")).containsOnly("skillInvocation");
        assertThat(targets(c)).extracting(t -> t.get("kind")).containsOnly("skill");
        assertThat(c).containsEntry("decision", "DENY");
        assertThat(names(c.get("matchedPolicies"))).containsExactly("no-news-skill");
        assertThat(targets(c).get(0)).containsEntry("decision", "ALLOW");
    }

    @Test
    @DisplayName("a policy naming several actions is checked for each one")
    void eachActionIsChecked() {
        Map<String, Object> c = check(permit("market-data",
                "action in [Action::\"toolCall\", Action::\"promptGet\"]", tools(INTRADAY)));
        assertThat(targets(c)).extracting(t -> t.get("action")).containsExactly("toolCall", "promptGet");
        assertThat(targets(c)).allSatisfy(t -> assertThat(t).containsEntry("name", INTRADAY));
    }

    @Test
    @DisplayName("a listed tool is checked on the server the registry has it on")
    void serverFromTheRegistry() {
        Map<String, Object> c = check(permit("news", "action == Action::\"toolCall\"", tools(NEWS_TOOL)));
        assertThat(c).containsEntry("decision", "DENY");
        assertThat(names(c.get("matchedPolicies"))).containsExactly("no-av-for-news");
    }

    @Test
    @DisplayName("the engine reads the actions a policy names: one, a list, or none")
    void extractActions() {
        assertThat(engine.extractActions("permit(principal, action == Action::\"toolCall\", resource);"))
                .containsExactly("toolCall");
        assertThat(engine.extractActions("permit(principal, action in [Action::\"toolCall\", Action::\"promptGet\", "
                + "Action::\"toolCall\"], resource);")).containsExactly("toolCall", "promptGet");
        assertThat(engine.extractActions("permit(principal, action, resource);")).isEmpty();
        assertThat(engine.extractActions("// action == Action::\"toolCall\"\npermit(principal, action, resource);"))
                .isEmpty();
        assertThat(PolicyController.liveAction("TOOL")).isEqualTo("toolCall");
        assertThat(PolicyController.liveAction("SKILL")).isEqualTo("skillInvocation");
        assertThat(PolicyController.liveAction("PROMPT")).isEqualTo("promptGet");
        assertThat(PolicyController.liveAction("RESOURCE")).isEqualTo("resourceRead");
        assertThat(PolicyController.liveAction("ANY")).isEqualTo("toolCall");
    }
}
