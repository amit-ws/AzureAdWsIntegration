package com.ws.wsAgenticSecurityGateway.pdp.service;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentRuleSet;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyDto;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import com.ws.wsAgenticSecurityGateway.pdp.entity.GatewayPolicyEntity;
import com.ws.wsAgenticSecurityGateway.pdp.repository.GatewayPolicyRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The policy service with the gateway's own intent rules (intent-authZ MVP, piece 12), on the REAL engine: every
 * compile path adds them while intent is on and leaves them out while it is off; stored rows can't pass for them;
 * they are listed read-only; dry runs leave them out; and their names can't be taken.
 */
class PolicyServiceIntentRulesTest {

    private static final String TENANT = "amitdev.local";

    private static final String PERMIT_QUOTE = "@id(\"fin-advisor-to-av\")\npermit(principal == Agent::\"advisor\", "
            + "action == Action::\"toolCall\", resource == Tool::\"alphavantage_GLOBAL_QUOTE\");";
    private static final String PERMIT_ORDER = "@id(\"demo-advisor-to-broker\")\npermit(principal == Agent::\"advisor\", "
            + "action == Action::\"toolCall\", resource == Tool::\"broker_place_order\");";

    private final GatewayPolicyRepository repository = mock(GatewayPolicyRepository.class);
    private final CedarPolicyEngine engine = new CedarPolicyEngine();
    private final GatewayAuditService audit = mock(GatewayAuditService.class);
    private final PolicyService service = new PolicyService(repository, engine, audit, true);

    @AfterEach
    void clearTenant() {
        TenantContext.clear();
    }

    private void start(boolean intentOn, GatewayPolicyEntity... stored) {
        IntentProperties props = new IntentProperties();
        props.setEnabled(intentOn);
        service.setIntentRuleSet(new IntentRuleSet(props, engine));
        List<GatewayPolicyEntity> rows = List.of(stored);
        when(repository.findDistinctWsTenantName()).thenReturn(List.of(TENANT));
        when(repository.findByPolicyNameAndWsTenantName(anyString(), anyString()))
                .thenReturn(Optional.of(new GatewayPolicyEntity())); // the guardrails are already there
        when(repository.findByEnabledTrueOrderByPriorityAsc()).thenReturn(rows);
        when(repository.findByEnabledTrueAndWsTenantNameOrderByPriorityAsc(anyString())).thenReturn(rows);
        when(repository.findAllByWsTenantName(TENANT)).thenReturn(rows);
        service.onStartup();
    }

    // ── Compiled sets ────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("intent on: the tenant's set decides by the rules (on task ALLOW, off task DENY, order ASK, no facts DENY)")
    void intentOnTenantSet() {
        start(true, stored("fin-advisor-to-av", PERMIT_QUOTE), stored("demo-advisor-to-broker", PERMIT_ORDER));

        assertDecision(engine.evaluate(TENANT, quote(passing())), "ALLOW", "fin-advisor-to-av");
        assertDecision(engine.evaluate(TENANT, quote(with(IntentFacts.OFF_TASK))), "DENY", IntentRules.OFF_TASK);
        assertDecision(engine.evaluate(TENANT, order(with(IntentFacts.CHANGE_IN_RESEARCH))), "REQUIRE_APPROVAL",
                IntentRules.CHANGE_IN_RESEARCH);
        assertDecision(engine.evaluate(TENANT, quote(Map.of())), "DENY", IntentRules.NO_VALID_TASK);
    }

    @Test
    @DisplayName("intent on: the fallback set (no tenant) has the rules too")
    void intentOnFallbackSet() {
        start(true, stored("fin-advisor-to-av", PERMIT_QUOTE));
        assertDecision(engine.evaluate(null, quote(Map.of())), "DENY", IntentRules.NO_VALID_TASK);
        assertDecision(engine.evaluate(null, quote(passing())), "ALLOW", "fin-advisor-to-av");
    }

    @Test
    @DisplayName("intent on: a tenant first seen at request time (lazy load) and a tenant reload both get the rules")
    void intentOnLazyAndReload() {
        start(true, stored("fin-advisor-to-av", PERMIT_QUOTE));
        assertDecision(engine.evaluate("new.tenant", quote(Map.of())), "DENY", IntentRules.NO_VALID_TASK);

        TenantContext.set(TENANT);
        service.reloadEngine();
        assertDecision(engine.evaluate(TENANT, quote(with(IntentFacts.LOOP))), "DENY", IntentRules.LOOP);
    }

    @Test
    @DisplayName("intent off: no rule is compiled anywhere, so a step with no facts is decided as before")
    void intentOffNothingCompiled() {
        start(false, stored("fin-advisor-to-av", PERMIT_QUOTE));
        assertDecision(engine.evaluate(TENANT, quote(null)), "ALLOW", "fin-advisor-to-av");
        assertDecision(engine.evaluate(null, quote(null)), "ALLOW", "fin-advisor-to-av");
        assertDecision(engine.evaluate("new.tenant", quote(null)), "ALLOW", "fin-advisor-to-av");
        verify(repository, never()).save(any(GatewayPolicyEntity.class));
    }

    @Test
    @DisplayName("stored rows that claim an intent id are never applied: a permit named like a rule, a decoy @id")
    void storedClaimsNeverApplied() {
        String decoy = "// @id(\"decoy\")\n@id(\"intent-call-budget\")\n@outcome(\"approval\")\n"
                + "forbid(principal, action, resource) when { context.intentEffect == \"READ\" };";
        for (boolean on : new boolean[]{true, false}) {
            start(on, stored("fin-advisor-to-av", PERMIT_QUOTE),
                    stored("intent-off-task", "permit(principal, action, resource);"),
                    stored("my-rule", decoy));
            Map<String, Object> facts = on ? passing() : new HashMap<>();
            facts.put(IntentFacts.EFFECT, "READ");
            assertDecision(engine.evaluate(TENANT, quote(facts)), "ALLOW", "fin-advisor-to-av");
            PolicyEvaluationResult other = engine.evaluate(TENANT, request("advisor", "alphavantage_EARNINGS", facts));
            assertThat(other.getDecision()).as("the permit-all named like a rule isn't applied").isEqualTo("DENY");
            assertThat(other.getMatchedPolicies()).isEmpty();
        }
    }

    @Test
    @DisplayName("intent on but the rules not all there: the set isn't compiled (never facts without rules)")
    void missingRulesRefused() {
        IntentProperties props = new IntentProperties();
        props.setEnabled(true);
        IntentRuleSet broken = spy(new IntentRuleSet(props, engine));
        doReturn(List.of()).when(broken).rows(any());
        service.setIntentRuleSet(broken);
        when(repository.findByEnabledTrueOrderByPriorityAsc()).thenReturn(List.of());
        assertThatThrownBy(service::reloadEngine).isInstanceOf(IllegalStateException.class);
    }

    // ── Lists ────────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("lists: with intent on, the ten rules are listed read-only after the stored ones; with it off, not at all")
    void listings() {
        GatewayPolicyEntity quote = stored("fin-advisor-to-av", PERMIT_QUOTE);
        start(true, quote);
        TenantContext.set(TENANT);
        List<GatewayPolicyEntity> all = service.getAllPolicies();
        assertThat(all).hasSize(11).first().isSameAs(quote);
        assertThat(all.subList(1, 11)).extracting(GatewayPolicyEntity::getPolicyName)
                .containsExactlyElementsOf(IntentRules.ALL.stream().map(IntentRules.Rule::id).toList());
        assertThat(all.subList(1, 11)).allSatisfy(p -> {
            assertThat(p.getSource()).isEqualTo("DEFAULT");
            assertThat(p.getEnabled()).isTrue();
            assertThat(p.getWsTenantName()).isEqualTo(TENANT);
        });
        assertThat(service.getPoliciesForAgent("advisor")).extracting(GatewayPolicyEntity::getPolicyName)
                .contains(IntentRules.NO_VALID_TASK, IntentRules.CALL_BUDGET);
        assertThat(service.intentRulesActive()).isTrue();

        start(false, quote);
        TenantContext.set(TENANT);
        assertThat(service.getAllPolicies()).containsExactly(quote);
        assertThat(service.getPoliciesForAgent("advisor")).noneMatch(p -> p.getPolicyName().startsWith("intent-"));
        assertThat(service.intentRulesActive()).isFalse();
    }

    @Test
    @DisplayName("stats count the listed rules with the tenant's policies while intent is on, and not when it's off")
    void stats() {
        GatewayPolicyEntity quote = stored("fin-advisor-to-av", PERMIT_QUOTE);
        start(true, quote);
        TenantContext.set(TENANT);
        when(repository.countByEnabledTrueAndWsTenantName(TENANT)).thenReturn(1L);
        when(repository.countByEffectAndWsTenantName("PERMIT", TENANT)).thenReturn(1L);
        when(repository.countByEffectAndWsTenantName("FORBID", TENANT)).thenReturn(0L);
        Map<String, Object> on = service.getStats();
        assertThat(on).containsEntry("totalPolicies", 11L).containsEntry("enabledPolicies", 11L)
                .containsEntry("permitPolicies", 1L).containsEntry("forbidPolicies", 10L)
                .containsEntry("intentRules", 10);
        assertThat(((Number) on.get("totalPolicies")).intValue()).isEqualTo(service.getAllPolicies().size());

        start(false, quote);
        TenantContext.set(TENANT);
        Map<String, Object> off = service.getStats();
        assertThat(off).containsEntry("totalPolicies", 1).containsEntry("forbidPolicies", 0L)
                .doesNotContainKey("intentRules");
    }

    @Test
    @DisplayName("a listed rule can't be edited, switched or deleted: it isn't a stored row")
    void listedRuleIsReadOnly() {
        start(true);
        TenantContext.set(TENANT);
        UUID id = service.getAllPolicies().get(0).getId();
        when(repository.findByIdAndWsTenantName(eq(id), anyString())).thenReturn(Optional.empty());
        PolicyDto dto = new PolicyDto();
        dto.setPolicyText("permit(principal, action, resource);");
        assertThat(service.updatePolicy(id, dto).success()).isFalse();
        assertThat(service.deletePolicy(id)).isFalse();
        assertThat(service.toggleEnabled(id)).isEmpty();
        verify(repository, never()).save(any(GatewayPolicyEntity.class));
    }

    // ── Dry runs ─────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("dry runs leave the intent rules out (a test step has no facts), and stored claims too")
    void dryRuns() {
        start(true, stored("fin-advisor-to-av", PERMIT_QUOTE), stored("intent-loop", "forbid(principal, action, resource);"));
        TenantContext.set(TENANT);
        assertDecision(service.testDecision(quote(null), null), "ALLOW", "fin-advisor-to-av");
        assertDecision(service.testBaseline(quote(null), null), "ALLOW", "fin-advisor-to-av");
    }

    // ── Reserved names ───────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("create refuses a reserved id hidden in a comment, cut by '//', or made from the name")
    void createRefusesReserved() {
        start(true);
        TenantContext.set(TENANT);
        when(repository.findByPolicyNameAndWsTenantName(anyString(), anyString())).thenReturn(Optional.empty());
        when(repository.save(any(GatewayPolicyEntity.class))).thenAnswer(i -> i.getArgument(0));
        assertThat(create("my rule", "// @id(\"ok\")\n@id(\"intent-off-task\")\npermit(principal, action, resource);"))
                .contains("reserved");
        assertThat(create("my rule", "@id(\"ok\")\n// @id(\"intent-off-task\")\npermit(principal, action, resource);"))
                .as("a reserved id in a comment is refused too").contains("reserved");
        assertThat(create("my rule", "@id(\"intent-x//y\")\npermit(principal, action, resource);")).contains("reserved");
        assertThat(create("Intent call budget", "permit(principal, action, resource);"))
                .as("the name becomes the id 'intent-call-budget'").contains("reserved");
        assertThat(create("Intent_loop", "permit(principal, action, resource);")).contains("reserved");
        assertThat(create("Intentional rule", "permit(principal, action, resource);")).isNull();
    }

    @Test
    @DisplayName("update refuses a reserved id in the new text, or by the name when the text has no @id")
    void updateRefusesReserved() {
        start(true);
        TenantContext.set(TENANT);
        UUID id = UUID.randomUUID();
        GatewayPolicyEntity mine = stored("my rule", "permit(principal, action, resource);");
        mine.setId(id);
        mine.setSource("MANUAL");
        when(repository.findByIdAndWsTenantName(eq(id), anyString())).thenReturn(Optional.of(mine));
        PolicyDto decoy = new PolicyDto();
        decoy.setPolicyText("// @id(\"x\")\n@id(\"intent-any-send\")\npermit(principal, action, resource);");
        assertThat(service.updatePolicy(id, decoy).error()).contains("reserved");
        PolicyDto rename = new PolicyDto();
        rename.setPolicyName("intent-any-send");
        assertThat(service.updatePolicy(id, rename).error()).contains("reserved");
        verify(repository, never()).save(any(GatewayPolicyEntity.class));
    }

    // ── Helpers ──────────────────────────────────────────────────────────────────────────────────────

    private String create(String name, String text) {
        PolicyDto dto = new PolicyDto();
        dto.setPolicyName(name);
        dto.setPolicyText(text);
        PolicyService.PolicyCreationResult r = service.createPolicy(dto);
        if (r.success()) {
            return null;
        }
        return r.error();
    }

    private static void assertDecision(PolicyEvaluationResult r, String decision, String by) {
        assertThat(r.getDecision()).isEqualTo(decision);
        assertThat(r.getMatchedPolicies()).containsExactly(by);
    }

    private static GatewayPolicyEntity stored(String name, String text) {
        return GatewayPolicyEntity.builder().id(UUID.randomUUID()).wsTenantName(TENANT).policyName(name)
                .cedarPolicyId(CedarPolicyEngine.reportedId(text, name)).policyText(text).effect("PERMIT")
                .enabled(true).priority(100).source("MANUAL").build();
    }

    private static Map<String, Object> passing() {
        Map<String, Object> facts = new HashMap<>();
        for (IntentRules.Rule r : IntentRules.ALL) {
            facts.put(r.fact(), r.kind() == IntentRules.Kind.GATE);
        }
        facts.put(IntentFacts.ON, true);
        return facts;
    }

    private static Map<String, Object> with(String flag) {
        Map<String, Object> facts = passing();
        facts.put(flag, true);
        return facts;
    }

    private static PolicyEvaluationRequest quote(Map<String, Object> facts) {
        return request("advisor", "alphavantage_GLOBAL_QUOTE", facts);
    }

    private static PolicyEvaluationRequest order(Map<String, Object> facts) {
        return request("advisor", "broker_place_order", facts);
    }

    private static PolicyEvaluationRequest request(String agent, String tool, Map<String, Object> facts) {
        PolicyEvaluationRequest req = PolicyEvaluationRequest.builder()
                .agentName(agent).action("toolCall").resourceName(tool).resourceType("TOOL").build();
        req.setActChain(List.of(
                Map.of("type", "human", "id", "sarah", "verified", true),
                Map.of("type", "agent", "id", agent, "verified", true)));
        req.setCustomAttributes(facts == null ? null : new HashMap<>(facts));
        return req;
    }
}
