package com.ws.wsAgenticSecurityGateway.pdp.service;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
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

import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static com.ws.wsAgenticSecurityGateway.pdp.service.CedarPolicyEngine.RuleView.FULL;
import static com.ws.wsAgenticSecurityGateway.pdp.service.CedarPolicyEngine.RuleView.WITHOUT_INTENT;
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
 * compile path adds them to the view with intent and leaves them out of the view without; stored rows can't pass for
 * them; the open lists and stats never show them, in any state; dry runs leave them out; and their names can't be
 * taken.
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

    private void start(GatewayPolicyEntity... stored) {
        service.setSystemRules(new IntentRuleSet(engine));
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
    @DisplayName("the tenant's view with intent decides by the rules (on task ALLOW, off task DENY, order ASK, no "
            + "facts DENY); its view without intent by the stored rows alone")
    void tenantSetViews() {
        start(stored("fin-advisor-to-av", PERMIT_QUOTE), stored("demo-advisor-to-broker", PERMIT_ORDER));

        assertDecision(engine.evaluate(TENANT, quote(passing()), FULL, Instant.now()), "ALLOW", "fin-advisor-to-av");
        assertDecision(engine.evaluate(TENANT, quote(with(IntentFacts.OFF_TASK)), FULL, Instant.now()), "DENY", IntentRules.OFF_TASK);
        assertDecision(engine.evaluate(TENANT, order(with(IntentFacts.CHANGE_IN_READ_ONLY)), FULL, Instant.now()),
                "REQUIRE_APPROVAL", IntentRules.CHANGE_IN_READ_ONLY);
        assertDecision(engine.evaluate(TENANT, quote(NO_TASK), FULL, Instant.now()), "DENY", IntentRules.NO_VALID_TASK);
        // The view without intent, compiled from the same read: the stored rows alone, as before the feature.
        assertDecision(engine.evaluate(TENANT, quote(null), WITHOUT_INTENT, Instant.now()), "ALLOW", "fin-advisor-to-av");
        assertDecision(engine.evaluate(TENANT, order(null), WITHOUT_INTENT, Instant.now()), "ALLOW",
                "demo-advisor-to-broker");
    }

    @Test
    @DisplayName("the fallback set (no tenant) has the rules too")
    void fallbackSet() {
        start(stored("fin-advisor-to-av", PERMIT_QUOTE));
        assertDecision(engine.evaluate(null, quote(NO_TASK), FULL, Instant.now()), "DENY", IntentRules.NO_VALID_TASK);
        assertDecision(engine.evaluate(null, quote(passing()), FULL, Instant.now()), "ALLOW", "fin-advisor-to-av");
    }

    @Test
    @DisplayName("a tenant first seen at request time (lazy load) and a tenant reload both get the rules")
    void lazyAndReload() {
        start(stored("fin-advisor-to-av", PERMIT_QUOTE));
        assertDecision(engine.evaluate("new.tenant", quote(NO_TASK), FULL, Instant.now()), "DENY", IntentRules.NO_VALID_TASK);

        TenantContext.set(TENANT);
        service.reloadEngine();
        assertDecision(engine.evaluate(TENANT, quote(with(IntentFacts.LOOP)), FULL, Instant.now()), "DENY", IntentRules.LOOP);
    }

    @Test
    @DisplayName("the view without intent has no rule in any set, so a step in Off is decided as before; the view "
            + "with intent has them all")
    void withoutIntentNothingCompiled() {
        start(stored("fin-advisor-to-av", PERMIT_QUOTE));
        for (String tenant : new String[]{TENANT, null, "new.tenant"}) {
            assertDecision(engine.evaluate(tenant, quote(null), WITHOUT_INTENT, Instant.now()), "ALLOW",
                    "fin-advisor-to-av");
            assertDecision(engine.evaluate(tenant, quote(NO_TASK), FULL, Instant.now()), "DENY", IntentRules.NO_VALID_TASK);
            assertDecision(engine.evaluate(tenant, quote(passing()), FULL, Instant.now()), "ALLOW", "fin-advisor-to-av");
        }
        verify(repository, never()).save(any(GatewayPolicyEntity.class));
    }

    @Test
    @DisplayName("stored rows that claim an intent id are never applied: a permit named like a rule, a decoy @id")
    void storedClaimsNeverApplied() {
        String decoy = "// @id(\"decoy\")\n@id(\"intent-call-budget\")\n@outcome(\"approval\")\n"
                + "forbid(principal, action, resource) when { context.intentEffect == \"READ\" };";
        start(stored("fin-advisor-to-av", PERMIT_QUOTE),
                stored("intent-off-task", "permit(principal, action, resource);"),
                stored("my-rule", decoy));
        for (CedarPolicyEngine.RuleView view : CedarPolicyEngine.RuleView.values()) {
            // A step in On is decided with its facts by every rule; a step in Off without facts by the stored ones.
            Map<String, Object> facts = view == FULL ? passing() : new HashMap<>();
            facts.put(IntentFacts.EFFECT, "READ");
            assertDecision(engine.evaluate(TENANT, quote(facts), view, Instant.now()), "ALLOW", "fin-advisor-to-av");
            PolicyEvaluationResult other = engine.evaluate(TENANT, request("advisor", "alphavantage_EARNINGS", facts),
                    view, Instant.now());
            assertThat(other.getDecision()).as("the permit-all named like a rule isn't applied").isEqualTo("DENY");
            assertThat(other.getMatchedPolicies()).isEmpty();
        }
    }

    @Test
    @DisplayName("the rules not all there: the set isn't compiled (never facts without rules)")
    void missingRulesRefused() {
        IntentRuleSet broken = spy(new IntentRuleSet(engine));
        doReturn(List.of()).when(broken).compiledRows(any());
        service.setSystemRules(broken);
        when(repository.findByEnabledTrueOrderByPriorityAsc()).thenReturn(List.of());
        assertThatThrownBy(service::reloadEngine).isInstanceOf(IllegalStateException.class);
    }

    // ── Lists ────────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("lists: the open list and the per-agent list never show the intent rules, in any state")
    void listings() {
        GatewayPolicyEntity quote = stored("fin-advisor-to-av", PERMIT_QUOTE);
        start(quote);
        TenantContext.set(TENANT);
        assertThat(service.getAllPolicies()).containsExactly(quote);
        when(repository.findByWsTenantNameAndPrincipalKindIn(eq(TENANT), any())).thenReturn(List.of(quote));
        assertThat(service.getPoliciesForAgent("advisor")).containsExactly(quote)
                .noneMatch(p -> p.getPolicyName().startsWith(IntentRules.PREFIX));
    }

    @Test
    @DisplayName("stats count the tenant's stored policies only, in any state")
    void stats() {
        GatewayPolicyEntity quote = stored("fin-advisor-to-av", PERMIT_QUOTE);
        start(quote);
        TenantContext.set(TENANT);
        when(repository.countByEnabledTrueAndWsTenantName(TENANT)).thenReturn(1L);
        when(repository.countByEffectAndWsTenantName("PERMIT", TENANT)).thenReturn(1L);
        when(repository.countByEffectAndWsTenantName("FORBID", TENANT)).thenReturn(0L);
        Map<String, Object> stats = service.getStats();
        assertThat(stats).containsEntry("totalPolicies", 1).containsEntry("enabledPolicies", 1L)
                .containsEntry("permitPolicies", 1L).containsEntry("forbidPolicies", 0L)
                .containsEntry("engineLoaded", true).doesNotContainKey("intentRules");
    }

    @Test
    @DisplayName("an intent rule can't be edited, switched or deleted through the policy routes: it isn't a stored row")
    void intentRuleIsReadOnly() {
        start();
        TenantContext.set(TENANT);
        UUID id = new IntentRuleSet(engine).compiledRows(TENANT).get(0).getId();
        when(repository.findByIdAndWsTenantName(eq(id), anyString())).thenReturn(Optional.empty());
        PolicyDto dto = new PolicyDto();
        dto.setPolicyText("permit(principal, action, resource);");
        assertThat(service.updatePolicy(id, dto).success()).isFalse();
        assertThat(service.deletePolicy(id)).isFalse();
        assertThat(service.toggleEnabled(id).found()).isFalse();
        verify(repository, never()).save(any(GatewayPolicyEntity.class));
    }

    // ── Dry runs ─────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("dry runs leave the intent rules out (a test step has no facts), and stored claims too")
    void dryRuns() {
        start(stored("fin-advisor-to-av", PERMIT_QUOTE), stored("intent-loop", "forbid(principal, action, resource);"));
        TenantContext.set(TENANT);
        assertDecision(service.testDecision(quote(null), null), "ALLOW", "fin-advisor-to-av");
        assertDecision(service.testBaseline(quote(null), null), "ALLOW", "fin-advisor-to-av");
    }

    // ── Reserved names ───────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("create refuses a reserved id hidden in a comment, cut by '//', or made from the name")
    void createRefusesReserved() {
        start();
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
        start();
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

    /** The values of a step with no valid task, as the gateway writes them for one. */
    private static final Map<String, Object> NO_TASK = Map.of(IntentFacts.TASK_VALID, false);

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
