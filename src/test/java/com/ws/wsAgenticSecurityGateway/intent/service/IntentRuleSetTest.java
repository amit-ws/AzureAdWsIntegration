package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import com.ws.wsAgenticSecurityGateway.pdp.entity.GatewayPolicyEntity;
import com.ws.wsAgenticSecurityGateway.pdp.service.CedarPolicyEngine;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.function.UnaryOperator;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * The gateway's own intent rules as the policy service gets them (intent-authZ MVP, piece 12): present only while intent
 * is on, built from code as read-only rows, and checked against the real engine at start-up.
 */
class IntentRuleSetTest {

    private static final String TENANT = "amitdev.local";

    private static IntentProperties props(boolean on) {
        IntentProperties p = new IntentProperties();
        p.setEnabled(on);
        return p;
    }

    @Test
    @DisplayName("intent off: no rules, and the start-up check does nothing at all")
    void intentOff() {
        CedarPolicyEngine engine = mock(CedarPolicyEngine.class);
        IntentRuleSet set = new IntentRuleSet(props(false), engine);
        assertThat(set.active()).isFalse();
        assertThat(set.rows(TENANT)).isEmpty();
        assertThat(set.rows(null)).isEmpty();
        assertThatCode(set::check).doesNotThrowAnyException();
        verifyNoInteractions(engine);
    }

    @Test
    @DisplayName("intent on: the ten rules pass the start-up check on the real engine")
    void checkPasses() {
        IntentRuleSet set = new IntentRuleSet(props(true), new CedarPolicyEngine());
        assertThat(set.problems()).isEmpty();
        assertThatCode(set::check).doesNotThrowAnyException();
        assertThat(set.size()).isEqualTo(10);
    }

    @Test
    @DisplayName("the rows: read-only, built from code, stamped with the tenant, with a fixed id per tenant and rule")
    void rows() {
        IntentRuleSet set = new IntentRuleSet(props(true), new CedarPolicyEngine());
        List<GatewayPolicyEntity> rows = set.rows(TENANT);
        assertThat(rows).extracting(GatewayPolicyEntity::getPolicyName)
                .containsExactlyElementsOf(IntentRules.ALL.stream().map(IntentRules.Rule::id).toList());
        assertThat(rows).allSatisfy(p -> {
            IntentRules.Rule r = IntentRules.find(p.getPolicyName()).orElseThrow();
            assertThat(p.getCedarPolicyId()).isEqualTo(r.id());
            assertThat(p.getPolicyText()).isEqualTo(r.text());
            assertThat(p.getPriority()).isEqualTo(r.priority());
            assertThat(p.getEffect()).isEqualTo("FORBID");
            assertThat(p.getEnabled()).isTrue();
            assertThat(p.getSource()).isEqualTo("DEFAULT");
            assertThat(p.getTags()).isEqualTo("intent-authz");
            assertThat(p.getPrincipalKind()).isEqualTo("ANY");
            assertThat(p.getCreatedBy()).isEqualTo("system");
            assertThat(p.getWsTenantName()).isEqualTo(TENANT);
            assertThat(p.getDescription()).endsWith("applies only while its intent checks are on.")
                    .doesNotContain("intent-");
            assertThat(p.getId()).isNotNull();
        });
        assertThat(set.rows(TENANT)).extracting(GatewayPolicyEntity::getId)
                .as("the same ids every time").containsExactlyElementsOf(rows.stream().map(GatewayPolicyEntity::getId).toList());
        assertThat(set.rows("other.tenant").get(0).getId()).as("another tenant, other ids").isNotEqualTo(rows.get(0).getId());
        assertThat(set.rows(null)).allSatisfy(p -> assertThat(p.getWsTenantName()).isNull());
    }

    @Test
    @DisplayName("a stored row claims an intent id by its name, its policy id or the id the engine reports (any case)")
    void claimsIntentId() {
        assertThat(IntentRuleSet.claimsIntentId(row("intent-off-task", "x", "permit(principal, action, resource);")))
                .isTrue();
        assertThat(IntentRuleSet.claimsIntentId(row("my rule", " Intent-Call-Budget", "permit(principal, action, resource);")))
                .isTrue();
        assertThat(IntentRuleSet.claimsIntentId(row("my rule", "decoy",
                "// @id(\"decoy\")\n@id(\"intent-call-budget\")\nforbid(principal, action, resource);"))).isTrue();
        assertThat(IntentRuleSet.claimsIntentId(row("fin-advisor-to-av", "fin-advisor-to-av",
                "@id(\"fin-advisor-to-av\")\npermit(principal, action, resource);"))).isFalse();
        assertThat(IntentRuleSet.claimsIntentId(row("intentional", "intent", "permit(principal, action, resource);")))
                .as("only the prefix with its dash").isFalse();
        assertThat(IntentRuleSet.claimsIntentId(null)).isFalse();
    }

    // ── The start-up check refuses broken lists ──────────────────────────────────────────────────────

    @Test
    @DisplayName("refused: an id with an effect word, a duplicate id, an id without the prefix, a '//' in an id")
    void refusesBadIds() {
        assertThat(problems(change(IntentRules.OFF_TASK, r -> rule(r, "intent-permit-off-task"))))
                .anyMatch(p -> p.contains("effect word"));
        assertThat(problems(change(IntentRules.OFF_TASK, r -> rule(r, IntentRules.LOOP))))
                .anyMatch(p -> p.contains("used twice"));
        assertThat(problems(change(IntentRules.OFF_TASK, r -> rule(r, "off-task"))))
                .anyMatch(p -> p.contains("doesn't start with"));
        assertThat(problems(change(IntentRules.OFF_TASK, r -> rule(r, "intent-off//task"))))
                .anyMatch(p -> p.contains("comment"));
    }

    @Test
    @DisplayName("refused: a misspelt fact, two rules on one fact, a blocking rule with no agent reason")
    void refusesBadFacts() {
        assertThat(problems(change(IntentRules.OFF_TASK, r -> new IntentRules.Rule(r.id(), r.priority(), r.kind(),
                "intentOfTask", r.description(), r.agentReason())))).anyMatch(p -> p.contains("never set"));
        assertThat(problems(change(IntentRules.LOOP, r -> new IntentRules.Rule(r.id(), r.priority(), r.kind(),
                IntentFacts.OFF_TASK, r.description(), r.agentReason())))).anyMatch(p -> p.contains("same fact"));
        assertThat(problems(change(IntentRules.LOOP, r -> new IntentRules.Rule(r.id(), r.priority(), r.kind(),
                r.fact(), r.description(), null)))).anyMatch(p -> p.contains("agent is told"));
    }

    @Test
    @DisplayName("refused: no call-budget rule, or not exactly one gate")
    void refusesMissingRules() {
        List<IntentRules.Rule> noBudget = new ArrayList<>(IntentRules.ALL);
        noBudget.removeIf(r -> r.id().equals(IntentRules.CALL_BUDGET));
        assertThat(problems(noBudget)).anyMatch(p -> p.contains("call-budget"));

        List<IntentRules.Rule> noGate = new ArrayList<>(IntentRules.ALL);
        noGate.removeIf(r -> r.kind() == IntentRules.Kind.GATE);
        assertThat(problems(noGate)).anyMatch(p -> p.contains("exactly one gate"));
    }

    @Test
    @DisplayName("refused by the decisions: an engine that misreads the rules (here it allows everything)")
    void refusesWrongDecisions() {
        CedarPolicyEngine misreads = mock(CedarPolicyEngine.class);
        when(misreads.validatePolicy(any())).thenReturn(null);
        when(misreads.evaluateEntities(any(), any()))
                .thenReturn(PolicyEvaluationResult.allow(Set.of(IntentRuleSet.CHECK_PERMIT), 0));
        List<String> problems = new IntentRuleSet(props(true), misreads, IntentRules.ALL).problems();
        assertThat(problems).hasSize(11) // each rule alone, and no facts at all
                .anyMatch(p -> p.contains("expected DENY by intent-off-task, got ALLOW"))
                .anyMatch(p -> p.contains("expected REQUIRE_APPROVAL by intent-call-budget"))
                .anyMatch(p -> p.startsWith("with no intent facts at all: expected DENY by intent-no-valid-task"));
    }

    @Test
    @DisplayName("with intent on, a broken list stops the start")
    void brokenListStopsStart() {
        List<IntentRules.Rule> noBudget = new ArrayList<>(IntentRules.ALL);
        noBudget.removeIf(r -> r.id().equals(IntentRules.CALL_BUDGET));
        IntentRuleSet set = new IntentRuleSet(props(true), new CedarPolicyEngine(), noBudget);
        assertThatThrownBy(set::check).isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("call-budget");
    }

    // ── Helpers ──────────────────────────────────────────────────────────────────────────────────────

    private static List<String> problems(List<IntentRules.Rule> rules) {
        return new IntentRuleSet(props(true), new CedarPolicyEngine(), rules).problems();
    }

    private static List<IntentRules.Rule> change(String id, UnaryOperator<IntentRules.Rule> how) {
        return IntentRules.ALL.stream().map(r -> r.id().equals(id) ? how.apply(r) : r).toList();
    }

    private static IntentRules.Rule rule(IntentRules.Rule r, String newId) {
        return new IntentRules.Rule(newId, r.priority(), r.kind(), r.fact(), r.description(), r.agentReason());
    }

    private static GatewayPolicyEntity row(String name, String cedarId, String text) {
        return GatewayPolicyEntity.builder().policyName(name).cedarPolicyId(cedarId).policyText(text).build();
    }
}
