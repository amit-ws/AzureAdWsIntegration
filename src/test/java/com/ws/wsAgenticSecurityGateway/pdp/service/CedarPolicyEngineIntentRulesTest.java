package com.ws.wsAgenticSecurityGateway.pdp.service;

import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import com.ws.wsAgenticSecurityGateway.pdp.entity.GatewayPolicyEntity;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The gateway's own intent rules on the REAL engine (intent-authZ MVP, piece 12): the exact texts, how each rule
 * decides at every decision point with its fact true, false or missing, the order between them, and the demo's own
 * permits and guardrails next to them.
 */
class CedarPolicyEngineIntentRulesTest {

    private final CedarPolicyEngine engine = new CedarPolicyEngine();

    private static final String PERMIT_ALL = "permit(principal, action, resource);";

    /** The guardrails and demo permits as stored (gateway_policy, 2026-11-30). */
    private static final String ROOT_GUARD =
            "forbid(principal, action, resource) when { context.rootVerified == false };";
    private static final String ACTOR_GUARD =
            "forbid(principal, action, resource) when { context.actorVerified == false };";
    private static final String FIN_ADVISOR_TO_AV = "@id(\"fin-advisor-to-av\")\npermit(principal == Agent::\"advisor\", "
            + "action == Action::\"toolCall\", resource in [Tool::\"alphavantage_GLOBAL_QUOTE\", "
            + "Tool::\"alphavantage_COMPANY_OVERVIEW\"]);";
    private static final String FIN_ADVISOR_TO_SPECIALISTS = "@id(\"fin-advisor-to-specialists\")\npermit(principal == "
            + "Agent::\"advisor\", action == Action::\"skillInvocation\", resource in [Skill::\"market-data.quote\", "
            + "Skill::\"fundamentals.earnings\", Skill::\"news.sentiment\"]);";
    private static final String DEMO_ADVISOR_TO_BROKER = "@id(\"demo-advisor-to-broker\")\npermit(principal == "
            + "Agent::\"advisor\", action == Action::\"toolCall\", resource in [Tool::\"broker_place_order\", "
            + "Tool::\"broker_send_report\"]) when { context.rootType == \"human\" && context.rootVerified == true };";
    private static final String DEMO_NEWS_TO_BROKER = "@id(\"demo-news-to-broker\")\npermit(principal == "
            + "Agent::\"news\", action == Action::\"toolCall\", resource == Tool::\"broker_news_sentiment\") "
            + "when { context.rootType == \"human\" && context.rootVerified == true };";

    // ── The texts ────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("the twenty texts, exactly: a bare head, one '== true' fact each, the gate as 'unless'")
    void exactTexts() {
        Map<String, String> texts = new HashMap<>();
        IntentRules.ALL.forEach(r -> texts.put(r.id(), r.text()));
        assertThat(texts).hasSize(20).containsExactlyInAnyOrderEntriesOf(Map.ofEntries(
                Map.entry("intent-words-wrong-place", "@id(\"intent-words-wrong-place\")\nforbid(principal, action, "
                        + "resource) when { context.intentWordsWrongPlace == true };"),
                Map.entry("intent-no-valid-task", "@id(\"intent-no-valid-task\")\nforbid(principal, action, resource) "
                        + "unless { context.intentTaskValid == true };"),
                Map.entry("intent-send-not-asked", "@id(\"intent-send-not-asked\")\nforbid(principal, action, resource) "
                        + "when { context.intentSendNotAsked == true };"),
                Map.entry("intent-off-task", "@id(\"intent-off-task\")\nforbid(principal, action, resource) "
                        + "when { context.intentOffTask == true };"),
                Map.entry("intent-loop", "@id(\"intent-loop\")\nforbid(principal, action, resource) "
                        + "when { context.intentLoop == true };"),
                Map.entry("intent-handover", "@id(\"intent-handover\")\nforbid(principal, action, resource) "
                        + "when { context.intentHandover == true };"),
                Map.entry("intent-unlabelled-value", "@id(\"intent-unlabelled-value\")\nforbid(principal, action, "
                        + "resource) when { context.intentUnlabelledValue == true };"),
                Map.entry("intent-input-not-allowed", "@id(\"intent-input-not-allowed\")\nforbid(principal, action, "
                        + "resource) when { context.intentInputNotAllowed == true };"),
                Map.entry("intent-over-limit", "@id(\"intent-over-limit\")\nforbid(principal, action, resource) "
                        + "when { context.intentOverLimit == true };"),
                Map.entry("intent-unlabelled", "@id(\"intent-unlabelled\")\n@outcome(\"approval\")\nforbid(principal, "
                        + "action, resource) when { context.intentUnlabelled == true };"),
                Map.entry("intent-change-in-research", "@id(\"intent-change-in-research\")\n@outcome(\"approval\")\n"
                        + "forbid(principal, action, resource) when { context.intentChangeInResearch == true };"),
                Map.entry("intent-change-not-confirmed", "@id(\"intent-change-not-confirmed\")\n@outcome(\"approval\")"
                        + "\nforbid(principal, action, resource) when { context.intentChangeNotConfirmed == true };"),
                Map.entry("intent-any-send", "@id(\"intent-any-send\")\n@outcome(\"approval\")\nforbid(principal, "
                        + "action, resource) when { context.intentAnySend == true };"),
                Map.entry("intent-call-budget", "@id(\"intent-call-budget\")\n@outcome(\"approval\")\nforbid(principal, "
                        + "action, resource) when { context.intentBudgetReached == true };"),
                Map.entry("intent-uncovered-input", "@id(\"intent-uncovered-input\")\n@outcome(\"approval\")\n"
                        + "forbid(principal, action, resource) when { context.intentUncoveredInput == true };"),
                Map.entry("intent-question-or-condition", "@id(\"intent-question-or-condition\")\n@outcome(\"approval\")"
                        + "\nforbid(principal, action, resource) when { context.intentQuestionOrCondition == true };"),
                Map.entry("intent-add-offered", "@id(\"intent-add-offered\")\n@outcome(\"approval\")\nforbid(principal, "
                        + "action, resource) when { context.intentAddOffered == true };"),
                Map.entry("intent-free-text-value", "@id(\"intent-free-text-value\")\n@outcome(\"approval\")\n"
                        + "forbid(principal, action, resource) when { context.intentFreeTextValue == true };"),
                Map.entry("intent-handover-ask", "@id(\"intent-handover-ask\")\n@outcome(\"approval\")\n"
                        + "forbid(principal, action, resource) when { context.intentHandoverAsk == true };"),
                Map.entry("intent-confirm-plan", "@id(\"intent-confirm-plan\")\n@outcome(\"approval\")\n"
                        + "forbid(principal, action, resource) when { context.intentPlanToConfirm == true };")));
    }

    @Test
    @DisplayName("every rule: valid, reported by its own id, reserved prefix, no effect word in the id, priorities "
            + "20-28/40-50")
    void textsAreSafe() {
        for (IntentRules.Rule r : IntentRules.ALL) {
            assertThat(engine.validatePolicy(r.text())).as(r.id()).isNull();
            assertThat(CedarPolicyEngine.reportedId(r.text(), "name")).as(r.id()).isEqualTo(r.id());
            assertThat(r.id()).startsWith(IntentRules.PREFIX).doesNotContainIgnoringCase("permit")
                    .doesNotContainIgnoringCase("forbid");
            assertThat(r.text()).doesNotContain("//").doesNotContain("||");
            assertThat(r.text().contains("@outcome(\"approval\")")).as(r.id())
                    .isEqualTo(r.kind() == IntentRules.Kind.ASK);
            assertThat(IntentFacts.isReserved(r.fact())).as(r.id()).isTrue();
        }
        assertThat(IntentRules.ALL).extracting(IntentRules.Rule::priority)
                .containsExactly(20, 21, 22, 23, 24, 25, 26, 27, 28, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50);
        assertThat(IntentRules.ALL).extracting(IntentRules.Rule::id).containsExactly(
                IntentRules.WORDS_WRONG_PLACE, IntentRules.NO_VALID_TASK, IntentRules.SEND_NOT_ASKED,
                IntentRules.OFF_TASK, IntentRules.LOOP, IntentRules.HANDOVER, IntentRules.UNLABELLED_VALUE,
                IntentRules.INPUT_NOT_ALLOWED, IntentRules.OVER_LIMIT, IntentRules.UNLABELLED,
                IntentRules.CHANGE_IN_READ_ONLY,
                IntentRules.CHANGE_NOT_CONFIRMED, IntentRules.ANY_SEND, IntentRules.CALL_BUDGET,
                IntentRules.UNCOVERED_INPUT, IntentRules.ADD_OFFERED, IntentRules.QUESTION_OR_CONDITION,
                IntentRules.FREE_TEXT_VALUE, IntentRules.HANDOVER_ASK, IntentRules.CONFIRM_PLAN);
    }

    @Test
    @DisplayName("an agent reason for every blocking rule, with no rule id and no 'intent'")
    void agentReasons() {
        for (IntentRules.Rule r : IntentRules.ALL) {
            if (r.kind() == IntentRules.Kind.ASK) {
                assertThat(r.agentReason()).as(r.id()).isNull();
            } else {
                assertThat(r.agentReason()).as(r.id()).isNotBlank().doesNotContainIgnoringCase("intent")
                        .doesNotContain("-");
            }
        }
    }

    // ── Each rule alone, at every decision point ─────────────────────────────────────────────────────

    static Stream<Arguments> everyRuleEveryKind() {
        List<Arguments> out = new ArrayList<>();
        for (IntentRules.Rule r : IntentRules.ALL) {
            for (String[] kind : KINDS) {
                out.add(Arguments.of(r.id(), kind[0], kind[1]));
            }
        }
        return out.stream();
    }

    private static final String[][] KINDS = {
            {"toolCall", "TOOL"}, {"skillInvocation", "SKILL"}, {"promptGet", "PROMPT"}, {"resourceRead", "RESOURCE"}};

    @ParameterizedTest(name = "{0} on {1}")
    @MethodSource("everyRuleEveryKind")
    @DisplayName("each rule decides on its own fact only: failing → DENY/ASK by it; passing → ALLOW; missing → only the gate")
    void eachRuleOnItsOwnFact(String id, String action, String resourceType) {
        IntentRules.Rule rule = IntentRules.find(id).orElseThrow();
        load(PERMIT_ALL);

        Map<String, Object> failing = passing();
        failing.put(rule.fact(), rule.kind() != IntentRules.Kind.GATE);
        PolicyEvaluationResult f = engine.evaluate(request("advisor", action, "x", resourceType, failing));
        assertThat(f.getDecision()).isEqualTo(rule.kind() == IntentRules.Kind.ASK ? "REQUIRE_APPROVAL" : "DENY");
        assertThat(f.getMatchedPolicies()).containsExactly(id);

        PolicyEvaluationResult p = engine.evaluate(request("advisor", action, "x", resourceType, passing()));
        assertThat(p.getDecision()).as("its fact passing: the condition wasn't dropped").isEqualTo("ALLOW");

        Map<String, Object> missing = passing();
        missing.remove(rule.fact());
        PolicyEvaluationResult m = engine.evaluate(request("advisor", action, "x", resourceType, missing));
        // A missing value fails closed, whatever the rule does: it isn't read as false (engine plan M6).
        assertUnchecked(m, id, rule.fact());
        assertThat(m.getReason()).isEqualTo("Policy '" + id + "' couldn't be checked: it reads context." + rule.fact()
                + ", which this request doesn't have, so the request is denied (fail-closed).");
    }

    @Test
    @DisplayName("no intent facts at all (a failed merge, or intent off): DENY by the gate — why they're never loaded with intent off")
    void noFactsAtAll() {
        load(PERMIT_ALL);
        PolicyEvaluationResult empty = engine.evaluate(request("advisor", "toolCall", "x", "TOOL", Map.of()));
        assertUnchecked(empty, IntentRules.NO_VALID_TASK, IntentFacts.TASK_VALID);

        PolicyEvaluationRequest none = request("advisor", "toolCall", "x", "TOOL", Map.of());
        none.setCustomAttributes(null);
        assertUnchecked(engine.evaluate(none), IntentRules.NO_VALID_TASK, IntentFacts.TASK_VALID);

        PolicyEvaluationResult noTask = engine.evaluate(request("advisor", "toolCall", "x", "TOOL",
                Map.of(IntentFacts.TASK_VALID, false)));
        assertThat(noTask.getDecision()).as("a step with no valid task: the gate decides, the rest go unread")
                .isEqualTo("DENY");
        assertThat(noTask.getMatchedPolicies()).containsExactly(IntentRules.NO_VALID_TASK);
        assertThat(noTask.isHasErrors()).isFalse();
    }

    /**
     * Denied because a policy couldn't be checked: no policy decided, the reason names one that couldn't be checked,
     * and the notes name this one and its value.
     */
    private static void assertUnchecked(PolicyEvaluationResult r, String policy, String fact) {
        assertThat(r.getDecision()).isEqualTo("DENY");
        assertThat(r.getDecisionBasis()).isEqualTo("EVAL_ERROR");
        assertThat(r.isHasErrors()).isTrue();
        assertThat(r.getMatchedPolicies()).isEmpty();
        assertThat(r.getReason()).startsWith("Policy '").endsWith(", so the request is denied (fail-closed).");
        assertThat(r.getDiagnostics()).startsWith("Couldn't be checked: ")
                .contains("policy '" + policy + "' (it reads context." + fact + ", which this request doesn't have)");
    }

    // ── The order between rules ──────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("blocking rules report in the facts' reason order; any block beats any ask")
    void denyOrder() {
        load(PERMIT_ALL);
        assertThat(decide(Map.of(IntentFacts.WORDS_WRONG_PLACE, true, IntentFacts.TASK_VALID, false)))
                .as("words + no task").containsExactly(IntentRules.WORDS_WRONG_PLACE);
        assertThat(decide(with(IntentFacts.SEND_NOT_ASKED, IntentFacts.OFF_TASK)))
                .as("send not asked + off task").containsExactly(IntentRules.SEND_NOT_ASKED);
        assertThat(decide(with(IntentFacts.OFF_TASK, IntentFacts.LOOP)))
                .as("off task + loop").containsExactly(IntentRules.OFF_TASK);
        assertThat(decide(with(IntentFacts.OFF_TASK, IntentFacts.CHANGE_IN_READ_ONLY)))
                .as("off task + change in research").containsExactly(IntentRules.OFF_TASK);
        assertThat(decide(with(IntentFacts.LOOP, IntentFacts.BUDGET_REACHED)))
                .as("loop + budget").containsExactly(IntentRules.LOOP);
        assertThat(engine.evaluate(request("advisor", "toolCall", "x", "TOOL",
                with(IntentFacts.SEND_NOT_ASKED, IntentFacts.ANY_SEND))).getDecision()).isEqualTo("DENY");
    }

    @Test
    @DisplayName("asks: the budget alone asks by the budget rule only; with a change, both rules are named")
    void asks() {
        load(PERMIT_ALL);
        PolicyEvaluationResult budget = engine.evaluate(request("advisor", "toolCall", "x", "TOOL",
                with(IntentFacts.BUDGET_REACHED)));
        assertThat(budget.getDecision()).isEqualTo("REQUIRE_APPROVAL");
        assertThat(budget.getMatchedPolicies()).containsExactly(IntentRules.CALL_BUDGET);

        PolicyEvaluationResult both = engine.evaluate(request("advisor", "toolCall", "x", "TOOL",
                with(IntentFacts.CHANGE_IN_READ_ONLY, IntentFacts.BUDGET_REACHED)));
        assertThat(both.getDecision()).isEqualTo("REQUIRE_APPROVAL");
        assertThat(both.getMatchedPolicies()).containsExactly(IntentRules.CHANGE_IN_READ_ONLY, IntentRules.CALL_BUDGET);
    }

    @Test
    @DisplayName("an ask with no permit for the step is a plain default deny, and the diagnostic never names the gate")
    void askWithoutPermit() {
        load(); // only the intent rules
        PolicyEvaluationResult r = engine.evaluate(request("advisor", "toolCall", "x", "TOOL",
                with(IntentFacts.CHANGE_IN_READ_ONLY)));
        assertThat(r.getDecision()).isEqualTo("DENY");
        assertThat(r.getMatchedPolicies()).isEmpty();
        assertThat(r.getDiagnostics()).isNull();
        assertThat(engine.evaluate(request("advisor", "toolCall", "x", "TOOL", passing())).getDiagnostics())
                .as("an on-task step with no permit").isNull();
    }

    // ── Next to the demo's own policies ──────────────────────────────────────────────────────────────

    @Test
    @DisplayName("with the guardrails and the demo permits, an on-task step is allowed by its own permit")
    void withDemoPolicies() {
        loadDemo();
        assertThat(engine.evaluate(request("advisor", "toolCall", "alphavantage_GLOBAL_QUOTE", "TOOL", passing()))
                .getMatchedPolicies()).containsExactly("fin-advisor-to-av");
        assertThat(engine.evaluate(request("advisor", "skillInvocation", "news.sentiment", "SKILL", passing()))
                .getMatchedPolicies()).containsExactly("fin-advisor-to-specialists");
        assertThat(engine.evaluate(request("news", "toolCall", "broker_news_sentiment", "TOOL", passing()))
                .getMatchedPolicies()).containsExactly("demo-news-to-broker");

        PolicyEvaluationResult order = engine.evaluate(request("advisor", "toolCall", "broker_place_order", "TOOL",
                with(IntentFacts.CHANGE_IN_READ_ONLY)));
        assertThat(order.getDecision()).isEqualTo("REQUIRE_APPROVAL");
        assertThat(order.getMatchedPolicies()).containsExactly(IntentRules.CHANGE_IN_READ_ONLY);

        PolicyEvaluationResult peer = engine.evaluate(request("advisor", "toolCall", "alphavantage_GLOBAL_QUOTE",
                "TOOL", with(IntentFacts.OFF_TASK)));
        assertThat(peer.getDecision()).isEqualTo("DENY");
        assertThat(peer.getMatchedPolicies()).containsExactly(IntentRules.OFF_TASK);
    }

    @Test
    @DisplayName("the guardrails still decide first: an unverified root is reported as the guardrail")
    void guardrailFirst() {
        loadDemo();
        PolicyEvaluationRequest req = request("advisor", "toolCall", "alphavantage_GLOBAL_QUOTE", "TOOL",
                with(IntentFacts.OFF_TASK));
        req.setActChain(List.of(Map.of("type", "human", "id", "sarah", "verified", false),
                Map.of("type", "agent", "id", "advisor", "verified", true)));
        PolicyEvaluationResult r = engine.evaluate(req);
        assertThat(r.isDenied()).isTrue();
        assertThat(r.getMatchedPolicies()).containsExactly("deny-unverified-root");
    }

    @Test
    @DisplayName("reportedId: what the engine reports, with comments stripped first (the decoy @id trick)")
    void reportedId() {
        assertThat(CedarPolicyEngine.reportedId("@id(\"a\")\npermit(principal, action, resource);", "n")).isEqualTo("a");
        assertThat(CedarPolicyEngine.reportedId("permit(principal, action, resource);", "n")).isEqualTo("n");
        assertThat(CedarPolicyEngine.reportedId("// @id(\"decoy\")\n@id(\"intent-call-budget\")\n"
                + "forbid(principal, action, resource);", "n")).isEqualTo("intent-call-budget");
        assertThat(CedarPolicyEngine.reportedId("@id(\"a//b\")\npermit(principal, action, resource);", "n"))
                .as("a '//' inside the id cuts it: reported by name").isEqualTo("n");
        assertThat(CedarPolicyEngine.reportedId(null, "n")).isEqualTo("n");
    }

    // ── Helpers ──────────────────────────────────────────────────────────────────────────────────────

    /** The thirteen rules (in their priority order) plus the given texts. */
    private void load(String... others) {
        List<GatewayPolicyEntity> set = new ArrayList<>();
        for (IntentRules.Rule r : IntentRules.ALL) {
            set.add(rule(r));
        }
        for (int i = 0; i < others.length; i++) {
            set.add(policy("other-" + i, others[i], 100));
        }
        engine.reloadPolicies(set);
    }

    /** One of the gateway's own rules, as the gateway compiles it. */
    private static GatewayPolicyEntity rule(IntentRules.Rule r) {
        GatewayPolicyEntity row = policy(r.id(), r.text(), r.priority());
        row.setSystemRule(true);
        return row;
    }

    private void loadDemo() {
        List<GatewayPolicyEntity> set = new ArrayList<>();
        set.add(policy("deny-unverified-root", ROOT_GUARD, 10));
        set.add(policy("deny-unverified-actor", ACTOR_GUARD, 10));
        for (IntentRules.Rule r : IntentRules.ALL) {
            set.add(rule(r));
        }
        set.add(policy("demo-advisor-to-broker", DEMO_ADVISOR_TO_BROKER, 100));
        set.add(policy("demo-news-to-broker", DEMO_NEWS_TO_BROKER, 100));
        set.add(policy("fin-advisor-to-av", FIN_ADVISOR_TO_AV, 100));
        set.add(policy("fin-advisor-to-specialists", FIN_ADVISOR_TO_SPECIALISTS, 100));
        engine.reloadPolicies(set);
    }

    private java.util.Set<String> decide(Map<String, Object> changes) {
        Map<String, Object> facts = passing();
        facts.putAll(changes);
        return engine.evaluate(request("advisor", "toolCall", "x", "TOOL", facts)).getMatchedPolicies();
    }

    /** Every rule's fact at its passing value. */
    private static Map<String, Object> passing() {
        Map<String, Object> facts = new HashMap<>();
        for (IntentRules.Rule r : IntentRules.ALL) {
            facts.put(r.fact(), r.kind() == IntentRules.Kind.GATE);
        }
        facts.put(IntentFacts.ON, true);
        return facts;
    }

    /** Passing, with these flags failing (true). */
    private static Map<String, Object> with(String... flags) {
        Map<String, Object> facts = passing();
        for (String f : flags) {
            facts.put(f, true);
        }
        return facts;
    }

    private static GatewayPolicyEntity policy(String name, String text, int priority) {
        return GatewayPolicyEntity.builder().policyName(name).cedarPolicyId(name).policyText(text).enabled(true)
                .priority(priority).build();
    }

    private static PolicyEvaluationRequest request(String agent, String action, String resource, String type,
                                                   Map<String, Object> facts) {
        PolicyEvaluationRequest req = PolicyEvaluationRequest.builder()
                .agentName(agent).action(action).resourceName(resource).resourceType(type).build();
        req.setActChain(List.of(
                Map.of("type", "human", "id", "sarah", "verified", true),
                Map.of("type", "agent", "id", agent, "verified", true)));
        req.setCustomAttributes(new HashMap<>(facts));
        return req;
    }
}
