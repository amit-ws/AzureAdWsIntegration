package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCard;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import com.ws.wsAgenticSecurityGateway.pdp.entity.GatewayPolicyEntity;
import com.ws.wsAgenticSecurityGateway.pdp.service.CedarPolicyEngine;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyReadCheck;
import com.ws.wsAgenticSecurityGateway.pdp.service.SystemRules;
import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * Puts the gateway's own intent rules ({@link IntentRules}) in front of the policy engine (intent-authZ MVP, piece 12).
 *
 * <p>The policy service compiles every policy set (each tenant's and the fallback set) in two views: one with these
 * rules and one without. The engine decides a step in On by the first and a step in Off by the second, so a step in
 * Off is decided exactly as before the feature. (That matters most because a step with no intent facts would be refused:
 * its rules couldn't be checked.) The rules are built from code every time and never stored, so a database edit, an older
 * build or a test run against the shared database can't switch them off or leave one behind. The open policy lists
 * never show them, in any state.
 *
 * <p>At start-up every rule is checked against the real engine, whatever state the gateway starts in, and it doesn't
 * start if one wouldn't decide as written: a rule the engine silently misreads could block or allow everything.
 *
 * <p>The policy package reads the rules only through {@link SystemRules} (engine plan M6), so it imports nothing from
 * intent.
 */
@Component
@Slf4j
public class IntentRuleSet implements SystemRules {

    /** The permit the start-up check pairs the rules with (never compiled anywhere else). */
    static final String CHECK_PERMIT = "self-check-allow";

    /** Every fact name the facts service can set (the {@link IntentFacts} constants), so a misspelt one is caught. */
    private static final Set<String> FACT_NAMES = IntentFacts.names();

    /** The names the rule texts may read, with their kinds: the intent facts besides the built-in values. */
    private static final PolicyReadCheck.Names READ_NAMES = new PolicyReadCheck.Names(IntentFacts.names(), Set.of(),
            IntentValueNames.types(IntentValueCatalog.entries()));

    private final CedarPolicyEngine engine;
    private final List<IntentRules.Rule> rules;

    @Autowired
    public IntentRuleSet(CedarPolicyEngine engine) {
        this(engine, IntentRules.ALL);
    }

    /** For tests: another list of rules (for example a broken one, to see the start-up check refuse it). */
    IntentRuleSet(CedarPolicyEngine engine, List<IntentRules.Rule> rules) {
        this.engine = engine;
        this.rules = List.copyOf(rules);
    }

    /** How many rules there are (the policy service checks every compiled set has them all). */
    @Override
    public int size() {
        return rules.size();
    }

    @Override
    public boolean isSystemRule(String ref) {
        return IntentRules.isIntentRule(ref);
    }

    @Override
    public String reservedPrefix() {
        return IntentRules.PREFIX;
    }

    /** One of the rules in plain words: its title (its id when it has none) and whether it asks or blocks. */
    @Override
    public Optional<Info> info(String ref) {
        return rules.stream().filter(r -> r.id().equals(ref)).findFirst()
                .map(r -> new Info(r.id(), r.title() == null || r.title().isBlank() ? r.id() : r.title(),
                        r.kind() == IntentRules.Kind.ASK));
    }

    /**
     * The rules as policy rows for one tenant ({@code null} for the fallback set), in their order, whatever the intent
     * setting: what the engine compiles into its view with intent, and what names a past decision by one of them. Each
     * row has a fixed id made from the tenant and the rule (not a stored row: looking it up, editing, switching or
     * deleting it finds nothing).
     */
    @Override
    public List<GatewayPolicyEntity> compiledRows(String tenant) {
        List<GatewayPolicyEntity> out = new ArrayList<>(rules.size());
        for (IntentRules.Rule r : rules) {
            out.add(row(r, tenant));
        }
        return out;
    }

    /**
     * One intent rule as the admin page lists it: a plain title, what it does, whether it blocks or asks, and its state
     * in the tenant's current intent setting.
     */
    public record ListedRule(String id, String title, String does, String kind, String state) {
    }

    static final String STATE_OFF = "Not in use (intent is off)";
    static final String STATE_WATCH = "Watched, not enforced";
    static final String STATE_ON = "Enforced";

    /**
     * Every intent rule with its title and its state in this setting: only the admin rule list reads this. The open
     * policy lists never show intent rules, in any state.
     */
    public List<ListedRule> listedRows(String tenant, IntentMode mode) {
        String state = mode == null ? STATE_ON : switch (mode) {
            case OFF -> STATE_OFF;
            case WATCH -> STATE_WATCH;
            case ON -> STATE_ON;
        };
        List<ListedRule> out = new ArrayList<>(rules.size());
        for (IntentRules.Rule r : rules) {
            String does = r.description() == null ? "" : r.description().replace(IntentRules.APPLIES_NOTE, "").trim();
            out.add(new ListedRule(r.id(), r.title() == null || r.title().isBlank() ? r.id() : r.title(), does,
                    r.kind() == IntentRules.Kind.ASK ? "Asks the person" : "Blocks", state));
        }
        return out;
    }

    static GatewayPolicyEntity row(IntentRules.Rule r, String tenant) {
        return GatewayPolicyEntity.builder()
                .id(UUID.nameUUIDFromBytes(("intent-rule|" + (tenant == null ? "" : tenant) + "|" + r.id())
                        .getBytes(StandardCharsets.UTF_8)))
                .wsTenantName(tenant)
                .policyName(r.id())
                .cedarPolicyId(r.id())
                .policyText(r.text())
                .description(r.description())
                .effect("FORBID")
                .enabled(true)
                .priority(r.priority())
                .source("DEFAULT")
                .tags("intent-authz")
                .principalKind("ANY")
                .createdBy("system")
                .systemRule(true)
                .build();
    }

    /**
     * Whether a stored policy row claims an intent rule's name or id: its name, its policy id or the id the engine
     * would report it by starts with the reserved prefix (ignoring case and spaces). Such a row is never applied: the
     * gateway's own rules come only from code, and an administrator's rule may not pass for one.
     */
    public static boolean claimsIntentId(GatewayPolicyEntity p) {
        return ID_CHECK.claims(p);
    }

    /** Reads ids only (it holds no rules and no engine), for {@link #claimsIntentId}. */
    private static final SystemRules ID_CHECK = new IntentRuleSet(null, List.of());

    // ── Start-up check ───────────────────────────────────────────────────────────────────────────────

    @PostConstruct
    void check() {
        List<String> problems = problems();
        if (!problems.isEmpty()) {
            throw new IllegalStateException("The gateway's intent rules failed their start-up check, so it won't "
                    + "start: " + problems);
        }
        long asks = rules.stream().filter(r -> r.kind() == IntentRules.Kind.ASK).count();
        log.info("Intent rules: {} checked and loaded ({} block, {} ask the person)", rules.size(),
                rules.size() - asks, asks);
    }

    /**
     * What is wrong with what the rules say beyond their decisions (build order step 79), which the holds read from
     * them: only an ask rule has a card, and every ask rule but the call budget (which asks on its own "continue?"
     * card) has one; each card has its own place, never the policy card's; and another card comes with the fact that
     * picks it, a fact the intent facts set.
     */
    static List<String> cardProblems(List<IntentRules.Rule> rules) {
        List<String> problems = new ArrayList<>();
        Set<Integer> places = new HashSet<>();
        Set<HoldCard> cards = new HashSet<>();
        for (IntentRules.Rule r : rules) {
            IntentRules.Card c = r.card();
            if (c == null) {
                if (r.kind() == IntentRules.Kind.ASK && !IntentRules.CALL_BUDGET.equals(r.id())) {
                    problems.add(r.id() + ": an ask rule needs the card it asks with");
                }
                continue;
            }
            if (r.kind() != IntentRules.Kind.ASK || IntentRules.CALL_BUDGET.equals(r.id())) {
                problems.add(r.id() + ": only an ask rule asks with a card, and the call budget asks on its own");
            }
            if (c.card() == null || r.cardRank() <= 0 || r.cardRank() == IntentRules.POLICY_CARD_RANK
                    || !places.add(r.cardRank())) {
                problems.add(r.id() + ": a card needs a place of its own among the cards");
            }
            if (c.card() != null && !cards.add(c.card())) {
                problems.add(r.id() + ": another rule asks with the same card");
            }
            if ((c.whenFact() == null) != (c.instead() == null) || (c.whenFact() != null && c.whenValue() == null)) {
                problems.add(r.id() + ": another card needs the fact and value that pick it");
            } else if (c.whenFact() != null && !FACT_NAMES.contains(c.whenFact())) {
                problems.add(r.id() + ": its card reads a value the intent facts never set");
            }
        }
        return problems;
    }

    /**
     * What is wrong with the rules, or nothing. First the texts (ids, effect words, syntax), then the decisions,
     * on the real engine with every rule and one permit loaded together: every check passing must allow; each rule's
     * own fact alone must block or ask by exactly that rule; and a step with no facts at all must be refused because
     * the rules couldn't be checked (engine plan M6: a missing value fails closed, it no longer reads as false).
     */
    List<String> problems() {
        List<String> problems = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (IntentRules.Rule r : rules) {
            String text = r.text();
            if (!IntentRules.isIntentRule(r.id())) {
                problems.add(r.id() + ": the id doesn't start with " + IntentRules.PREFIX);
            }
            String lower = r.id().toLowerCase(Locale.ROOT);
            if (lower.contains("permit") || lower.contains("forbid")) {
                problems.add(r.id() + ": the id contains an effect word");
            }
            if (!seen.add(r.id())) {
                problems.add(r.id() + ": the id is used twice");
            }
            if (text.contains("//") || text.contains("||")) {
                problems.add(r.id() + ": the text has a comment or an 'or'");
            }
            if (!r.id().equals(CedarPolicyEngine.reportedId(text, "?"))) {
                problems.add(r.id() + ": the engine would report it by another id");
            }
            String invalid = engine.validatePolicy(text);
            if (invalid != null) {
                problems.add(r.id() + ": " + invalid);
            }
            // The same save check as every admin policy: each rule text reads exactly as written (M1, item 7).
            for (PolicyReadCheck.Problem p : PolicyReadCheck.check(text, READ_NAMES)) {
                problems.add(r.id() + ": " + p.message());
            }
            if ((r.kind() == IntentRules.Kind.ASK) != text.contains("@outcome(\"approval\")")) {
                problems.add(r.id() + ": asks if and only if it is an ask rule");
            }
            if (r.kind() != IntentRules.Kind.ASK && (r.agentReason() == null || r.agentReason().isBlank())) {
                problems.add(r.id() + ": a blocking rule needs the reason an agent is told");
            }
            if (!FACT_NAMES.contains(r.fact())) {
                problems.add(r.id() + ": reads a value the intent facts never set");
            }
        }
        if (rules.stream().map(IntentRules.Rule::fact).distinct().count() != rules.size()) {
            problems.add("two rules read the same fact");
        }
        if (rules.stream().noneMatch(r -> IntentRules.CALL_BUDGET.equals(r.id()))) {
            problems.add("the call-budget rule is missing");
        }
        if (rules.stream().filter(r -> r.kind() == IntentRules.Kind.GATE).count() != 1) {
            problems.add("there must be exactly one gate");
        }
        problems.addAll(cardProblems(rules));
        if (!problems.isEmpty()) {
            return problems;
        }

        List<GatewayPolicyEntity> set = new ArrayList<>();
        for (IntentRules.Rule r : rules) {
            set.add(row(r, null));
        }
        set.add(GatewayPolicyEntity.builder().policyName(CHECK_PERMIT)
                .policyText("permit(principal, action, resource);").effect("PERMIT").enabled(true).priority(100)
                .build());

        expect(set, passing(), "ALLOW", CHECK_PERMIT, "with every check passing", problems);
        for (IntentRules.Rule r : rules) {
            Map<String, Object> facts = passing();
            facts.put(r.fact(), r.kind() != IntentRules.Kind.GATE);
            expect(set, facts, r.kind() == IntentRules.Kind.ASK ? "REQUIRE_APPROVAL" : "DENY", r.id(),
                    "with only its own check failing", problems);
        }
        PolicyEvaluationResult none = decide(set, null);
        if (!"DENY".equals(none.getDecision()) || !"EVAL_ERROR".equals(none.getDecisionBasis())
                || !none.isHasErrors() || !none.getMatchedPolicies().isEmpty()) {
            problems.add("with no intent facts at all: expected a refusal because they couldn't be checked, got "
                    + none.getDecision() + " (" + none.getDecisionBasis() + ") by " + none.getMatchedPolicies());
        }
        return problems;
    }

    /** Every rule's fact at its passing value: the gate's true, the others false. */
    private Map<String, Object> passing() {
        Map<String, Object> facts = new HashMap<>();
        for (IntentRules.Rule r : rules) {
            facts.put(r.fact(), r.kind() == IntentRules.Kind.GATE);
        }
        return facts;
    }

    private PolicyEvaluationResult decide(List<GatewayPolicyEntity> set, Map<String, Object> facts) {
        PolicyEvaluationRequest request = PolicyEvaluationRequest.builder()
                .agentName("intent-rules-check").action("call").resourceType("Tool").resourceName("intent-rules-check")
                .customAttributes(facts)
                .build();
        return engine.evaluateEntities(set, request, Instant.now());
    }

    private void expect(List<GatewayPolicyEntity> set, Map<String, Object> facts, String decision, String by,
                        String when, List<String> problems) {
        PolicyEvaluationResult result = decide(set, facts);
        if (!decision.equals(result.getDecision()) || !Objects.equals(Set.of(by), result.getMatchedPolicies())) {
            problems.add(when + ": expected " + decision + " by " + by + ", got " + result.getDecision() + " by "
                    + result.getMatchedPolicies());
        }
    }
}
