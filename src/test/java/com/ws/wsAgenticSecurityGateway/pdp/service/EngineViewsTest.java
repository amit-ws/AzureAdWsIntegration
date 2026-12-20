package com.ws.wsAgenticSecurityGateway.pdp.service;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentRuleSet;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import com.ws.wsAgenticSecurityGateway.pdp.entity.GatewayPolicyEntity;
import com.ws.wsAgenticSecurityGateway.pdp.service.CedarPolicyEngine.EngineRows;
import com.ws.wsAgenticSecurityGateway.pdp.service.CedarPolicyEngine.WatchEvaluation;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import java.time.Clock;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TimeZone;
import java.util.concurrent.atomic.AtomicBoolean;

import static com.ws.wsAgenticSecurityGateway.pdp.service.CedarPolicyEngine.RuleView.FULL;
import static com.ws.wsAgenticSecurityGateway.pdp.service.CedarPolicyEngine.RuleView.WITHOUT_INTENT;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * The engine's two views of one compiled set (M0b): every rule, or every rule but the gateway's own intent rules;
 * Watch only's pair of checks over one set and one instant; its second check logging quietly; and the time rules read
 * from the step's instant in the JVM's zone, exactly as {@code LocalDateTime.now()} read them before.
 */
class EngineViewsTest {

    private static final String TENANT = "amitdev.local";
    private static final String PERMIT_ALL = "permit(principal, action, resource);";

    private final CedarPolicyEngine engine = new CedarPolicyEngine();
    private final Logger engineLog = (Logger) LoggerFactory.getLogger(CedarPolicyEngine.class);
    private ListAppender<ILoggingEvent> logs;
    private Level levelBefore;
    private TimeZone zoneBefore;

    @BeforeEach
    void setUp() {
        logs = new ListAppender<>();
        logs.start();
        engineLog.addAppender(logs);
        levelBefore = engineLog.getLevel();
        engineLog.setLevel(Level.DEBUG);
        zoneBefore = TimeZone.getDefault();
    }

    @AfterEach
    void tearDown() {
        engineLog.detachAppender(logs);
        engineLog.setLevel(levelBefore);
        TimeZone.setDefault(zoneBefore);
    }

    // ── Views ────────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("one tenant, two views: with intent the gate blocks a step with no valid task, and a step with no "
            + "intent values at all is refused because they couldn't be checked; without intent the stored permit "
            + "decides it, as with intent off before")
    void viewsDecideApart() {
        engine.reloadTenant(TENANT, withIntentRules(TENANT, permit("allow-all")));

        assertDecided(engine.evaluate(TENANT, request(NO_TASK), FULL, Instant.now()), "DENY", IntentRules.NO_VALID_TASK);
        PolicyEvaluationResult unchecked = engine.evaluate(TENANT, request(null), FULL, Instant.now());
        assertThat(unchecked.getDecision()).isEqualTo("DENY");
        assertThat(unchecked.getDecisionBasis()).isEqualTo("EVAL_ERROR");
        assertThat(unchecked.isHasErrors()).isTrue();
        assertThat(unchecked.getMatchedPolicies()).isEmpty();
        assertDecided(engine.evaluate(TENANT, request(passing()), FULL, Instant.now()), "ALLOW", "allow-all");
        assertDecided(engine.evaluate(TENANT, request(null), WITHOUT_INTENT, Instant.now()), "ALLOW", "allow-all");
        assertDecided(engine.evaluate(TENANT, request(with(IntentFacts.OFF_TASK)), WITHOUT_INTENT, Instant.now()),
                "ALLOW", "allow-all");
        assertDecided(engine.evaluate(TENANT, request(NO_TASK), null, Instant.now()), "DENY", IntentRules.NO_VALID_TASK);
    }

    @Test
    @DisplayName("the fallback set and a lazily loaded tenant have both views too")
    void fallbackAndLazyHaveBothViews() {
        engine.reloadGlobal(withIntentRules(null, permit("allow-all")));
        assertDecided(engine.evaluate(null, request(NO_TASK), FULL, Instant.now()), "DENY", IntentRules.NO_VALID_TASK);
        assertDecided(engine.evaluate(null, request(null), WITHOUT_INTENT, Instant.now()), "ALLOW", "allow-all");

        engine.setTenantLoader(t -> withIntentRules(t, permit("allow-all")));
        assertDecided(engine.evaluate("new.tenant", request(NO_TASK), FULL, Instant.now()), "DENY",
                IntentRules.NO_VALID_TASK);
        assertDecided(engine.evaluate("new.tenant", request(null), WITHOUT_INTENT, Instant.now()), "ALLOW",
                "allow-all");
    }

    @Test
    @DisplayName("counts and the stats flag cover the stored policies only, never the intent rules")
    void countsLeaveOutTheIntentRules() {
        assertThat(engine.reloadTenant(TENANT, withIntentRules(TENANT))).isZero();
        assertThat(engine.hasPolicies(TENANT)).isFalse();
        assertThat(engine.hasPolicies()).isFalse();
        assertThat(engine.reloadTenant(TENANT, withIntentRules(TENANT, permit("allow-all")))).isEqualTo(1);
        assertThat(engine.hasPolicies(TENANT)).isTrue();
        assertThat(engine.hasPolicies()).isTrue();
    }

    @Test
    @DisplayName("the tests' one-list load is both views, and the one-argument evaluate is the full view")
    void oneListIsBothViews() {
        engine.reloadPolicies(List.of(forbid("block-all")));
        assertDecided(engine.evaluate(null, request(null), FULL, Instant.now()), "DENY", "block-all");
        assertDecided(engine.evaluate(null, request(null), WITHOUT_INTENT, Instant.now()), "DENY", "block-all");
        assertDecided(engine.evaluate(request(null)), "DENY", "block-all");
    }

    @Test
    @DisplayName("an unparseable stored row is reported once, though it is in both views")
    void unparseableReportedOnce() {
        GatewayPolicyEntity broken = GatewayPolicyEntity.builder().policyName("broken").policyText("allow everything")
                .enabled(true).priority(100).build();
        engine.reloadTenant(TENANT, withIntentRules(TENANT, permit("allow-all"), broken));
        assertThat(logs.list).filteredOn(e -> e.getFormattedMessage().contains("Skipped unparseable policy: broken"))
                .hasSize(1);
    }

    // ── Watch only ───────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("Watch: the view without intent decides the request without facts; every rule's answer for the "
            + "request with facts is only recorded")
    void watchEnforcesOffAndRecordsOn() {
        engine.reloadTenant(TENANT, withIntentRules(TENANT, permit("allow-all")));
        PolicyEvaluationRequest on = request(with(IntentFacts.OFF_TASK));

        WatchEvaluation w = engine.evaluateWatch(TENANT, request(null), on, Instant.now());
        assertDecided(w.enforced(), "ALLOW", "allow-all");
        assertDecided(w.wouldHave(), "DENY", IntentRules.OFF_TASK);
        assertThat(w.wouldNanos()).isNotNegative();

        WatchEvaluation ok = engine.evaluateWatch(TENANT, request(null), request(passing()), Instant.now());
        assertDecided(ok.enforced(), "ALLOW", "allow-all");
        assertDecided(ok.wouldHave(), "ALLOW", "allow-all");
    }

    @Test
    @DisplayName("Watch: both checks use one compiled set, even when a reload lands between them")
    void watchUsesOneSet() {
        engine.reloadTenant(TENANT, EngineRows.same(List.of(permit("allow-all"))));
        AtomicBoolean reloaded = new AtomicBoolean();
        // Reading the first check's request swaps in a set that blocks everything, between the two checks.
        PolicyEvaluationRequest off = new PolicyEvaluationRequest() {
            @Override
            public Map<String, Object> getCustomAttributes() {
                if (reloaded.compareAndSet(false, true)) {
                    engine.reloadTenant(TENANT, EngineRows.same(List.of(forbid("block-all"))));
                }
                return super.getCustomAttributes();
            }
        };
        off.setAgentName("advisor");
        off.setAction("toolCall");
        off.setResourceName("quote");

        WatchEvaluation w = engine.evaluateWatch(TENANT, off, request(null), Instant.now());
        assertThat(reloaded).isTrue();
        assertDecided(w.enforced(), "ALLOW", "allow-all");
        assertDecided(w.wouldHave(), "ALLOW", "allow-all");
        assertDecided(engine.evaluate(TENANT, request(null), FULL, Instant.now()), "DENY", "block-all");
    }

    @Test
    @DisplayName("Watch: a second check that throws has no answer and never changes the first; an engine error in "
            + "it is On's own fail-closed answer")
    void watchSecondCheckFailing() {
        engine.reloadTenant(TENANT, new EngineRows(List.of(), List.of(permit("allow-all"))));
        WatchEvaluation thrown = engine.evaluateWatch(TENANT, request(null), null, Instant.now());
        assertDecided(thrown.enforced(), "ALLOW", "allow-all");
        assertThat(thrown.wouldHave()).isNull();

        engine.reloadTenant(TENANT, EngineRows.same(List.of(permit("allow-all"))));
        WatchEvaluation error = engine.evaluateWatch(TENANT, request(null), null, Instant.now());
        assertDecided(error.enforced(), "ALLOW", "allow-all");
        assertThat(error.wouldHave().getDecision()).isEqualTo("DENY");
        assertThat(error.wouldHave().getDecisionBasis()).isEqualTo("EVAL_ERROR");
    }

    @Test
    @DisplayName("Watch: the second check logs only at DEBUG, marked (not enforced); the first logs as always")
    void shadowLinesAtDebug() {
        // The second check meets a forbid-with-unless that exempts the request and no permit: the case that warns.
        GatewayPolicyEntity unless = GatewayPolicyEntity.builder().policyName("hold-unless-reviewed")
                .policyText("forbid(principal, action, resource) unless { context.reviewed == true };")
                .effect("FORBID").enabled(true).priority(10).build();
        engine.reloadTenant(TENANT, new EngineRows(List.of(unless), List.of(permit("allow-all"))));
        logs.list.clear();

        Map<String, Object> reviewed = new HashMap<>();
        reviewed.put("reviewed", true);
        WatchEvaluation w = engine.evaluateWatch(TENANT, request(null), request(reviewed), Instant.now());
        assertDecided(w.enforced(), "ALLOW", "allow-all");
        assertThat(w.wouldHave().getDecision()).isEqualTo("DENY");
        assertThat(w.wouldHave().getDiagnostics()).contains("hold-unless-reviewed");

        List<ILoggingEvent> marked = logs.list.stream()
                .filter(e -> e.getFormattedMessage().endsWith("(not enforced)")).toList();
        List<ILoggingEvent> plain = logs.list.stream()
                .filter(e -> e.getLevel().isGreaterOrEqual(Level.INFO)).toList();
        assertThat(marked).as("the second check's EVAL, DIAGNOSTIC and DENY lines").hasSize(3)
                .allSatisfy(e -> assertThat(e.getLevel()).isEqualTo(Level.DEBUG));
        assertThat(plain).as("only the first check's lines, unmarked").isNotEmpty()
                .allSatisfy(e -> assertThat(e.getFormattedMessage()).doesNotContain("not enforced"))
                .noneMatch(e -> e.getFormattedMessage().contains("DIAGNOSTIC"));

        // The same set enforced: the diagnostic is a WARN again.
        logs.list.clear();
        engine.evaluate(TENANT, request(reviewed), FULL, Instant.now());
        assertThat(logs.list).anyMatch(e -> e.getLevel() == Level.WARN
                && e.getFormattedMessage().startsWith("Cedar DIAGNOSTIC: Policy 'hold-unless-reviewed'"));
    }

    @Test
    @DisplayName("Watch: with no rules in the second view, its line is DEBUG too")
    void shadowNoPoliciesLineAtDebug() {
        engine.reloadTenant(TENANT, new EngineRows(List.of(), List.of(permit("allow-all"))));
        logs.list.clear();
        engine.evaluateWatch(TENANT, request(null), request(null), Instant.now());
        assertThat(logs.list).filteredOn(e -> e.getFormattedMessage().contains("no policies configured"))
                .singleElement().satisfies(e -> {
                    assertThat(e.getLevel()).isEqualTo(Level.DEBUG);
                    assertThat(e.getFormattedMessage()).endsWith("(not enforced)");
                });
    }

    // ── The instant ──────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("the time rules read the instant passed in, not the clock")
    void instantPinsTheClock() {
        TimeZone.setDefault(TimeZone.getTimeZone("UTC"));
        engine.reloadTenant(TENANT, EngineRows.same(List.of(timed("at-three", "context.hour == 3"))));
        Instant three = Instant.parse("2026-12-14T03:10:00Z");
        assertDecided(engine.evaluate(TENANT, request(null), FULL, three), "ALLOW", "at-three");
        assertDecided(engine.evaluate(TENANT, request(null), FULL, three.plusSeconds(3600)), "DENY", null);
        WatchEvaluation w = engine.evaluateWatch(TENANT, request(null), request(null), three);
        assertDecided(w.enforced(), "ALLOW", "at-three");
        assertDecided(w.wouldHave(), "ALLOW", "at-three");
        assertThat(engine.evaluateEntities(List.of(timed("at-three", "context.hour == 3")), request(null), three)
                .isAllowed()).isTrue();
    }

    @Test
    @DisplayName("in a non-UTC zone (Asia/Kolkata) a fixed instant gives the hour, minute, day and business hours "
            + "LocalDateTime.now() gives at that instant")
    void nonUtcZoneMatchesLocalNow() {
        TimeZone.setDefault(TimeZone.getTimeZone("Asia/Kolkata"));
        Instant at = Instant.parse("2026-12-14T03:45:00Z"); // 09:15 on a Monday in India, 03:45 in UTC
        LocalDateTime before = LocalDateTime.now(Clock.fixed(at, ZoneId.systemDefault())); // the old read
        assertThat(before.getHour()).isEqualTo(9);

        assertThat(allowedAt(at, "context.hour == " + before.getHour())).isTrue();
        assertThat(allowedAt(at, "context.minute == " + before.getMinute())).isTrue();
        assertThat(allowedAt(at, "context.dayOfWeek == \"" + before.getDayOfWeek().name() + "\"")).isTrue();
        assertThat(allowedAt(at, "context.month == \"" + before.getMonth().name() + "\"")).isTrue();
        assertThat(allowedAt(at, "context.year == " + before.getYear())).isTrue();
        assertThat(allowedAt(at, "context.businessHours == true")).as("09:15 on a weekday").isTrue();
        assertThat(allowedAt(at, "context.hour == 3")).as("not the UTC hour").isFalse();
        assertThat(allowedAt(Instant.parse("2026-12-14T01:00:00Z"), "context.businessHours == true"))
                .as("06:30 in India").isFalse();
    }

    // ── Helpers ──────────────────────────────────────────────────────────────────────────────────────

    private boolean allowedAt(Instant at, String condition) {
        return engine.evaluateEntities(List.of(timed("timed", condition)), request(null), at).isAllowed();
    }

    /** The stored rows plus the gateway's real intent rules for the tenant, ordered as the policy service orders them. */
    private EngineRows withIntentRules(String tenant, GatewayPolicyEntity... stored) {
        List<GatewayPolicyEntity> full = new ArrayList<>(new IntentRuleSet(engine).compiledRows(tenant));
        full.addAll(List.of(stored));
        full.sort((a, b) -> Integer.compare(a.getPriority(), b.getPriority()));
        return new EngineRows(full, List.of(stored));
    }

    private static Map<String, Object> passing() {
        Map<String, Object> facts = new HashMap<>();
        for (IntentRules.Rule r : IntentRules.ALL) {
            facts.put(r.fact(), r.kind() == IntentRules.Kind.GATE);
        }
        return facts;
    }

    private static Map<String, Object> with(String failing) {
        Map<String, Object> facts = passing();
        facts.put(failing, true);
        return facts;
    }

    /** The values of a step with no valid task, as the gateway writes them for one. */
    private static final Map<String, Object> NO_TASK = Map.of(IntentFacts.TASK_VALID, false);

    private static PolicyEvaluationRequest request(Map<String, Object> facts) {
        return PolicyEvaluationRequest.builder().agentName("advisor").action("toolCall").resourceName("quote")
                .resourceType("TOOL").customAttributes(facts).build();
    }

    private static GatewayPolicyEntity permit(String name) {
        return GatewayPolicyEntity.builder().policyName(name).cedarPolicyId(name)
                .policyText("@id(\"" + name + "\")\n" + PERMIT_ALL).effect("PERMIT").enabled(true).priority(100).build();
    }

    private static GatewayPolicyEntity forbid(String name) {
        return GatewayPolicyEntity.builder().policyName(name).cedarPolicyId(name)
                .policyText("@id(\"" + name + "\")\nforbid(principal, action, resource);").effect("FORBID")
                .enabled(true).priority(10).build();
    }

    private static GatewayPolicyEntity timed(String name, String condition) {
        return GatewayPolicyEntity.builder().policyName(name).cedarPolicyId(name)
                .policyText("@id(\"" + name + "\")\npermit(principal, action, resource) when { " + condition + " };")
                .effect("PERMIT").enabled(true).priority(100).build();
    }

    private static void assertDecided(PolicyEvaluationResult r, String decision, String by) {
        assertThat(r.getDecision()).isEqualTo(decision);
        if (by != null) {
            assertThat(r.getMatchedPolicies()).isEqualTo(Set.of(by));
        }
    }
}
