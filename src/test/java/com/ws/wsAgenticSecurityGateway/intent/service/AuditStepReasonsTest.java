package com.ws.wsAgenticSecurityGateway.intent.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.intent.wording.FinanceWording;
import com.ws.wsAgenticSecurityGateway.intent.wording.Wording;
import com.ws.wsAgenticSecurityGateway.intent.wording.WordingRenderer;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

/**
 * The Audit page's words for each step (build order step 53): every decision in a trace, and every hold's refusal, says
 * why, worked out from the gateway's own records, in the words the person's own screens use for the same step and the
 * words of the door the step came through.
 */
class AuditStepReasonsTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String TENANT = "acme";
    private static final String CONSOLE = "agent-console";

    private final List<GatewayAuditLog> rows = new ArrayList<>();
    private final AuditStepReasons reasons = new AuditStepReasons(new WordingRenderer((tenant, door) ->
            CONSOLE.equals(door) ? FinanceWording.get().named("Agent console") : Wording.NEUTRAL));

    private static JsonNode json(String s) {
        try {
            return JSON.readTree(s.replace('\'', '"'));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private void check(String corr, String facts) {
        rows.add(GatewayAuditLog.builder().eventType(AuditEventType.PDP_EVALUATION_REQUESTED).correlationId(corr)
                .wsTenantName(TENANT).requestPayload(json("{'agentName':'advisor','customAttributes':" + facts + "}"))
                .timestamp(LocalDateTime.of(2026, 12, 20, 10, 0, 1)).build());
    }

    private GatewayAuditLog decision(String corr, String door, String payload) {
        GatewayAuditLog r = GatewayAuditLog.builder().eventType(AuditEventType.PDP_DECISION_RENDERED)
                .correlationId(corr).wsTenantName(TENANT).intentDoor(door).intentMode("ON").capabilityType("TOOL")
                .pdpDecision(json(payload).path("decision").asText()).responsePayload(json(payload))
                .timestamp(LocalDateTime.of(2026, 12, 20, 10, 0, 2)).build();
        rows.add(r);
        return r;
    }

    private GatewayAuditLog hold(String corr, AuditEventType type, String outcome, String capabilityType) {
        GatewayAuditLog r = GatewayAuditLog.builder().eventType(type).correlationId(corr).wsTenantName(TENANT)
                .intentMode("ON").capabilityType(capabilityType).protocolMethod("intent/hold")
                .requestPayload(json("{'holdId':'5e1d7a00-0000-4000-8000-00000000beef','outcome':'" + outcome + "'}"))
                .timestamp(LocalDateTime.of(2026, 12, 20, 10, 0, 3)).build();
        rows.add(r);
        return r;
    }

    @Test
    @DisplayName("each decision says why, with its code and who decided, in its door's words")
    void decisionsSayWhy() {
        check("asked", "{'intentTaskValid':true,'intentReasonCode':'READ_ONLY_REQUEST',"
                + "'intentReason':'your request was research-only'}");
        GatewayAuditLog asked = decision("asked", CONSOLE,
                "{'decision':'REQUIRE_APPROVAL','matchedPolicies':['intent-change-in-research']}");
        hold("asked", AuditEventType.INTENT_HOLD_CREATED, "HELD", "TOOL");
        GatewayAuditLog admin = decision("admin", CONSOLE, "{'decision':'DENY','matchedPolicies':['p-finance-7']}");
        GatewayAuditLog none = decision("none", null, "{'decision':'DENY','decisionBasis':'DEFAULT_DENY'}");
        GatewayAuditLog broken = decision("broken", null, "{'decision':'DENY','hasErrors':true}");
        check("passed", "{'intentTaskValid':true,'intentWordsWrongPlace':true}");
        GatewayAuditLog passed = decision("passed", CONSOLE,
                "{'decision':'DENY','matchedPolicies':['intent-words-wrong-place']}");
        GatewayAuditLog elsewhere = decision("elsewhere", "helpdesk-app",
                "{'decision':'DENY','matchedPolicies':['intent-words-wrong-place']}");
        check("elsewhere", "{'intentWordsWrongPlace':true,'intentTaskValid':true}");
        check("loop", "{'intentTaskValid':true,'intentLoop':true,'intentReasonCode':'SAME_CALL_REPEATED',"
                + "'intentReason':'the same call was already tried 5 times'}");
        GatewayAuditLog loop = decision("loop", CONSOLE, "{'decision':'DENY','matchedPolicies':['intent-loop']}");
        GatewayAuditLog allowed = decision("allowed", CONSOLE, "{'decision':'ALLOW','matchedPolicies':['p-allow']}");
        GatewayAuditLog answered = decision("answered", CONSOLE,
                "{'decision':'REQUIRE_APPROVAL','matchedPolicies':['intent-any-send'],'answeredByApproval':true}");

        reasons.fill(rows);

        assertThat(asked.getStepReason()).isEqualTo(Map.of("text", "your request was research-only",
                "code", "READ_ONLY_REQUEST", "kind", "REQUEST"));
        assertThat(admin.getStepReason()).isEqualTo(Map.of("text", "an access rule blocked it",
                "code", "RULE_BLOCKED", "kind", "ACCESS"));
        assertThat(none.getStepReason()).containsEntry("code", "NO_RULE_ALLOWS").containsEntry("kind", "NONE");
        assertThat(broken.getStepReason()).containsEntry("code", "CHECK_FAILED").containsEntry("kind", "CHECK");
        assertThat(passed.getStepReason()).isEqualTo(Map.of("text",
                "your words were passed on by something other than Agent console", "code", "WORDS_PASSED_ON",
                "kind", "REQUEST"));
        assertThat(elsewhere.getStepReason()).as("another door's own words, its facts read after the decision")
                .containsEntry("text", "your words were passed on by something other than the app");
        assertThat(loop.getStepReason()).as("the step list's words: it stopped the request").isEqualTo(Map.of(
                "text", "the same call was already tried 5 times; your request was stopped",
                "code", "SAME_CALL_REPEATED", "kind", "REQUEST"));
        assertThat(allowed.getStepReason()).as("nothing stopped it").isNull();
        assertThat(answered.getStepReason()).as("answered by the person's approval").isNull();
        // Other records carry no words.
        assertThat(rows).filteredOn(r -> r.getEventType() == AuditEventType.PDP_EVALUATION_REQUESTED)
                .allMatch(r -> r.getStepReason() == null);
    }

    @Test
    @DisplayName("a hold that kept a step from running says why on its own record too, who asked carried over")
    void holdsSayWhy() {
        GatewayAuditLog skill = decision("skill", CONSOLE,
                "{'decision':'REQUIRE_APPROVAL','matchedPolicies':['p-ask-7']}");
        GatewayAuditLog refused = hold("skill", AuditEventType.INTENT_HOLD_REFUSED, "NOT_HOLDABLE", "SKILL");
        GatewayAuditLog budget = decision("budget", CONSOLE,
                "{'decision':'REQUIRE_APPROVAL','matchedPolicies':['intent-call-budget']}");
        GatewayAuditLog asked = hold("budget", AuditEventType.INTENT_HOLD_REFUSED, "BUDGET_ASKED", "SKILL");
        GatewayAuditLog same = decision("same", CONSOLE, "{'decision':'ALLOW','matchedPolicies':['p-allow']}");
        GatewayAuditLog reused = hold("same", AuditEventType.INTENT_HOLD_REUSED, "SAME", "TOOL");
        GatewayAuditLog unknown = hold("lone", AuditEventType.INTENT_HOLD_REFUSED, "DECLINED", "TOOL");

        reasons.fill(rows);

        assertThat(skill.getStepReason()).containsEntry("code", "NOT_HOLDABLE").containsEntry("kind", "ACCESS");
        assertThat(refused.getStepReason()).isEqualTo(skill.getStepReason());
        assertThat(budget.getStepReason()).isEqualTo(Map.of("text", "this request needed your OK for more lookups",
                "code", "MORE_CALLS_ASKED", "kind", "REQUEST"));
        assertThat(asked.getStepReason()).isEqualTo(budget.getStepReason());
        assertThat(same.getStepReason()).containsEntry("code", "SAME_ACTION_WAITING").containsEntry("kind", null);
        assertThat(reused.getStepReason()).as("a hold that kept the step waiting says nothing of its own").isNull();
        assertThat(unknown.getStepReason()).as("no decision in the trace: the default door's words, nobody named")
                .containsEntry("code", "DECLINED_EARLIER").containsEntry("kind", null);
    }

    @Test
    @DisplayName("never fails the read: odd records, no records, and words that can't be read")
    void neverThrows() {
        rows.add(GatewayAuditLog.builder().eventType(AuditEventType.PDP_DECISION_RENDERED).build());
        rows.add(GatewayAuditLog.builder().eventType(AuditEventType.PDP_DECISION_RENDERED).correlationId("x")
                .responsePayload(json("'not an object'")).build());
        rows.add(GatewayAuditLog.builder().eventType(AuditEventType.INTENT_HOLD_REFUSED).correlationId("y").build());
        GatewayAuditLog d = decision("z", CONSOLE, "{'decision':'DENY','matchedPolicies':['p-finance-7']}");
        assertThatCode(() -> reasons.fill(rows)).doesNotThrowAnyException();
        assertThatCode(() -> reasons.fill(null)).doesNotThrowAnyException();
        assertThatCode(() -> reasons.fill(List.of())).doesNotThrowAnyException();
        assertThat(d.getStepReason()).containsEntry("code", "RULE_BLOCKED");

        AuditStepReasons failing = new AuditStepReasons(new WordingRenderer((tenant, door) -> {
            throw new IllegalStateException("connection refused");
        }));
        GatewayAuditLog e = GatewayAuditLog.builder().eventType(AuditEventType.PDP_DECISION_RENDERED)
                .correlationId("w").intentDoor(CONSOLE).responsePayload(json("{'decision':'DENY'}")).build();
        assertThatCode(() -> failing.fill(new ArrayList<>(List.of(e)))).doesNotThrowAnyException();
        assertThat(e.getStepReason()).as("the neutral words").containsEntry("code", "NO_RULE_ALLOWS");
    }

    private GatewayAuditLog taskCreated(String corr, String door, String payload) {
        GatewayAuditLog r = GatewayAuditLog.builder().eventType(AuditEventType.INTENT_TASK_CREATED)
                .correlationId(corr).wsTenantName(TENANT).intentDoor(door).requestPayload(json(payload))
                .timestamp(LocalDateTime.of(2026, 12, 20, 10, 0, 0)).build();
        rows.add(r);
        return r;
    }

    @Test
    @DisplayName("a request's record carries its line, in the words of the door it came through (build order step 54); "
            + "a summary kept before then gets none, and the screens word it as before")
    void requestLines() {
        GatewayAuditLog own = taskCreated("t1", CONSOLE, "{'taskId':'x','kind':'change','named':['MSFT'],"
                + "'direction':'BUY','quantity':'10','allowance':30}");
        GatewayAuditLog viaDecision = taskCreated("t2", null, "{'kind':'read','named':['AAPL'],'open':true,"
                + "'openLimit':3}");
        decision("t2", CONSOLE, "{'decision':'ALLOW','matchedPolicies':['p-allow']}");
        GatewayAuditLog elsewhere = taskCreated("t3", "helpdesk-app", "{'kind':'read','named':['AAPL']}");
        GatewayAuditLog old = taskCreated("t4", CONSOLE, "{'kind':'order','companies':['MSFT'],'side':'BUY'}");
        GatewayAuditLog odd = taskCreated("t5", CONSOLE, "[1,2]");

        reasons.fill(rows);

        assertThat(own.getRequestLine()).isEqualTo("An order: buy 10 MSFT");
        assertThat(viaDecision.getRequestLine()).isEqualTo("Open research on AAPL, plus up to 3 other companies you add");
        assertThat(elsewhere.getRequestLine()).isEqualTo("Information on AAPL");
        assertThat(old.getRequestLine()).isNull();
        assertThat(odd.getRequestLine()).isNull();
    }
}
