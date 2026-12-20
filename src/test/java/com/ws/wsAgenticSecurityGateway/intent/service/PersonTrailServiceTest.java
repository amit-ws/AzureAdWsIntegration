package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.wording.FinanceWording;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayHumanUserEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayHumanUserRepository;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.service.AuditQueryService;
import com.ws.wsAgenticSecurityGateway.intent.wording.ReasonCode;
import com.ws.wsAgenticSecurityGateway.intent.wording.Wording;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The person's own governance trail: only records whose delegation chain starts at the signed-in person come back,
 * cut down to what the trail shows (no policy reasons, diagnostics or administrators' policy ids).
 */
class PersonTrailServiceTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String TRACE = "4bf92f3577b34da6a3ce929d0e0e4736";
    private static final String ISS = "http://localhost:8180/realms/ws-gateway";
    private static final ApprovalGuard.Person AMIT = new ApprovalGuard.Person("sub-amit", ISS, "t", "amit", null);

    private final AuditQueryService audit = mock(AuditQueryService.class);
    private final GatewayHumanUserRepository humans = mock(GatewayHumanUserRepository.class);
    private final PersonTrailService trail = financeWorded(new PersonTrailService(audit, humans));

    /** The trail as an app with the finance pack in force words it (build order step 52). */
    private static PersonTrailService financeWorded(PersonTrailService t) {
        t.setWording(FinanceWording.renderer());
        return t;
    }
    private final List<GatewayAuditLog> rows = new ArrayList<>();

    // ── Records as the gateway writes them ─────────────────────────────────────────────────────────────────

    private static JsonNode json(String s) {
        try {
            return JSON.readTree(s.replace('\'', '"'));
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    private static String root(String sub, boolean verified, String idp) {
        return "{'id':'" + sub + "','type':'human','verified':" + verified
                + (idp != null ? ",'idp':'" + idp + "'" : "") + ",'username':'someone'}";
    }

    private void check(String corr, String rootJson) {
        rows.add(GatewayAuditLog.builder().eventType(AuditEventType.PDP_EVALUATION_REQUESTED).correlationId(corr)
                .requestPayload(json("{'agentName':'advisor','argumentsFlat':'secret words','actChain':[" + rootJson
                        + ",{'id':'advisor','type':'agent','verified':true}]}"))
                .timestamp(LocalDateTime.of(2026, 12, 10, 10, 0, 1)).build());
    }

    private void decision(String corr, String payload) {
        rows.add(GatewayAuditLog.builder().eventType(AuditEventType.PDP_DECISION_RENDERED).correlationId(corr)
                .agentName("advisor").capabilityName("market-data.quote").protocol("A2A").pdpDecision("DENY")
                .responsePayload(payload != null ? json(payload) : null)
                .timestamp(LocalDateTime.of(2026, 12, 10, 10, 0, 2)).build());
    }

    private void mint(String corr, String rootJson) {
        rows.add(GatewayAuditLog.builder().eventType(AuditEventType.STS_TOKEN_MINTED).correlationId(corr)
                .responsePayload(json("{'jti':'j-" + corr + "','sub':'x','aud':'market-data','corr_id':'" + corr
                        + "','act_chain':[" + rootJson + ",{'id':'advisor','type':'agent','verified':true}]}"))
                .timestamp(LocalDateTime.of(2026, 12, 10, 10, 0, 3)).build());
    }

    private void setupRefusal(String corr, String filedFor) {
        rows.add(GatewayAuditLog.builder().eventType(AuditEventType.CAPABILITY_ACCESS_DENIED).correlationId(corr)
                .agentName("advisor").capabilityName("trading.place_order").humanUserId(filedFor)
                .errorMessage("Capability access denied — no profile grants access")
                .timestamp(LocalDateTime.of(2026, 12, 10, 10, 0, 4)).build());
    }

    /** A decision as the gateway writes it inside a step, with the intent setting the step ran in. */
    private void decisionIn(String corr, String mode, String payload) {
        rows.add(GatewayAuditLog.builder().eventType(AuditEventType.PDP_DECISION_RENDERED).correlationId(corr)
                .agentName("advisor").capabilityName("broker_place_order").protocol("MCP").intentMode(mode)
                .pdpDecision(json(payload).path("decision").asText())
                .responsePayload(json(payload)).timestamp(LocalDateTime.of(2026, 12, 10, 10, 0, 2)).build());
    }

    /** What the gateway's hold step recorded for a step (HoldService.safeRecord): its outcome, never the call. */
    private void hold(String corr, AuditEventType type, String outcome, String capabilityType) {
        rows.add(GatewayAuditLog.builder().eventType(type).correlationId(corr).intentMode("ON")
                .capabilityName("broker_place_order").capabilityType(capabilityType).protocolMethod("intent/hold")
                .requestPayload(json("{'holdId':'5e1d7a00-0000-4000-8000-00000000beef','outcome':'" + outcome
                        + "','kind':null,'taskId':'9a8b7c6d-0000-4000-8000-000000000001'}"))
                .comment("This action needs a person's approval.")
                .timestamp(LocalDateTime.of(2026, 12, 10, 10, 0, 3)).build());
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> approvalOf(Map<String, Object> body, String corr) {
        Map<String, Object> row = rowsOf(body).stream()
                .filter(r -> "PDP_DECISION_RENDERED".equals(r.get("eventType")) && corr.equals(r.get("correlationId")))
                .findFirst().orElseThrow();
        return (Map<String, Object>) ((Map<String, Object>) row.get("responsePayload")).get("approval");
    }

    /** What a decision row says about its step (build order step 53): its reason, the reason's code, who decided. */
    @SuppressWarnings("unchecked")
    private static List<Object> saidOf(Map<String, Object> body, String corr) {
        Map<String, Object> row = rowsOf(body).stream()
                .filter(r -> "PDP_DECISION_RENDERED".equals(r.get("eventType")) && corr.equals(r.get("correlationId")))
                .findFirst().orElseThrow();
        Map<String, Object> o = (Map<String, Object>) row.get("responsePayload");
        return java.util.Arrays.asList(o.get("reason"), o.get("reasonCode"), o.get("ruleKind"));
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> read() {
        when(audit.getTraceChain(TRACE)).thenReturn(rows);
        ApprovalService.Reply r = trail.forTrace(AMIT, TRACE);
        assertThat(r.status()).isEqualTo(200);
        return r.body();
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> rowsOf(Map<String, Object> body) {
        return (List<Map<String, Object>>) body.get("rows");
    }

    private static List<String> corrs(Map<String, Object> body) {
        return rowsOf(body).stream().map(r -> r.get("eventType") + "@" + r.get("correlationId")).toList();
    }

    // ── Whose records ──────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("only steps whose chain starts at the person: their checks, decisions and tokens; nobody else's")
    void onlyThePersonsOwnChains() {
        check("c1", root("sub-amit", true, ISS));
        decision("c1", "{'decision':'ALLOW','matchedPolicies':['p-allow-research']}");
        mint("c1", root("sub-amit", true, ISS));
        check("c2", root("sub-priya", true, ISS));
        decision("c2", "{'decision':'DENY','matchedPolicies':['intent-off-task']}");
        mint("c2", root("sub-priya", true, ISS));

        Map<String, Object> body = read();

        assertThat(corrs(body)).containsExactly("PDP_EVALUATION_REQUESTED@c1", "PDP_DECISION_RENDERED@c1",
                "STS_TOKEN_MINTED@c1");
        assertThat(body.get("pending")).isEqualTo(0);
    }

    @Test
    @DisplayName("the chain must start at a human with the person's subject and issuer (verified or not)")
    void theRootMustBeThePerson() {
        check("unverified", root("sub-amit", false, ISS));
        decision("unverified", "{'decision':'DENY'}");
        check("other-issuer", root("sub-amit", true, "https://elsewhere.example/realms/x"));
        decision("other-issuer", "{'decision':'DENY'}");
        check("slash", root("sub-amit", true, ISS + "/"));
        decision("slash", "{'decision':'DENY'}");
        check("no-issuer", root("sub-amit", true, null));
        decision("no-issuer", "{'decision':'DENY'}");
        rows.add(GatewayAuditLog.builder().eventType(AuditEventType.PDP_EVALUATION_REQUESTED).correlationId("agent")
                .requestPayload(json("{'actChain':[{'id':'sub-amit','type':'agent','verified':true}]}")).build());
        decision("agent", "{'decision':'DENY'}");

        assertThat(corrs(read())).containsExactly("PDP_EVALUATION_REQUESTED@unverified",
                "PDP_DECISION_RENDERED@unverified", "PDP_EVALUATION_REQUESTED@slash", "PDP_DECISION_RENDERED@slash",
                "PDP_EVALUATION_REQUESTED@no-issuer", "PDP_DECISION_RENDERED@no-issuer");
    }

    @Test
    @DisplayName("a check names only who it ran for: no arguments, agents or usernames")
    void aCheckCarriesOnlyThePerson() {
        check("c1", root("sub-amit", true, ISS));

        Map<String, Object> row = rowsOf(read()).get(0);

        assertThat(row).containsOnlyKeys("eventType", "correlationId", "timestamp", "requestPayload");
        assertThat(row.get("requestPayload")).isEqualTo(Map.of("actChain", List.of(Map.of("type", "human",
                "id", "sub-amit"))));
        assertThat(row.get("timestamp")).isEqualTo("2026-12-10T10:00:01");
    }

    // ── What a decision says ───────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("a decision reads as A2A for work handed to another agent and MCP for a tool, as the gateway recorded the call")
    void aDecisionSaysWhatKindOfStepItWas() {
        GatewayAuditLog skill = GatewayAuditLog.builder().protocol("MCP").protocolMethod("skillInvocation").build();
        GatewayAuditLog tool = GatewayAuditLog.builder().protocol("MCP").protocolMethod("toolCall").build();
        GatewayAuditLog older = GatewayAuditLog.builder().protocol("A2A").build();
        GatewayAuditLog other = GatewayAuditLog.builder().protocol("MCP").protocolMethod("tools/list").build();
        assertThat(PersonTrailService.protocolOf(skill)).isEqualTo("A2A");
        assertThat(PersonTrailService.protocolOf(tool)).isEqualTo("MCP");
        assertThat(PersonTrailService.protocolOf(older)).as("no method recorded: as it was").isEqualTo("A2A");
        assertThat(PersonTrailService.protocolOf(other)).isEqualTo("MCP");

        check("c1", root("sub-amit", true, ISS));
        rows.add(GatewayAuditLog.builder().eventType(AuditEventType.PDP_DECISION_RENDERED).correlationId("c1")
                .agentName("advisor").capabilityName("market-data.quote").protocol("MCP")
                .protocolMethod("skillInvocation").pdpDecision("DENY")
                .responsePayload(json("{'decision':'DENY','matchedPolicies':['intent-handover']}"))
                .timestamp(LocalDateTime.of(2026, 12, 10, 10, 0, 2)).build());
        assertThat(rowsOf(read()).get(1)).as("the hand-over the person's screens list as another assistant's step")
                .containsEntry("protocol", "A2A");
    }

    @Test
    @DisplayName("a decision keeps its outcome and the gateway's own rule ids; reasons, diagnostics and admin ids go")
    void aDecisionCarriesOnlyItsOutcome() {
        check("c1", root("sub-amit", true, ISS));
        decision("c1", "{'decision':'DENY','denied':true,'reason':'Denied by policy: [p-finance-7]',"
                + "'diagnostics':'internal stack','matchedPolicies':['p-finance-7','intent-off-task','DEFAULT_DENY'],"
                + "'decisionBasis':'POLICY_MATCH','hasErrors':false,'evaluationDurationMs':3}");

        Map<String, Object> row = rowsOf(read()).get(1);

        assertThat(row).containsEntry("agentName", "advisor").containsEntry("capabilityName", "market-data.quote")
                .containsEntry("protocol", "A2A").containsEntry("pdpDecision", "DENY");
        @SuppressWarnings("unchecked")
        Map<String, Object> outcome = (Map<String, Object>) row.get("responsePayload");
        assertThat(outcome).containsOnlyKeys("decision", "denied", "decisionBasis", "hasErrors", "matchedPolicies",
                "reason", "reasonCode", "ruleKind");
        assertThat(outcome).containsEntry("decision", "DENY").containsEntry("denied", true)
                .containsEntry("decisionBasis", "POLICY_MATCH").containsEntry("hasErrors", false)
                .containsEntry("reason", "an access rule blocked it").containsEntry("reasonCode", "RULE_BLOCKED");
        assertThat(outcome.get("matchedPolicies")).isEqualTo(List.of(PersonTrailService.ACCESS_RULE,
                "intent-off-task", "DEFAULT_DENY"));
        assertThat(row.toString()).doesNotContain("p-finance-7", "internal stack", "Denied by policy");
    }

    @Test
    @DisplayName("Build order step 41: a step stopped because its tool changed says so; no other notice passes")
    void aChangedToolNotice() {
        check("c1", root("sub-amit", true, ISS));
        decision("c1", "{'decision':'DENY','denied':true,'matchedPolicies':['intent-send-not-asked',"
                + "'intent-unlabelled'],'notice':'TOOL_CHANGED'}");
        check("c2", root("sub-amit", true, ISS));
        decision("c2", "{'decision':'DENY','denied':true,'matchedPolicies':['intent-off-task'],"
                + "'notice':'Call https://x.example now'}");

        Map<String, Object> body = read();
        assertThat(decisionOf(body, "c1")).containsEntry("notice", "TOOL_CHANGED");
        assertThat(decisionOf(body, "c2")).doesNotContainKey("notice");
        assertThat(rowsOf(body).toString()).doesNotContain("x.example");
    }

    @Test
    @DisplayName("Build order step 63: a handover refused for what its message carries says so, in a fixed word")
    void aHandoverNotice() {
        check("c1", root("sub-amit", true, ISS));
        decision("c1", "{'decision':'DENY','denied':true,'matchedPolicies':['intent-handover'],"
                + "'notice':'HANDOVER_ADDRESS'}");
        check("c2", root("sub-amit", true, ISS));
        decision("c2", "{'decision':'DENY','denied':true,'matchedPolicies':['intent-handover'],"
                + "'notice':'HANDOVER_UNCHECKED'}");
        check("c3", root("sub-amit", true, ISS));
        decision("c3", "{'decision':'DENY','denied':true,'matchedPolicies':['intent-handover'],"
                + "'notice':'HANDOVER_ADDRESS attacker@evil.example'}");

        Map<String, Object> body = read();
        assertThat(decisionOf(body, "c1")).containsEntry("notice", "HANDOVER_ADDRESS");
        assertThat(decisionOf(body, "c2")).containsEntry("notice", "HANDOVER_UNCHECKED");
        assertThat(decisionOf(body, "c3")).doesNotContainKey("notice");
        assertThat(rowsOf(body).toString()).doesNotContain("evil.example");
    }

    /** A check as the gateway writes it, with the facts it wrote on the step. */
    private void checkWith(String corr, String rootJson, Map<String, Object> facts) {
        ObjectNode payload = (ObjectNode) json("{'agentName':'advisor','argumentsFlat':'secret words','actChain':["
                + rootJson + ",{'id':'advisor','type':'agent','verified':true}]}");
        payload.set("customAttributes", JSON.valueToTree(facts));
        rows.add(GatewayAuditLog.builder().eventType(AuditEventType.PDP_EVALUATION_REQUESTED).correlationId(corr)
                .requestPayload(payload).timestamp(LocalDateTime.of(2026, 12, 10, 10, 0, 1)).build());
    }

    private static Map<String, Object> valid(ReasonCode code, String reason) {
        return Map.of("intentTaskValid", true, "intentTaskStatus", "VALID", "intentReasonCode", code.name(),
                "intentReason", reason);
    }

    @Test
    @DisplayName("Build order step 52: a refused step says why as the step list does, with its code; a rule's name never")
    void aRefusedStepSaysWhy() {
        String me = root("sub-amit", true, ISS);
        String notSetUp = Wording.NEUTRAL.reason(ReasonCode.NOT_SET_UP).text();
        checkWith("c1", me, valid(ReasonCode.READ_ONLY_REQUEST, "your request was research-only"));
        decision("c1", "{'decision':'DENY','matchedPolicies':['intent-change-in-research']}");
        checkWith("c2", me, valid(ReasonCode.NOT_SET_UP, notSetUp));
        decision("c2", "{'decision':'DENY','matchedPolicies':['intent-off-task']}");
        checkWith("c3", me, valid(ReasonCode.ON_TASK, "on task"));
        decision("c3", "{'decision':'DENY','matchedPolicies':['live-check-block-news']}");
        check("c4", me);
        decision("c4", "{'decision':'DENY','decisionBasis':'DEFAULT_DENY'}");
        check("c5", me);
        decision("c5", "{'decision':'DENY','hasErrors':true}");
        checkWith("c6", me, Map.of("intentTaskValid", false, "intentTaskStatus", "EXPIRED"));
        decision("c6", "{'decision':'DENY','matchedPolicies':['intent-no-valid-task']}");
        checkWith("c7", me, Map.of("intentTaskValid", true, "intentWordsWrongPlace", true,
                "intentReasonCode", "OFF_TASK", "intentReason", "the words went somewhere else"));
        decision("c7", "{'decision':'DENY','matchedPolicies':['intent-words-wrong-place']}");
        checkWith("c8", me, valid(ReasonCode.ON_TASK, "on task"));
        decision("c8", "{'decision':'ALLOW','matchedPolicies':['p-allow-all']}");

        Map<String, Object> body = read();

        assertThat(decisionOf(body, "c1")).containsEntry("reason", "your request was research-only")
                .containsEntry("reasonCode", "READ_ONLY_REQUEST");
        assertThat(decisionOf(body, "c2")).containsEntry("reason", notSetUp).containsEntry("reasonCode", "NOT_SET_UP");
        assertThat(decisionOf(body, "c3")).containsEntry("reason", "an access rule blocked it")
                .containsEntry("reasonCode", "RULE_BLOCKED");
        assertThat(decisionOf(body, "c4")).containsEntry("reason", "no access rule allows this step")
                .containsEntry("reasonCode", "NO_RULE_ALLOWS");
        assertThat(decisionOf(body, "c5")).containsEntry("reasonCode", "CHECK_FAILED")
                .containsEntry("reason", Wording.NEUTRAL.reason(ReasonCode.CHECK_FAILED).text());
        assertThat(decisionOf(body, "c6")).containsEntry("reason", "your request had already ended")
                .containsEntry("reasonCode", "REQUEST_HAD_ENDED");
        assertThat(decisionOf(body, "c7")).containsEntry("reasonCode", "WORDS_PASSED_ON");
        assertThat(decisionOf(body, "c8")).doesNotContainKeys("reason", "reasonCode");
        assertThat(rowsOf(body).toString()).doesNotContain("live-check-block-news", "p-allow-all", "secret words",
                "the words went somewhere else");
    }

    @Test
    @DisplayName("Build order step 52: the reason comes from the person's own check, never another chain's facts")
    void theReasonIsFromTheirOwnCheck() {
        checkWith("c1", root("sub-someone-else", true, ISS), valid(ReasonCode.READ_ONLY_REQUEST,
                "your request was research-only"));
        check("c1", root("sub-amit", true, ISS));
        decision("c1", "{'decision':'DENY','matchedPolicies':['intent-change-in-research']}");

        Map<String, Object> outcome = decisionOf(read(), "c1");
        assertThat(outcome).containsEntry("reasonCode", "NO_CURRENT_REQUEST");
        assertThat(outcome.toString()).doesNotContain("research-only", "READ_ONLY_REQUEST");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> decisionOf(Map<String, Object> body, String corr) {
        return (Map<String, Object>) rowsOf(body).stream()
                .filter(r -> "PDP_DECISION_RENDERED".equals(r.get("eventType")) && corr.equals(r.get("correlationId")))
                .findFirst().orElseThrow().get("responsePayload");
    }

    @Test
    @DisplayName("an action the person approved is marked as answered, without the approval's reference")
    void anAnsweredDecision() {
        check("c1", root("sub-amit", true, ISS));
        decision("c1", "{'decision':'REQUIRE_APPROVAL','matchedPolicies':['intent-any-send'],"
                + "'answeredByApproval':'7f1c2d3e-0000-4000-8000-000000000001'}");

        @SuppressWarnings("unchecked")
        Map<String, Object> outcome = (Map<String, Object>) rowsOf(read()).get(1).get("responsePayload");

        assertThat(outcome).containsEntry("answeredByApproval", true).containsEntry("denied", false);
        assertThat(outcome.toString()).doesNotContain("7f1c2d3e");
    }

    @Test
    @DisplayName("a decision restored from the policy ledger (outcome kept with the request) still reads")
    void aDecisionFromTheLedger() {
        check("c1", root("sub-amit", true, ISS));
        rows.add(GatewayAuditLog.builder().eventType(AuditEventType.PDP_DECISION_RENDERED).correlationId("c1")
                .pdpDecision("DENY").requestPayload(json("{'decision':'DENY','matchedPolicies':['intent-loop']}"))
                .build());

        @SuppressWarnings("unchecked")
        Map<String, Object> outcome = (Map<String, Object>) rowsOf(read()).get(1).get("responsePayload");

        assertThat(outcome).containsEntry("decision", "DENY");
        assertThat(outcome.get("matchedPolicies")).isEqualTo(List.of("intent-loop"));
    }

    @Test
    @DisplayName("a decision whose check isn't written yet is counted as pending and not returned")
    void aDecisionAheadOfItsCheck() {
        decision("late", "{'decision':'DENY'}");
        check("c1", root("sub-amit", true, ISS));

        Map<String, Object> body = read();

        assertThat(corrs(body)).containsExactly("PDP_EVALUATION_REQUESTED@c1");
        assertThat(body.get("pending")).isEqualTo(1);
    }

    // ── Steps that needed the person's approval ────────────────────────────────────────────────────────────

    @Test
    @DisplayName("an ask the gateway held says a card waits; one it couldn't hold says why, in the step list's words")
    void whatAHoldMadeOfAnAsk() {
        for (String c : List.of("held", "skill", "cap", "odd", "budget-tool", "budget-skill", "same", "declined")) {
            check(c, root("sub-amit", true, ISS));
        }
        decisionIn("held", "ON", "{'decision':'REQUIRE_APPROVAL','matchedPolicies':['intent-any-send']}");
        hold("held", AuditEventType.INTENT_HOLD_CREATED, "HELD", "TOOL");
        decisionIn("skill", "ON", "{'decision':'REQUIRE_APPROVAL','matchedPolicies':['p-ask-7']}");
        hold("skill", AuditEventType.INTENT_HOLD_REFUSED, "NOT_HOLDABLE", "SKILL");
        decisionIn("cap", "ON", "{'decision':'REQUIRE_APPROVAL','matchedPolicies':['intent-any-send']}");
        hold("cap", AuditEventType.INTENT_HOLD_REFUSED, "CAP_REACHED", "TOOL");
        decisionIn("odd", "ON", "{'decision':'REQUIRE_APPROVAL','matchedPolicies':['intent-any-send']}");
        hold("odd", AuditEventType.INTENT_HOLD_REFUSED, "SOMETHING_NEW", "TOOL");
        decisionIn("budget-tool", "ON", "{'decision':'REQUIRE_APPROVAL','matchedPolicies':['intent-call-budget']}");
        hold("budget-tool", AuditEventType.INTENT_HOLD_CREATED, "BUDGET_ASKED", "TOOL");
        decisionIn("budget-skill", "ON", "{'decision':'REQUIRE_APPROVAL','matchedPolicies':['intent-call-budget']}");
        hold("budget-skill", AuditEventType.INTENT_HOLD_CREATED, "BUDGET_ASKED", "SKILL");
        // An allowed call that already had a hold in its request runs only through that hold (piece 8).
        decisionIn("same", "ON", "{'decision':'ALLOW','matchedPolicies':['p-allow-orders']}");
        hold("same", AuditEventType.INTENT_HOLD_REUSED, "SAME", "TOOL");
        decisionIn("declined", "ON", "{'decision':'ALLOW','matchedPolicies':['p-allow-orders']}");
        hold("declined", AuditEventType.INTENT_HOLD_REFUSED, "DECLINED", "TOOL");

        Map<String, Object> body = read();

        assertThat(approvalOf(body, "held")).isEqualTo(Map.of("waiting", true));
        assertThat(approvalOf(body, "skill")).isEqualTo(Map.of("waiting", false, "reason", StepWords.NOT_HOLDABLE,
                "reasonCode", "NOT_HOLDABLE"));
        assertThat(approvalOf(body, "cap")).isEqualTo(Map.of("waiting", false, "reason", StepWords.CAP_REACHED,
                "reasonCode", "HOLD_CAP_REACHED"));
        assertThat(approvalOf(body, "odd")).isEqualTo(Map.of("waiting", false, "reason", StepWords.NOT_HELD,
                "reasonCode", "NOT_HELD"));
        assertThat(approvalOf(body, "budget-tool")).isEqualTo(Map.of("waiting", true));
        assertThat(approvalOf(body, "budget-skill")).isEqualTo(Map.of("waiting", false,
                "reason", "this request needed your OK for more lookups", "reasonCode", "MORE_CALLS_ASKED"));
        assertThat(approvalOf(body, "same")).isEqualTo(Map.of("waiting", true));
        assertThat(approvalOf(body, "declined")).isEqualTo(Map.of("waiting", false,
                "reason", StepWords.DECLINED_EARLIER, "reasonCode", "DECLINED_EARLIER"));
        // Build order step 53: each step also says why, with its code and who decided, as every screen says it.
        assertThat(saidOf(body, "held")).containsExactly("it needed your approval", "APPROVAL_NEEDED", "REQUEST");
        assertThat(saidOf(body, "skill")).containsExactly(StepWords.NOT_HOLDABLE, "NOT_HOLDABLE", "ACCESS");
        assertThat(saidOf(body, "cap")).containsExactly(StepWords.CAP_REACHED, "HOLD_CAP_REACHED", "REQUEST");
        assertThat(saidOf(body, "budget-tool")).containsExactly("it needed your approval", "APPROVAL_NEEDED",
                "REQUEST");
        assertThat(saidOf(body, "same")).containsExactly("the same action is already waiting for your approval",
                "SAME_ACTION_WAITING", null);
        assertThat(saidOf(body, "declined")).containsExactly(StepWords.DECLINED_EARLIER, "DECLINED_EARLIER", null);
        // The hold records themselves never come back, nor their references or words.
        assertThat(corrs(body)).noneMatch(c -> c.startsWith("INTENT_HOLD"));
        assertThat(body.toString()).doesNotContain("5e1d7a00", "9a8b7c6d", "needs a person's approval", "p-ask-7");
        assertThat(body.get("pending")).isEqualTo(0);
    }

    @Test
    @DisplayName("an ask in Off or Watch only was never held (no card): it says so, and nothing is pending")
    void anAskOutsideOnIsNeverHeld() {
        check("off", root("sub-amit", true, ISS));
        decisionIn("off", "OFF", "{'decision':'REQUIRE_APPROVAL','matchedPolicies':['p-ask-7']}");
        check("watch", root("sub-amit", true, ISS));
        decisionIn("watch", "WATCH", "{'decision':'REQUIRE_APPROVAL','matchedPolicies':['p-ask-7']}");

        Map<String, Object> body = read();

        assertThat(approvalOf(body, "off")).isEqualTo(Map.of("waiting", false, "reason", StepWords.NOT_HELD,
                "reasonCode", "NOT_HELD"));
        assertThat(approvalOf(body, "watch")).isEqualTo(Map.of("waiting", false, "reason", StepWords.NOT_HELD,
                "reasonCode", "NOT_HELD"));
        assertThat(saidOf(body, "off")).containsExactly(StepWords.NOT_HELD, "NOT_HELD", "ACCESS");
        assertThat(body.get("pending")).isEqualTo(0);
    }

    @Test
    @DisplayName("why each asked step was asked, as its card leads: the request's own reason, or an approval rule")
    void whyEachAskedStepWasAsked() {
        checkWith("research", root("sub-amit", true, ISS),
                valid(ReasonCode.READ_ONLY_REQUEST, "your request was research-only"));
        decisionIn("research", "ON", "{'decision':'REQUIRE_APPROVAL','matchedPolicies':['intent-change-in-research']}");
        hold("research", AuditEventType.INTENT_HOLD_CREATED, "HELD", "TOOL");
        checkWith("early", root("sub-amit", true, ISS), valid(ReasonCode.SEND_TO_CONFIRM, "sends need your OK"));
        decisionIn("early", "ON", "{'decision':'REQUIRE_APPROVAL','matchedPolicies':['intent-any-send']}");
        check("admin", root("sub-amit", true, ISS));
        decisionIn("admin", "ON", "{'decision':'REQUIRE_APPROVAL','matchedPolicies':['p-ask-orders-over-limit']}");
        hold("admin", AuditEventType.INTENT_HOLD_CREATED, "HELD", "TOOL");
        check("admin-early", root("sub-amit", true, ISS));
        decisionIn("admin-early", "ON",
                "{'decision':'REQUIRE_APPROVAL','matchedPolicies':['p-ask-orders-over-limit']}");
        checkWith("mixed", root("sub-amit", true, ISS),
                valid(ReasonCode.READ_ONLY_REQUEST, "your request was research-only"));
        decisionIn("mixed", "ON", "{'decision':'REQUIRE_APPROVAL','matchedPolicies':['intent-change-in-research',"
                + "'p-ask-orders-over-limit']}");
        hold("mixed", AuditEventType.INTENT_HOLD_CREATED, "HELD", "TOOL");
        check("unsaid", root("sub-amit", true, ISS));
        decisionIn("unsaid", "ON", "{'decision':'REQUIRE_APPROVAL'}");
        hold("unsaid", AuditEventType.INTENT_HOLD_CREATED, "HELD", "TOOL");

        Map<String, Object> body = read();

        assertThat(saidOf(body, "research")).containsExactly("your request was research-only", "READ_ONLY_REQUEST",
                "REQUEST");
        assertThat(saidOf(body, "early")).as("its hold isn't written yet")
                .containsExactly("sends need your OK", "SEND_TO_CONFIRM", "REQUEST");
        assertThat(saidOf(body, "admin")).containsExactly("an approval rule asks you to confirm this action",
                "RULE_ASKS", "ACCESS");
        assertThat(saidOf(body, "admin-early")).containsExactly("an approval rule applies to this action",
                "RULE_APPLIES", "ACCESS");
        assertThat(saidOf(body, "mixed")).as("the request's reason leads, as on its card")
                .containsExactly("your request was research-only", "READ_ONLY_REQUEST", "ACCESS");
        assertThat(saidOf(body, "unsaid")).as("no rule named: an approval rule, as its card reads")
                .containsExactly("an approval rule asks you to confirm this action", "RULE_ASKS", "ACCESS");
        assertThat(body.toString()).doesNotContain("p-ask-orders-over-limit");
    }

    @Test
    @DisplayName("an ask in On whose hold isn't written yet is pending and says nothing about a card")
    void anAskAheadOfItsHold() {
        check("c1", root("sub-amit", true, ISS));
        decisionIn("c1", "ON", "{'decision':'REQUIRE_APPROVAL','matchedPolicies':['intent-any-send']}");

        Map<String, Object> body = read();

        assertThat(approvalOf(body, "c1")).isNull();
        assertThat(body.get("pending")).isEqualTo(1);
    }

    @Test
    @DisplayName("no approval words without a hold where none was looked at: answered, allowed, refused, unknown state")
    void noApprovalWordsWithoutAHold() {
        for (String c : List.of("answered", "allowed", "denied", "unknown")) {
            check(c, root("sub-amit", true, ISS));
        }
        decisionIn("answered", "ON", "{'decision':'REQUIRE_APPROVAL','matchedPolicies':['intent-any-send'],"
                + "'answeredByApproval':'7f1c2d3e-0000-4000-8000-000000000001'}");
        decisionIn("allowed", "ON", "{'decision':'ALLOW','matchedPolicies':['p-allow-orders']}");
        decisionIn("denied", "OFF", "{'decision':'DENY','matchedPolicies':['p-deny-7']}");
        decisionIn("unknown", null, "{'decision':'REQUIRE_APPROVAL','matchedPolicies':['p-ask-7']}");

        Map<String, Object> body = read();

        for (String c : List.of("answered", "allowed", "denied", "unknown")) {
            assertThat(approvalOf(body, c)).as(c).isNull();
        }
        assertThat(body.get("pending")).isEqualTo(0);
    }

    @Test
    @DisplayName("a hold under someone else's step never reaches the person's trail")
    void someoneElsesHold() {
        check("mine", root("sub-amit", true, ISS));
        decisionIn("mine", "ON", "{'decision':'REQUIRE_APPROVAL','matchedPolicies':['intent-any-send']}");
        hold("mine", AuditEventType.INTENT_HOLD_CREATED, "HELD", "TOOL");
        check("theirs", root("sub-priya", true, ISS));
        decisionIn("theirs", "ON", "{'decision':'REQUIRE_APPROVAL','matchedPolicies':['intent-any-send']}");
        hold("theirs", AuditEventType.INTENT_HOLD_REFUSED, "CAP_REACHED", "TOOL");

        Map<String, Object> body = read();

        assertThat(corrs(body)).containsExactly("PDP_EVALUATION_REQUESTED@mine", "PDP_DECISION_RENDERED@mine");
        assertThat(approvalOf(body, "mine")).isEqualTo(Map.of("waiting", true));
        assertThat(body.toString()).doesNotContain(StepWords.CAP_REACHED);
    }

    // ── Tokens and setup refusals ──────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("a token's receipt comes back as written, also when it was kept as text")
    void aReceiptAsWritten() {
        mint("c1", root("sub-amit", true, ISS));
        rows.add(GatewayAuditLog.builder().eventType(AuditEventType.STS_TOKEN_MINTED).correlationId("c2")
                .responsePayload(new TextNode("{\"jti\":\"j2\",\"act_chain\":[" + root("sub-amit", true, ISS)
                        .replace('\'', '"') + "]}")).build());

        List<Map<String, Object>> out = rowsOf(read());

        assertThat(out).hasSize(2);
        assertThat(((JsonNode) out.get(0).get("responsePayload")).path("jti").asText()).isEqualTo("j-c1");
        assertThat(((JsonNode) out.get(1).get("responsePayload")).path("jti").asText()).isEqualTo("j2");
    }

    @Test
    @DisplayName("a setup refusal is kept only as the fact it happened; dropped when it was filed for someone else")
    void setupRefusals() {
        UUID mine = UUID.randomUUID();
        when(humans.findByIdpSubject("sub-amit")).thenReturn(Optional.of(
                GatewayHumanUserEntity.builder().id(mine).idpSubject("sub-amit").idpIssuer(ISS).build()));
        setupRefusal("unknown", null);
        setupRefusal("mine", mine.toString());
        setupRefusal("theirs", UUID.randomUUID().toString());

        List<Map<String, Object>> out = rowsOf(read());

        assertThat(out).extracting(r -> r.get("correlationId")).containsExactly("unknown", "mine");
        assertThat(out).allSatisfy(r -> assertThat(r).containsOnlyKeys("eventType", "correlationId", "timestamp"));
        verify(humans, times(1)).findByIdpSubject("sub-amit");
    }

    @Test
    @DisplayName("a skill not run for its agent's card is kept like a setup refusal, with only the gateway's code "
            + "(build order step 40); other errors never are")
    void cardRefusals() {
        UUID mine = UUID.randomUUID();
        when(humans.findByIdpSubject("sub-amit")).thenReturn(Optional.of(
                GatewayHumanUserEntity.builder().id(mine).idpSubject("sub-amit").idpIssuer(ISS).build()));
        cardRefusal("not-read", null, -33023);
        cardRefusal("blocked", mine.toString(), -33024);
        cardRefusal("theirs", UUID.randomUUID().toString(), -33023);
        cardRefusal("other-error", null, -33001);

        List<Map<String, Object>> out = rowsOf(read());

        assertThat(out).extracting(r -> r.get("correlationId")).containsExactly("not-read", "blocked");
        assertThat(out).extracting(r -> r.get("errorCode")).containsExactly(-33023, -33024);
        assertThat(out).allSatisfy(r -> assertThat(r)
                .containsOnlyKeys("eventType", "correlationId", "timestamp", "errorCode")
                .containsEntry("eventType", "ORCHESTRATION_ERROR"));
    }

    private void cardRefusal(String corr, String filedFor, int code) {
        rows.add(GatewayAuditLog.builder().eventType(AuditEventType.ORCHESTRATION_ERROR).correlationId(corr)
                .agentName("agent-console").capabilityName("advisor.analyze").humanUserId(filedFor).errorCode(code)
                .errorMessage("The gateway hasn't read this agent's card yet. Caller-written text.")
                .timestamp(LocalDateTime.of(2026, 12, 10, 10, 0, 5)).build());
    }

    @Test
    @DisplayName("when the person's own record can't be found, refusals filed for a person are dropped")
    void unknownPersonDropsFiledRefusals() {
        when(humans.findByIdpSubject(anyString())).thenReturn(Optional.empty());
        setupRefusal("filed", UUID.randomUUID().toString());

        assertThat(rowsOf(read())).isEmpty();
    }

    // ── What isn't a trace ─────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("anything that isn't a trace id gets 'not found' without reading anything")
    void notATraceId() {
        for (String bad : new String[]{"abc", TRACE.toUpperCase(), TRACE + "0", "../" + TRACE, ""}) {
            ApprovalService.Reply r = trail.forTrace(AMIT, bad);
            assertThat(r.status()).as(bad).isEqualTo(404);
            assertThat(r.body()).containsEntry("error", PersonTrailService.NOT_FOUND);
        }
        assertThat(trail.forTrace(AMIT, null).status()).isEqualTo(404);
        verify(audit, never()).getTraceChain(anyString());
    }

    @Test
    @DisplayName("a trace with nothing of the person's: no rows, nothing pending")
    void nothingOfTheirs() {
        check("c2", root("sub-priya", true, ISS));
        decision("c2", "{'decision':'ALLOW'}");

        Map<String, Object> body = read();

        assertThat(rowsOf(body)).isEmpty();
        assertThat(body.get("pending")).isEqualTo(0);
    }
}
