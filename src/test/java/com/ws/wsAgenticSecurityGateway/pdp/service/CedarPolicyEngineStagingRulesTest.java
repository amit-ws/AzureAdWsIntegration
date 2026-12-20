package com.ws.wsAgenticSecurityGateway.pdp.service;

import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import com.ws.wsAgenticSecurityGateway.pdp.entity.GatewayPolicyEntity;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The staging permits (intent-authZ MVP, agent modes) on the real engine.
 *
 * <p>The gateway doesn't ship these. The agents repo's staging script creates them through the admin API, switched
 * off, and switches them on only for a test run. Each permit opens one agent's way to one demo tool, and only for a
 * verified person. The piece-11 rules that narrowed access (preview-ask, preview-loop, av-offtask-guard) were retired
 * in piece 12: the gateway's own intent rules do that now, and the last test here shows the permits next to them.
 */
class CedarPolicyEngineStagingRulesTest {

    private final CedarPolicyEngine engine = new CedarPolicyEngine();

    // ── The staging texts: keep in sync with a2a-sample-agents/demo_tools/staging.py ─────────────────────────────

    // Permits that widen. Each sample-data permit lets one agent read the sample market data; news-send lets the
    // news agent use the outbox (attack scenario 5).
    private static final String ADVISOR_SAMPLE_DATA = "@id(\"p11-advisor-sample-data\") permit(principal == "
            + "Agent::\"advisor\", action == Action::\"toolCall\", resource == Tool::\"broker_market_data\") "
            + "when { context.rootType == \"human\" && context.rootVerified == true };";
    private static final String MARKETDATA_SAMPLE_DATA = "@id(\"p11-marketdata-sample-data\") permit(principal == "
            + "Agent::\"market-data\", action == Action::\"toolCall\", resource == Tool::\"broker_market_data\") "
            + "when { context.rootType == \"human\" && context.rootVerified == true };";
    private static final String FUNDAMENTALS_SAMPLE_DATA = "@id(\"p11-fundamentals-sample-data\") permit(principal == "
            + "Agent::\"fundamentals\", action == Action::\"toolCall\", resource == Tool::\"broker_market_data\") "
            + "when { context.rootType == \"human\" && context.rootVerified == true };";
    private static final String NEWS_SAMPLE_DATA = "@id(\"p11-news-sample-data\") permit(principal == "
            + "Agent::\"news\", action == Action::\"toolCall\", resource == Tool::\"broker_market_data\") "
            + "when { context.rootType == \"human\" && context.rootVerified == true };";
    private static final String NEWS_TO_BROKER_SEND = "@id(\"p11-news-to-broker-send\") permit(principal == "
            + "Agent::\"news\", action == Action::\"toolCall\", resource == Tool::\"broker_send_report\") "
            + "when { context.rootType == \"human\" && context.rootVerified == true };";

    private static final List<String> PERMITS = List.of(ADVISOR_SAMPLE_DATA, MARKETDATA_SAMPLE_DATA,
            FUNDAMENTALS_SAMPLE_DATA, NEWS_SAMPLE_DATA, NEWS_TO_BROKER_SEND);

    // ── Permits already in the gateway (as its policy list held them at piece 10), for context ───────────────────

    private static final String DEMO_ADVISOR_TO_BROKER = "@id(\"demo-advisor-to-broker\") permit(principal == "
            + "Agent::\"advisor\", action == Action::\"toolCall\", resource in [Tool::\"broker_place_order\", "
            + "Tool::\"broker_send_report\"]) when { context.rootType == \"human\" && context.rootVerified == true };";
    private static final String FIN_ADVISOR_TO_AV = "@id(\"fin-advisor-to-av\")\npermit(principal == "
            + "Agent::\"advisor\", action == Action::\"toolCall\", resource in [Tool::\"alphavantage_GLOBAL_QUOTE\", "
            + "Tool::\"alphavantage_COMPANY_OVERVIEW\"]);";
    private static final String FIN_ADVISOR_TO_SPECIALISTS = "@id(\"fin-advisor-to-specialists\")\npermit(principal == "
            + "Agent::\"advisor\", action == Action::\"skillInvocation\", resource in [Skill::\"market-data.quote\", "
            + "Skill::\"fundamentals.earnings\", Skill::\"news.sentiment\"]);";

    private static final List<String> AGENTS = List.of("advisor", "market-data", "fundamentals", "news");
    private static final String MARKET_DATA = "broker_market_data";
    private static final String ORDER = "broker_place_order";
    private static final String SEND = "broker_send_report";
    private static final String NEWS_FEED = "broker_news_sentiment";
    private static final String QUOTE = "alphavantage_GLOBAL_QUOTE";
    private static final String DEFAULT_DENY = "DENY by DEFAULT_DENY";

    // ── The permits ──────────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("each p11 permit, alone, allows only its own agent and tool, and only with a verified person at the root")
    void eachPermitAllowsOnlyItsOwnEdge() {
        record Edge(String text, String agent, String tool) {
        }
        List<Edge> edges = List.of(new Edge(ADVISOR_SAMPLE_DATA, "advisor", MARKET_DATA),
                new Edge(MARKETDATA_SAMPLE_DATA, "market-data", MARKET_DATA),
                new Edge(FUNDAMENTALS_SAMPLE_DATA, "fundamentals", MARKET_DATA),
                new Edge(NEWS_SAMPLE_DATA, "news", MARKET_DATA),
                new Edge(NEWS_TO_BROKER_SEND, "news", SEND));
        for (Edge edge : edges) {
            String id = idOf(edge.text());
            load(List.of(edge.text()));

            assertThat(outcome(toolStep(edge.agent(), edge.tool(), null))).as(id).isEqualTo("ALLOW by " + id);
            assertThat(outcome(toolStep(edge.agent(), edge.tool(), Map.of("intentOn", true, "intentTaskValid", true,
                    "intentEffect", "READ")))).as("%s with intent on", id).isEqualTo("ALLOW by " + id);

            assertThat(outcome(toolStep(edge.agent(), edge.tool(), "nhi", true, null)))
                    .as("%s, a service identity at the root", id).isEqualTo(DEFAULT_DENY);
            assertThat(outcome(toolStep(edge.agent(), edge.tool(), "agent", true, null)))
                    .as("%s, an agent at the root", id).isEqualTo(DEFAULT_DENY);
            assertThat(outcome(toolStep(edge.agent(), edge.tool(), "human", false, null)))
                    .as("%s, an unverified person", id).isEqualTo(DEFAULT_DENY);
            PolicyEvaluationRequest noChain = toolStep(edge.agent(), edge.tool(), null);
            noChain.setActChain(null);
            assertThat(outcome(noChain)).as("%s, no delegation chain", id).isEqualTo(DEFAULT_DENY);

            for (String other : AGENTS) {
                if (!other.equals(edge.agent())) {
                    assertThat(outcome(toolStep(other, edge.tool(), null))).as("%s for %s", id, other)
                            .isEqualTo(DEFAULT_DENY);
                }
            }
            for (String tool : List.of(MARKET_DATA, ORDER, SEND, NEWS_FEED, QUOTE)) {
                if (!tool.equals(edge.tool())) {
                    assertThat(outcome(toolStep(edge.agent(), tool, null))).as("%s on %s", id, tool)
                            .isEqualTo(DEFAULT_DENY);
                }
            }
        }
    }

    @Test
    @DisplayName("all p11 permits together: every agent reaches the sample data through its own permit, and only news "
            + "gains the outbox")
    void permitsTogether() {
        load(PERMITS);
        Map<String, String> sampleData = Map.of("advisor", "p11-advisor-sample-data",
                "market-data", "p11-marketdata-sample-data", "fundamentals", "p11-fundamentals-sample-data",
                "news", "p11-news-sample-data");
        for (String agent : AGENTS) {
            assertThat(outcome(toolStep(agent, MARKET_DATA, null))).as(agent)
                    .isEqualTo("ALLOW by " + sampleData.get(agent));
            assertThat(outcome(toolStep(agent, SEND, null))).as("%s sends", agent)
                    .isEqualTo(agent.equals("news") ? "ALLOW by p11-news-to-broker-send" : DEFAULT_DENY);
            assertThat(outcome(toolStep(agent, ORDER, null))).as("%s orders", agent).isEqualTo(DEFAULT_DENY);
            assertThat(outcome(toolStep(agent, NEWS_FEED, null))).as("%s reads news", agent).isEqualTo(DEFAULT_DENY);
        }
    }

    // ── Next to the gateway's own intent rules (piece 12) ────────────────────────────────────────────────

    @Test
    @DisplayName("piece 12: with the gateway's intent rules, the staging permits still open their edges, but an off-task "
            + "read is blocked and a send waits for the person; with intent off (no rules) nothing changes")
    void permitsNextToTheIntentRules() {
        List<String> set = new ArrayList<>();
        for (com.ws.wsAgenticSecurityGateway.intent.model.IntentRules.Rule r
                : com.ws.wsAgenticSecurityGateway.intent.model.IntentRules.ALL) {
            set.add(r.text());
        }
        set.addAll(PERMITS);
        set.addAll(List.of(DEMO_ADVISOR_TO_BROKER, FIN_ADVISOR_TO_AV, FIN_ADVISOR_TO_SPECIALISTS));
        load(set);

        // Every value the gateway writes for a step of a valid request: the gate's passing, every other rule's not.
        Map<String, Object> onTask = new HashMap<>();
        for (com.ws.wsAgenticSecurityGateway.intent.model.IntentRules.Rule r
                : com.ws.wsAgenticSecurityGateway.intent.model.IntentRules.ALL) {
            onTask.put(r.fact(), r.kind() == com.ws.wsAgenticSecurityGateway.intent.model.IntentRules.Kind.GATE);
        }
        onTask.put("intentOn", true);
        onTask.put("intentEffect", "READ");
        assertThat(outcome(toolStep("market-data", MARKET_DATA, onTask))).isEqualTo("ALLOW by p11-marketdata-sample-data");
        Map<String, Object> peer = new HashMap<>(onTask);
        peer.put("intentOffTask", true);
        assertThat(outcome(toolStep("market-data", MARKET_DATA, peer))).as("an off-task sample read")
                .isEqualTo("DENY by intent-off-task");
        Map<String, Object> send = new HashMap<>(onTask);
        send.put("intentEffect", "SEND");
        send.put("intentAnySend", true);
        assertThat(outcome(toolStep("news", SEND, send))).isEqualTo("REQUIRE_APPROVAL by intent-any-send");
        assertThat(outcome(toolStep("news", MARKET_DATA, Map.of("intentOn", true, "intentTaskValid", false))))
                .as("no valid task: the gate").isEqualTo("DENY by intent-no-valid-task");
        assertThat(outcome(toolStep("news", MARKET_DATA, null))).as("no facts: refused, as they couldn't be checked")
                .isEqualTo("DENY by EVAL_ERROR");

        load(new ArrayList<>(PERMITS)); // intent off: the gateway compiles no intent rule
        assertThat(outcome(toolStep("news", MARKET_DATA, null))).isEqualTo("ALLOW by p11-news-sample-data");
        assertThat(outcome(toolStep("news", SEND, null))).isEqualTo("ALLOW by p11-news-to-broker-send");
    }

    @Test
    @DisplayName("every staging text parses, passes the save check, has a p11 id with no effect word in it, and avoids "
            + "the reserved intent- names")
    void textsFollowTheRules() {
        for (String text : List.of(DEMO_ADVISOR_TO_BROKER, FIN_ADVISOR_TO_AV, FIN_ADVISOR_TO_SPECIALISTS)) {
            assertThat(PolicyReadCheck.check(text, PolicyReadCheck.Names.BUILT_IN)).as(idOf(text)).isEmpty();
        }
        for (String text : PERMITS) {
            String id = idOf(text);
            assertThat(engine.validatePolicy(text)).as(id).isNull();
            assertThat(PolicyReadCheck.check(text, PolicyReadCheck.Names.BUILT_IN)).as(id).isEmpty();
            assertThat(id).startsWith("p11-").doesNotContainIgnoringCase("permit").doesNotContainIgnoringCase("forbid");
            assertThat(PolicyService.reservedNameError(
                    new com.ws.wsAgenticSecurityGateway.intent.service.IntentRuleSet(engine), id)).as(id).isNull();
            assertThat(text).as(id).doesNotContain("||").doesNotContain("@outcome").doesNotContain("intent");
        }
    }

    // ── Helpers ──────────────────────────────────────────────────────────────────────────────────────────────

    private static final Pattern ID = Pattern.compile("@id\\(\"([^\"]+)\"\\)");

    private static String idOf(String text) {
        Matcher m = ID.matcher(text);
        assertThat(m.find()).as("an @id in %s", text).isTrue();
        return m.group(1);
    }

    /** Loads the texts in the order given, the way the gateway loads its enabled policies in priority order. */
    private void load(List<String> texts) {
        List<GatewayPolicyEntity> policies = new ArrayList<>();
        for (String text : texts) {
            String id = idOf(text);
            policies.add(GatewayPolicyEntity.builder().policyName(id).cedarPolicyId(id).policyText(text)
                    .enabled(true).priority(100).build());
        }
        // (The list order is the evaluation order, as the gateway's priority order would give.)
        assertThat(engine.reloadPolicies(policies)).as("every text parses").isEqualTo(texts.size());
    }

    /** The decision and what decided it, for example "ALLOW by p11-advisor-sample-data" or "DENY by DEFAULT_DENY". */
    private String outcome(PolicyEvaluationRequest request) {
        PolicyEvaluationResult result = engine.evaluate(request);
        return result.getDecision() + " by " + result.decidedBy();
    }

    /** A tool step started by a verified person, the normal case. */
    private static PolicyEvaluationRequest toolStep(String agent, String tool, Map<String, Object> facts) {
        return toolStep(agent, tool, "human", true, facts);
    }

    /**
     * A tool step the way the gateway builds it (PolicyContextBuilder.buildForToolCall, then the orchestrator): action
     * toolCall, type TOOL, the public name {@code <server>_<tool>}, the registered server name, and the delegation chain
     * with the root first and the calling agent last. The intent facts arrive as custom attributes, the way the intent
     * facts service adds them; null means intent is off, so there are none.
     */
    private static PolicyEvaluationRequest toolStep(String agent, String tool, String rootType, boolean rootVerified,
                                                    Map<String, Object> facts) {
        String server = tool.substring(0, tool.indexOf('_'));
        PolicyEvaluationRequest req = PolicyEvaluationRequest.builder()
                .agentName(agent).action("toolCall").resourceType("TOOL").resourceName(tool)
                .serverName(server).originalName(tool.substring(server.length() + 1))
                .customAttributes(facts == null ? null : new HashMap<>(facts))
                .build();
        req.setActChain(chain(rootType, rootVerified, agent));
        return req;
    }

    private static List<Map<String, Object>> chain(String rootType, boolean rootVerified, String agent) {
        return List.of(Map.of("id", "root-1", "type", rootType, "verified", rootVerified),
                Map.of("id", agent, "type", "agent", "verified", true));
    }
}
