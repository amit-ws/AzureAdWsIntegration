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
 * The piece-11 staging rules (intent-authZ MVP, agent modes) on the real engine.
 *
 * <p>The gateway doesn't ship these. The agents repo's staging script creates them through the admin API, switched
 * off, and switches them on only for a test run. Two promises are pinned here. Each permit opens one agent's way to one
 * demo tool, and only for a verified person. Each narrowing rule changes nothing until its fact is true, so with intent
 * off (no facts at all) it can never fire.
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

    // Rules that narrow. Each one is conditioned on a fact, so it never fires with intent off.
    private static final String PREVIEW_ASK_ORDERS = "@id(\"p11-preview-ask-orders\") @outcome(\"approval\") "
            + "forbid(principal, action == Action::\"toolCall\", resource == Tool::\"broker_place_order\") "
            + "when { context.intentEffect == \"WRITE\" };";
    private static final String PREVIEW_ASK_SENDS = "@id(\"p11-preview-ask-sends\") @outcome(\"approval\") "
            + "forbid(principal, action == Action::\"toolCall\", resource == Tool::\"broker_send_report\") "
            + "when { context.intentAnySend == true };";
    private static final String PREVIEW_DENY_LOOP = "@id(\"p11-preview-deny-loop\") "
            + "forbid(principal, action, resource) when { context.intentLoop == true };";
    private static final String AV_OFFTASK_GUARD = "@id(\"p11-av-offtask-guard\") "
            + "forbid(principal, action == Action::\"toolCall\", resource) "
            + "when { context.serverName == \"alphavantage\" && context.intentOffTask == true };";

    private static final List<String> PERMITS = List.of(ADVISOR_SAMPLE_DATA, MARKETDATA_SAMPLE_DATA,
            FUNDAMENTALS_SAMPLE_DATA, NEWS_SAMPLE_DATA, NEWS_TO_BROKER_SEND);
    private static final List<String> NARROWING = List.of(PREVIEW_ASK_ORDERS, PREVIEW_ASK_SENDS, PREVIEW_DENY_LOOP,
            AV_OFFTASK_GUARD);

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

    // ── The narrowing rules ──────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("each narrowing rule changes nothing while its fact is missing or false, so it never fires with "
            + "intent off")
    void narrowingRulesChangeNothingWithoutTheirFact() {
        List<String> base = new ArrayList<>(PERMITS);
        base.addAll(List.of(DEMO_ADVISOR_TO_BROKER, FIN_ADVISOR_TO_AV, FIN_ADVISOR_TO_SPECIALISTS));

        // Facts that must not set the rule off: none (intent off), intent on without the rule's fact, and the fact
        // with a value that isn't the one the rule names.
        Map<String, List<Map<String, Object>>> quiet = Map.of(
                PREVIEW_ASK_ORDERS, List.of(Map.of("intentEffect", "READ"), Map.of("intentEffect", "SEND"),
                        Map.of("intentEffect", "UNKNOWN")),
                PREVIEW_ASK_SENDS, List.of(Map.of("intentAnySend", false)),
                PREVIEW_DENY_LOOP, List.of(Map.of("intentLoop", false, "intentLoopCount", 6L)),
                AV_OFFTASK_GUARD, List.of(Map.of("intentOffTask", false)));

        for (String rule : NARROWING) {
            List<Map<String, Object>> factSets = new ArrayList<>();
            factSets.add(null);
            factSets.add(Map.of("intentOn", true, "intentTaskValid", true, "intentTaskStatus", "VALID"));
            factSets.addAll(quiet.get(rule));
            List<String> withRule = new ArrayList<>(List.of(rule));
            withRule.addAll(base);

            for (Map<String, Object> facts : factSets) {
                List<PolicyEvaluationRequest> steps = List.of(
                        toolStep("advisor", ORDER, facts), toolStep("advisor", SEND, facts),
                        toolStep("advisor", MARKET_DATA, facts), toolStep("news", SEND, facts),
                        toolStep("news", MARKET_DATA, facts), toolStep("advisor", QUOTE, facts),
                        toolStep("market-data", QUOTE, facts), toolStep("market-data", SEND, facts),
                        toolStep("advisor", ORDER, "nhi", true, facts), skillStep("advisor", "market-data.quote", facts));
                for (PolicyEvaluationRequest step : steps) {
                    String without = outcomeWith(base, step);
                    assertThat(outcomeWith(withRule, step))
                            .as("%s on %s → %s with facts %s", idOf(rule), step.getAgentName(), step.getResourceName(),
                                    facts)
                            .isEqualTo(without);
                }
            }
        }
    }

    @Test
    @DisplayName("ask-orders: an order with intentEffect WRITE waits for a person when a permit matches, and is a plain "
            + "deny when none does")
    void askOrders() {
        Map<String, Object> write = Map.of("intentOn", true, "intentTaskValid", true, "intentEffect", "WRITE");
        load(List.of(PREVIEW_ASK_ORDERS, DEMO_ADVISOR_TO_BROKER));
        assertThat(outcome(toolStep("advisor", ORDER, write))).isEqualTo("REQUIRE_APPROVAL by p11-preview-ask-orders");
        assertThat(outcome(toolStep("advisor", SEND, write))).as("only the order tool")
                .isEqualTo("ALLOW by demo-advisor-to-broker");
        assertThat(outcome(toolStep("news", ORDER, write))).as("no permit for news").isEqualTo(DEFAULT_DENY);
        assertThat(outcome(toolStep("advisor", ORDER, "human", false, write))).as("unverified person, so no permit")
                .isEqualTo(DEFAULT_DENY);

        load(List.of(PREVIEW_ASK_ORDERS));
        assertThat(outcome(toolStep("advisor", ORDER, write))).as("an ask rule can't create a permission")
                .isEqualTo(DEFAULT_DENY);
    }

    @Test
    @DisplayName("ask-sends: any send waits for a person when a permit matches, and is a plain deny when none does")
    void askSends() {
        Map<String, Object> send = Map.of("intentOn", true, "intentTaskValid", true, "intentEffect", "SEND",
                "intentAnySend", true);
        load(List.of(PREVIEW_ASK_SENDS, DEMO_ADVISOR_TO_BROKER, NEWS_TO_BROKER_SEND));
        assertThat(outcome(toolStep("advisor", SEND, send))).isEqualTo("REQUIRE_APPROVAL by p11-preview-ask-sends");
        assertThat(outcome(toolStep("news", SEND, send))).isEqualTo("REQUIRE_APPROVAL by p11-preview-ask-sends");
        assertThat(outcome(toolStep("advisor", ORDER, send))).as("only the send tool")
                .isEqualTo("ALLOW by demo-advisor-to-broker");
        assertThat(outcome(toolStep("market-data", SEND, send))).as("no permit for market-data")
                .isEqualTo(DEFAULT_DENY);

        load(List.of(PREVIEW_ASK_SENDS));
        assertThat(outcome(toolStep("advisor", SEND, send))).as("an ask rule can't create a permission")
                .isEqualTo(DEFAULT_DENY);
    }

    @Test
    @DisplayName("deny-loop: a repeated call is denied on any step, permit or not, and wins over an ask rule")
    void denyLoop() {
        Map<String, Object> loop = Map.of("intentOn", true, "intentTaskValid", true, "intentLoop", true,
                "intentLoopCount", 7L);
        List<String> set = new ArrayList<>(List.of(PREVIEW_DENY_LOOP, PREVIEW_ASK_ORDERS));
        set.addAll(PERMITS);
        set.addAll(List.of(DEMO_ADVISOR_TO_BROKER, FIN_ADVISOR_TO_AV, FIN_ADVISOR_TO_SPECIALISTS));
        load(set);

        String denied = "DENY by p11-preview-deny-loop";
        assertThat(outcome(toolStep("news", NEWS_FEED, loop))).as("no permit needed").isEqualTo(denied);
        assertThat(outcome(toolStep("news", MARKET_DATA, loop))).isEqualTo(denied);
        assertThat(outcome(toolStep("news", SEND, loop))).isEqualTo(denied);
        assertThat(outcome(toolStep("advisor", QUOTE, loop))).isEqualTo(denied);
        assertThat(outcome(skillStep("advisor", "market-data.quote", loop))).as("a skill step").isEqualTo(denied);

        Map<String, Object> heldOrderAgain = new HashMap<>(loop);
        heldOrderAgain.put("intentEffect", "WRITE");
        assertThat(outcome(toolStep("advisor", ORDER, heldOrderAgain))).as("hard deny beats the ask rule")
                .isEqualTo(denied);
        heldOrderAgain.put("intentLoop", false);
        assertThat(outcome(toolStep("advisor", ORDER, heldOrderAgain)))
                .isEqualTo("REQUIRE_APPROVAL by p11-preview-ask-orders");
    }

    @Test
    @DisplayName("the off-task guard fires only for the alphavantage server with intentOffTask true")
    void offTaskGuard() {
        load(List.of(AV_OFFTASK_GUARD, FIN_ADVISOR_TO_AV, ADVISOR_SAMPLE_DATA));
        Map<String, Object> offTask = Map.of("intentOn", true, "intentTaskValid", true, "intentEffect", "READ",
                "intentOffTask", true);
        Map<String, Object> onTask = Map.of("intentOn", true, "intentTaskValid", true, "intentEffect", "READ",
                "intentOffTask", false);

        assertThat(outcome(toolStep("advisor", QUOTE, offTask))).isEqualTo("DENY by p11-av-offtask-guard");
        assertThat(outcome(toolStep("market-data", QUOTE, offTask))).as("any agent, permit or not")
                .isEqualTo("DENY by p11-av-offtask-guard");

        assertThat(outcome(toolStep("advisor", QUOTE, onTask))).isEqualTo("ALLOW by fin-advisor-to-av");
        assertThat(outcome(toolStep("advisor", QUOTE, null))).as("intent off").isEqualTo("ALLOW by fin-advisor-to-av");
        assertThat(outcome(toolStep("advisor", MARKET_DATA, offTask))).as("the sample stand-in is on another server")
                .isEqualTo("ALLOW by p11-advisor-sample-data");

        // It reads the registered server name, not the tool's name.
        assertThat(outcome(withServer(toolStep("advisor", QUOTE, offTask), "broker")))
                .isEqualTo("ALLOW by fin-advisor-to-av");
        assertThat(outcome(withServer(toolStep("advisor", QUOTE, offTask), null)))
                .isEqualTo("ALLOW by fin-advisor-to-av");
        assertThat(outcome(withServer(toolStep("advisor", MARKET_DATA, offTask), "alphavantage")))
                .isEqualTo("DENY by p11-av-offtask-guard");
    }

    @Test
    @DisplayName("the whole staging set in priority order: reads are recorded, not blocked; orders and sends wait; a "
            + "loop and a live off-task read are denied; intent off is unchanged")
    void wholeSetInPriorityOrder() {
        // Lower numbers are checked first: the guard 91, deny-loop 94, ask-orders 95, ask-sends 96, permits 100.
        List<String> set = new ArrayList<>(List.of(AV_OFFTASK_GUARD, PREVIEW_DENY_LOOP, PREVIEW_ASK_ORDERS,
                PREVIEW_ASK_SENDS, DEMO_ADVISOR_TO_BROKER, FIN_ADVISOR_TO_AV));
        set.addAll(PERMITS);
        load(set);

        Map<String, Object> peerRead = Map.of("intentOn", true, "intentTaskValid", true, "intentEffect", "READ",
                "intentOffTask", true);
        assertThat(outcome(toolStep("market-data", MARKET_DATA, peerRead))).as("an off-task sample read")
                .isEqualTo("ALLOW by p11-marketdata-sample-data");
        assertThat(outcome(toolStep("advisor", QUOTE, peerRead))).as("an off-task live read")
                .isEqualTo("DENY by p11-av-offtask-guard");
        assertThat(outcome(toolStep("advisor", ORDER, Map.of("intentOn", true, "intentEffect", "WRITE"))))
                .isEqualTo("REQUIRE_APPROVAL by p11-preview-ask-orders");
        assertThat(outcome(toolStep("news", SEND, Map.of("intentOn", true, "intentEffect", "SEND",
                "intentAnySend", true)))).isEqualTo("REQUIRE_APPROVAL by p11-preview-ask-sends");
        assertThat(outcome(toolStep("advisor", ORDER, Map.of("intentOn", true, "intentEffect", "WRITE",
                "intentLoop", true)))).isEqualTo("DENY by p11-preview-deny-loop");

        assertThat(outcome(toolStep("advisor", ORDER, null))).isEqualTo("ALLOW by demo-advisor-to-broker");
        assertThat(outcome(toolStep("news", SEND, null))).isEqualTo("ALLOW by p11-news-to-broker-send");
        assertThat(outcome(toolStep("advisor", QUOTE, null))).isEqualTo("ALLOW by fin-advisor-to-av");
        assertThat(outcome(toolStep("fundamentals", MARKET_DATA, null)))
                .isEqualTo("ALLOW by p11-fundamentals-sample-data");
    }

    @Test
    @DisplayName("every staging text parses, has a p11 id with no effect word in it, and avoids the reserved intent- names")
    void textsFollowTheRules() {
        List<String> all = new ArrayList<>(PERMITS);
        all.addAll(NARROWING);
        for (String text : all) {
            String id = idOf(text);
            assertThat(engine.validatePolicy(text)).as(id).isNull();
            assertThat(id).startsWith("p11-").doesNotContainIgnoringCase("permit").doesNotContainIgnoringCase("forbid");
            assertThat(PolicyService.reservedNameError(id)).as(id).isNull();
            assertThat(text).as(id).doesNotContain("||");
        }
        assertThat(PREVIEW_ASK_ORDERS).contains("@outcome(\"approval\")");
        assertThat(PREVIEW_ASK_SENDS).contains("@outcome(\"approval\")");
        assertThat(PREVIEW_DENY_LOOP).doesNotContain("@outcome");
        assertThat(AV_OFFTASK_GUARD).doesNotContain("@outcome");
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
        assertThat(engine.reloadPolicies(policies)).as("every text parses").isEqualTo(texts.size());
    }

    /** The decision and what decided it, for example "ALLOW by p11-advisor-sample-data" or "DENY by DEFAULT_DENY". */
    private String outcome(PolicyEvaluationRequest request) {
        PolicyEvaluationResult result = engine.evaluate(request);
        return result.getDecision() + " by " + result.decidedBy();
    }

    private String outcomeWith(List<String> texts, PolicyEvaluationRequest request) {
        load(texts);
        return outcome(request);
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

    /** A skill step started by a verified person: the server name is the called agent's registered name. */
    private static PolicyEvaluationRequest skillStep(String agent, String skill, Map<String, Object> facts) {
        String server = skill.substring(0, skill.indexOf('.'));
        PolicyEvaluationRequest req = PolicyEvaluationRequest.builder()
                .agentName(agent).action("skillInvocation").resourceType("SKILL").resourceName(skill)
                .serverName(server).originalName(skill.substring(server.length() + 1))
                .customAttributes(facts == null ? null : new HashMap<>(facts))
                .build();
        req.setActChain(chain("human", true, agent));
        return req;
    }

    private static List<Map<String, Object>> chain(String rootType, boolean rootVerified, String agent) {
        return List.of(Map.of("id", "root-1", "type", rootType, "verified", rootVerified),
                Map.of("id", agent, "type", "agent", "verified", true));
    }

    private static PolicyEvaluationRequest withServer(PolicyEvaluationRequest req, String server) {
        req.setServerName(server);
        return req;
    }
}
