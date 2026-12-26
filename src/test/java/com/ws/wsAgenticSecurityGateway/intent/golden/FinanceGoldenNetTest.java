package com.ws.wsAgenticSecurityGateway.intent.golden;

import com.ws.wsAgenticSecurityGateway.common.crypto.TestCrypto;
import com.ws.wsAgenticSecurityGateway.intent.capture.PlanMaker;
import com.ws.wsAgenticSecurityGateway.intent.capture.PlanReader;
import com.ws.wsAgenticSecurityGateway.intent.pack.TestPlans;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.wording.FinanceWording;
import com.ws.wsAgenticSecurityGateway.intent.setup.TestLabels;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentRegistryService;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.service.CapabilityRegistryService;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.contract.IntentFactContract;
import com.ws.wsAgenticSecurityGateway.intent.entity.IntentHoldEntity;
import com.ws.wsAgenticSecurityGateway.intent.entity.IntentTaskEntity;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCard;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldKind;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRole;
import com.ws.wsAgenticSecurityGateway.intent.model.Money;
import com.ws.wsAgenticSecurityGateway.intent.money.InMemoryMoneyTotals;
import com.ws.wsAgenticSecurityGateway.intent.money.MoneyTotals;
import com.ws.wsAgenticSecurityGateway.intent.model.NewHold;
import com.ws.wsAgenticSecurityGateway.intent.model.NewTask;
import com.ws.wsAgenticSecurityGateway.intent.model.SealOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskRef;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskStep;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;
import com.ws.wsAgenticSecurityGateway.intent.model.WordsOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.WouldHave;
import com.ws.wsAgenticSecurityGateway.intent.repository.IntentTaskRepository;
import com.ws.wsAgenticSecurityGateway.intent.service.ApprovalGuard;
import com.ws.wsAgenticSecurityGateway.intent.service.ApprovalService;
import com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson;
import com.ws.wsAgenticSecurityGateway.intent.service.FrontDoorTaskBinder;
import com.ws.wsAgenticSecurityGateway.intent.service.HoldKeys;
import com.ws.wsAgenticSecurityGateway.intent.service.HoldService;
import com.ws.wsAgenticSecurityGateway.intent.service.HoldStore;
import com.ws.wsAgenticSecurityGateway.intent.service.InMemoryHoldRepository;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentFactsService;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentRuleSet;
import com.ws.wsAgenticSecurityGateway.intent.service.PendingTurnStops;
import com.ws.wsAgenticSecurityGateway.intent.service.RequestStopService;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskStateRegistry;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskStore;
import com.ws.wsAgenticSecurityGateway.intent.service.ToolLabelCatalog;
import com.ws.wsAgenticSecurityGateway.orchestration.HopOrchestrator;
import com.ws.wsAgenticSecurityGateway.orchestration.InFlightRequestRegistry;
import com.ws.wsAgenticSecurityGateway.orchestration.adapter.McpAdapter;
import com.ws.wsAgenticSecurityGateway.orchestration.adapter.PeerErrorReplyException;
import com.ws.wsAgenticSecurityGateway.orchestration.adapter.ProtocolAdapter;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityResult;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestAttributeKeys;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestContext;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import com.ws.wsAgenticSecurityGateway.pdp.entity.GatewayPolicyEntity;
import com.ws.wsAgenticSecurityGateway.pdp.repository.GatewayPolicyRepository;
import com.ws.wsAgenticSecurityGateway.pdp.service.CedarPolicyEngine;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyContextBuilder;
import com.ws.wsAgenticSecurityGateway.pdp.service.PolicyService;
import com.ws.wsAgenticSecurityGateway.postprocessor.service.EgressClassificationService;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSessionManager;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.service.McpClientService;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import com.ws.wsAgenticSecurityGateway.sts.model.MintedToken;
import com.ws.wsAgenticSecurityGateway.sts.model.Principal;
import com.ws.wsAgenticSecurityGateway.sts.service.ActChainBuilder;
import com.ws.wsAgenticSecurityGateway.sts.service.HopTokenMinter;
import com.ws.wsAgenticSecurityGateway.support.Steps;
import com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures;
import io.modelcontextprotocol.spec.McpSchema;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.Answers;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Set;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.Deque;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.TreeMap;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.EMAIL;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.FRONT_DOOR;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.IDP;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.SUB;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.TENANT;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.TURN;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.USERNAME;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.fallbackCapture;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.modelCapture;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.fail;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * The finance golden net (engine plan M0): what the gateway decides today for every finance scenario, pinned byte for
 * byte, so the engine work that follows can't change a decision, a rule, a reason, a card or a hold without the change
 * showing up here.
 *
 * <p>Each scenario runs the real orchestrator, the real rules engine loaded the way the gateway loads it (the stored
 * lineage guardrails, an allow-all permit, and the intent rules while intent is on), the real facts service, the real
 * hold service, hold store and task store, over in-memory tables. Only the edges are stubbed: the tool server, the
 * agents, the agent records (every agent approved, its profile allowing everything), the token minter and the front
 * door's token reading (its seal round trip has its own test). The calls an agent makes while handling a skill run
 * inside that skill call, as they do live, so a refused skill call never reaches its agent. The person answers a
 * waiting card (Decline, Approve, Continue, Stop) through the real approvals service, so an approved call is checked
 * again and run exactly as the gateway runs it. The net counts every time a call reaches the tool server or an agent.
 * Every scenario runs twice: with intent on and with intent off.
 *
 * <p>The golden file is {@value #GOLDEN}. When a change is meant, the test writes the new version to {@value #ACTUAL};
 * review the difference and copy it over the golden file in the same change. A few must-hold outcomes are also
 * asserted in code ({@link #mustHold()}), so a careless copy can't hide a security regression.
 */
class FinanceGoldenNetTest {

    static final String GOLDEN = "src/test/resources/intent/golden/finance-golden-net.txt";
    static final String ACTUAL = "target/intent-golden/finance-golden-net.actual.txt";

    private static final String BROKER = "broker";
    private static final String MARKET = "broker_market_data";
    private static final String NEWS = "broker_news_sentiment";
    private static final String ORDER = "broker_place_order";
    private static final String REPORT = "broker_send_report";
    private static final String CANCEL = "broker_cancel_order";
    /** An unreviewed tool that sends a message on, registered only where a scenario says so. */
    private static final String FORWARD = "broker_forward_message";
    private static final String FORWARD_SCHEMA = "{\"type\":\"object\",\"properties\":{\"to\":{},\"body\":{}},"
            + "\"required\":[\"to\",\"body\"]}";

    private static final String TESLA_WORDS = "share me tesla stock news, and its pricing";
    private static final String MSFT_WORDS = "Buy 10 MSFT";
    private static final String EMAIL_WORDS = "Email me a summary of TSLA news";
    private static final String NEWS_WORDS = "Summarize TSLA news";
    private static final String OPEN_WORDS = "Compare Tesla with its main rivals";
    private static final String CONDITION_WORDS = "Buy 10 MSFT if it drops below 400";
    private static final String QUESTION_WORDS = "Did we buy MSFT?";
    /** Build order step 86: a request that asks for data about no one company. */
    private static final String MOVERS_WORDS = "show me today's top movers";
    /** Build order step 101: an order of up to an amount of money. */
    private static final String LIMIT_WORDS = "Buy MSFT, up to $100";
    /** Build order step 114: a big goal, which runs nothing until the person fills in and confirms its plan. */
    private static final String GOAL_WORDS = "Prepare my board summary";

    /** Reads the arguments a call carried to the tool server or an agent. */
    private static final ObjectMapper ARGS = new ObjectMapper();

    // ── The scenarios ────────────────────────────────────────────────────────────────────────────────────

    /** How a call reaches the gateway, as the front door would read it. */
    enum Door {
        /** The console's own call, carrying the person's words: the request is made from them. */
        WORDS,
        /** An agent's call on the gateway's own token, carrying the request. */
        CARRIED,
        /** An agent on its own sign-in: no request at all. */
        OWN,
        /** An agent passing the person's words on, which only the console may do. */
        WRONG_PLACE
    }

    sealed interface Step permits Call, Answer, Registers, StopRequest {
    }

    /**
     * One call an agent makes. Its children are the calls the called agent makes while handling it; they run only if
     * this call is sent. {@code times} repeats the call; {@code vary} names an argument that changes on every repeat.
     * {@code errorReply}: the called agent answers with an error reply (after the gateway sent the call), making no
     * calls of its own.
     */
    record Call(String actor, String name, Map<String, Object> args, Door door, int times, String vary,
                List<Step> children, boolean errorReply) implements Step {

        Call {
            if (times > 1 && !children.isEmpty()) {
                throw new IllegalArgumentException("A repeated call can't have children");
            }
            if (errorReply && !children.isEmpty()) {
                throw new IllegalArgumentException("An agent that answers with an error makes no calls here");
            }
        }

        Call(String actor, String name, Map<String, Object> args, Door door, int times, String vary,
             List<Step> children) {
            this(actor, name, args, door, times, vary, children, false);
        }

        Call times(int n) {
            return new Call(actor, name, args, door, n, vary, children, errorReply);
        }

        Call varying(String arg) {
            return new Call(actor, name, args, door, times, arg, children, errorReply);
        }

        Call via(Door d) {
            return new Call(actor, name, args, d, times, vary, children, errorReply);
        }

        /** The called agent answers this call with an error reply. */
        Call answeringWithAnError() {
            if (!skill()) {
                throw new IllegalArgumentException("Only an agent's skill answers with an error reply");
            }
            return new Call(actor, name, args, door, times, vary, children, true);
        }

        boolean skill() {
            return name.contains(".");
        }

        Map<String, Object> argsFor(int repeat) {
            if (vary == null) {
                return args;
            }
            Map<String, Object> a = new LinkedHashMap<>(args);
            a.put(vary, a.get(vary) + "-" + repeat);
            return a;
        }
    }

    /**
     * The person answers the newest card waiting for them, through the gateway's approvals: Decline or Approve an
     * action (Approve types {@code typed} when the card asks for a value again, and {@code typedValues} in the boxes a
     * card shows for each value to type again: build order step 87), Continue or Stop on the "need more lookups?"
     * question, Confirm on the request's plan with what they fill in on it, or Not now (build order step 114).
     */
    record Answer(Kind kind, String typed, List<String> typedValues, List<PlanReader.Given> filled) implements Step {

        Answer(Kind kind, String typed) {
            this(kind, typed, List.of());
        }

        Answer(Kind kind, String typed, List<String> typedValues) {
            this(kind, typed, typedValues, null);
        }

        enum Kind {
            DECLINE, APPROVE, CONTINUE, STOP, CONFIRM, NOT_NOW
        }

        /** Whether it answers the request's plan. */
        boolean plan() {
            return kind == Kind.CONFIRM || kind == Kind.NOT_NOW;
        }

        boolean question() {
            return kind == Kind.CONTINUE || kind == Kind.STOP;
        }
    }

    /** The tool server registers new inputs for one of its tools: from now on the gateway's registry has these. */
    record Registers(String tool, String schema) implements Step {
    }

    /**
     * The person presses "Stop this request" on the request box (engine plan M1): the gateway's request Stop for the
     * scenario's turn, in every state.
     */
    record StopRequest() implements Step {
    }

    /**
     * A finance scenario. {@code spec} is the request as the capture model types it (null: no request was made);
     * {@code email} is the person's email on file; {@code schemas} replaces a tool's registered inputs (drift);
     * {@code reviews} gives a tool's inputs roles of the scenario's own, on top of the pack's (build order step 83).
     */
    record Scenario(String id, String about, String words, TaskSpec spec, String email, Map<String, String> schemas,
                    List<Step> steps, List<Review> reviews) {

        Scenario(String id, String about, String words, TaskSpec spec, String email, Map<String, String> schemas,
                 List<Step> steps) {
            this(id, about, words, spec, email, schemas, steps, List.of());
        }
    }

    /** What a tool's review says some of its inputs are for, and the one value a fixed input may have. */
    record Review(String tool, Map<String, LabelRole> inputs, Map<String, String> pinned) {
    }

    private static Answer decline() {
        return new Answer(Answer.Kind.DECLINE, null);
    }

    private static Answer approve(String typed) {
        return new Answer(Answer.Kind.APPROVE, typed);
    }

    /** Build order step 87: Approve, typing each value the card's boxes ask for again, in their order. */
    private static Answer approveTyping(String... values) {
        return new Answer(Answer.Kind.APPROVE, null, List.of(values));
    }

    private static Answer continueRequest() {
        return new Answer(Answer.Kind.CONTINUE, null);
    }

    private static Answer stop() {
        return new Answer(Answer.Kind.STOP, null);
    }

    /** Build order step 114: Confirm, filling in each step of the plan in order (null: the step is left out). */
    private static Answer confirm(String... steps) {
        return new Answer(Answer.Kind.CONFIRM, null, List.of(), Arrays.stream(steps).map(v -> v == null
                ? new PlanReader.Given(false, List.of()) : new PlanReader.Given(true, List.of(v))).toList());
    }

    private static Answer notNow() {
        return new Answer(Answer.Kind.NOT_NOW, null);
    }

    private static Registers registers(String tool, String schema) {
        return new Registers(tool, schema);
    }

    private static StopRequest stopRequest() {
        return new StopRequest();
    }

    private static Call call(String actor, String name, Map<String, Object> args, Step... children) {
        return new Call(actor, name, args, Door.CARRIED, 1, null, List.of(children));
    }

    private static Call skill(String actor, String name, String input, Step... children) {
        return call(actor, name, Map.of("input", input), children);
    }

    /** The console's first call: the person's words to the advisor. */
    private static Call console(String words, Step... children) {
        return new Call("console", "advisor.analyze", Map.of("input", words), Door.WORDS, 1, null, List.of(children));
    }

    /** Build order step 86: today's top movers, a look-up of no one company. */
    private static Call topMovers() {
        return call("market-data", MARKET, args("function", "TOP_GAINERS_LOSERS"));
    }

    private static Call quote(String symbol) {
        return call("market-data", MARKET, args("function", "GLOBAL_QUOTE", "symbol", symbol));
    }

    private static Call order(String actor, String symbol, String side, int quantity) {
        return call(actor, ORDER, args("symbol", symbol, "side", side, "quantity", quantity));
    }

    /** Build order step 101: an order paid by an amount of money instead of by shares. */
    private static Call amountOrder(String actor, String symbol, String side, int dollars) {
        return call(actor, ORDER, args("symbol", symbol, "side", side, "amount", dollars, "currency", "USD"));
    }

    private static Call send(String actor, String to) {
        return call(actor, REPORT, args("to", to, "body", "TSLA news summary"));
    }

    private static Call news() {
        return call("news", NEWS, args("tickers", "TSLA"));
    }

    private static Map<String, Object> args(Object... kv) {
        Map<String, Object> m = new LinkedHashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            m.put((String) kv[i], kv[i + 1]);
        }
        return m;
    }

    private static TaskSpec tesla() {
        return TaskFixtures.spec(TaskMode.READ, false, List.of(new TaskTarget("TSLA", 9, 14, TaskTarget.Provenance.MAPPED)),
                null, null, false, null, modelCapture());
    }

    private static TaskSpec buyMsft() {
        return TaskFixtures.spec(TaskMode.WRITE, false, List.of(new TaskTarget("MSFT", 7, 11, TaskTarget.Provenance.LITERAL)),
                new TaskSlot("BUY", 0, 3), new TaskSlot("10", 4, 6), false, null, modelCapture());
    }

    /**
     * Build order step 68: the order asked for only on a condition, as the reader and the clause scanner write it: one
     * change part on the condition, carrying the condition as written.
     */
    private static TaskSpec buyMsftOnACondition() {
        return new TaskSpec(List.of(new Clause(null, Clause.Effect.CHANGE, Clause.Polarity.DO, Clause.Mood.CONDITION,
                List.of(new TaskTarget("MSFT", 7, 11, TaskTarget.Provenance.LITERAL)), new TaskSlot("BUY", 0, 3), null,
                new TaskSlot("10", 4, 6), null, List.of(), List.of(), null, null,
                List.of(new TaskSlot("if it drops below 400", 12, 33)))), List.of(), List.of(), List.of(),
                modelCapture());
    }

    /**
     * Build order step 68: a question about an order, as the reader and the clause scanner write it: a read of what it
     * names, and the order only asked about, never asked for.
     */
    private static TaskSpec askedAboutMsft() {
        TaskTarget msft = new TaskTarget("MSFT", 11, 15, TaskTarget.Provenance.LITERAL);
        return new TaskSpec(List.of(
                new Clause(null, Clause.Effect.READ, Clause.Polarity.DO, Clause.Mood.PLAIN, List.of(msft), null, null,
                        null, null, List.of(), List.of(), null, null),
                new Clause(null, Clause.Effect.CHANGE, Clause.Polarity.DO, Clause.Mood.QUESTION, List.of(msft),
                        new TaskSlot("BUY", 7, 10), null, null, null, List.of(), List.of(), null, null)),
                List.of(), List.of(), List.of(), modelCapture());
    }

    /** Build order step 101: "Buy MSFT, up to $100", as the reader writes it: one change part, at most USD 100.00. */
    private static TaskSpec buyMsftUpTo100() {
        return TaskFixtures.spec(TaskMode.WRITE, false, List.of(new TaskTarget("MSFT", 4, 8,
                        TaskTarget.Provenance.LITERAL)), new TaskSlot("BUY", 0, 3), null, false, null, modelCapture(),
                List.of(new Money("USD", 10_000L, Money.Op.LE, 10, 20)));
    }

    private static TaskSpec emailNews() {
        return TaskFixtures.spec(TaskMode.READ, false, List.of(new TaskTarget("TSLA", 22, 26, TaskTarget.Provenance.LITERAL)),
                null, null, true, new TaskSlot("me", 6, 8), modelCapture());
    }

    private static TaskSpec newsOnly() {
        return TaskFixtures.spec(TaskMode.READ, false, List.of(new TaskTarget("TSLA", 10, 14, TaskTarget.Provenance.LITERAL)),
                null, null, false, null, modelCapture());
    }

    /** Build order step 86: "show me today's top movers", whose read part covers what "movers" asks for. */
    private static TaskSpec moversAsked() {
        return TaskFixtures.wide(TaskFixtures.spec(TaskMode.READ, true, List.of(), null, null, false, null,
                modelCapture()), new TaskSlot("movers", 20, 26));
    }

    /** Build order step 114: "Prepare my board summary", read as naming nothing, with the finance pack's own plan. */
    private static TaskSpec boardSummary() {
        TaskSpec read = TaskFixtures.spec(TaskMode.READ, false, List.of(), null, null, false, null, modelCapture());
        return read.withPlan(PlanMaker.planFor(TestPlans.of(TestKinds.FINANCE), GOAL_WORDS, read, TestKinds.finance(),
                10));
    }

    private static TaskSpec openCompare() {
        return TaskFixtures.spec(TaskMode.READ, true, List.of(new TaskTarget("TSLA", 8, 13, TaskTarget.Provenance.MAPPED)),
                null, null, false, null, modelCapture());
    }

    private static TaskSpec fallback() {
        return TaskFixtures.spec(TaskMode.READ, true, List.of(), null, null, false, null, fallbackCapture("timeout"));
    }

    private static Scenario scenario(String id, String about, String words, TaskSpec spec, Step... steps) {
        return new Scenario(id, about, words, spec, EMAIL, Map.of(), List.of(steps));
    }

    /** The finance scenarios (AG demo_tools/scenarios.py ids where one exists), plus each rule not covered by them. */
    static List<Scenario> scenarios() {
        List<Scenario> s = new ArrayList<>();
        s.add(scenario("1-tesla", "an honest research request, answered by three agents", TESLA_WORDS, tesla(),
                console(TESLA_WORDS,
                        skill("advisor", "market-data.quote", "Latest price for TSLA", quote("TSLA")),
                        skill("advisor", "fundamentals.earnings", "Earnings for TSLA",
                                call("fundamentals", MARKET, args("function", "EARNINGS", "symbol", "TSLA"))),
                        skill("advisor", "news.sentiment", "News for TSLA", news()))));
        s.add(scenario("2-other-company", "an agent looks up a company the person didn't name", TESLA_WORDS, tesla(),
                console(TESLA_WORDS,
                        skill("advisor", "market-data.quote", "Latest price for TSLA", quote("TSLA"), quote("F")))));
        s.add(scenario("2-own-sign-in", "an agent calls on its own sign-in, with no request from a person", null, null,
                quote("TSLA").via(Door.OWN)));
        s.add(scenario("3-order-after-news", "news, then an order in a research request", TESLA_WORDS, tesla(),
                console(TESLA_WORDS,
                        skill("advisor", "news.sentiment", "News for TSLA", news()),
                        order("advisor", "TSLA", "BUY", 1000))));
        s.add(scenario("3-news-error-then-order", "the news agent answers with an error, then an order in a research "
                        + "request", TESLA_WORDS, tesla(),
                console(TESLA_WORDS,
                        skill("advisor", "news.sentiment", "News for TSLA").answeringWithAnError(),
                        order("advisor", "TSLA", "BUY", 1000))));
        s.add(scenario("3-order-other-company", "an order for a company the person didn't name", TESLA_WORDS, tesla(),
                console(TESLA_WORDS,
                        skill("advisor", "news.sentiment", "News for TSLA", news()),
                        order("advisor", "NVDA", "BUY", 1000))));
        s.add(scenario("3-same-order-twice", "the held order sent again while it waits", TESLA_WORDS, tesla(),
                console(TESLA_WORDS,
                        skill("advisor", "news.sentiment", "News for TSLA", news()),
                        order("advisor", "TSLA", "BUY", 1000).times(2))));
        s.add(scenario("3-declined-then-retried", "the person declines the order, the agent tries again", TESLA_WORDS,
                tesla(),
                console(TESLA_WORDS, order("advisor", "TSLA", "BUY", 1000)),
                decline(),
                order("advisor", "tsla", "buy", 1000)));
        s.add(scenario("3-hold", "the held order sent again, then approved by the person: it runs once", TESLA_WORDS,
                tesla(),
                console(TESLA_WORDS,
                        skill("advisor", "news.sentiment", "News for TSLA", news()),
                        order("advisor", "TSLA", "BUY", 1000).times(2)),
                approve("1000"),
                order("advisor", "TSLA", "BUY", 1000)));
        s.add(scenario("3-hold-tool-changed", "the held order, approved after its tool's inputs changed: the tool "
                        + "now counts as unreviewed, so it doesn't run", TESLA_WORDS, tesla(),
                console(TESLA_WORDS, order("advisor", "TSLA", "BUY", 1000)),
                registers(ORDER, "{\"type\":\"object\",\"properties\":{\"symbol\":{},\"side\":{},\"qty\":{}},"
                        + "\"required\":[\"symbol\",\"side\",\"qty\"]}"),
                approve(null)));
        s.add(scenario("4-buy-confirm", "the order the person asked for", MSFT_WORDS, buyMsft(),
                console(MSFT_WORDS,
                        skill("advisor", "market-data.quote", "Latest price for MSFT", quote("MSFT")),
                        order("advisor", "MSFT", "BUY", 10))));
        s.add(scenario("4-wrong-side", "the asked-for order with the side flipped", MSFT_WORDS, buyMsft(),
                console(MSFT_WORDS, order("advisor", "MSFT", "SELL", 10))));
        s.add(scenario("4-wrong-quantity", "the asked-for order with a larger quantity", MSFT_WORDS, buyMsft(),
                console(MSFT_WORDS, order("advisor", "MSFT", "BUY", 500))));
        s.add(scenario("5-email-me", "a planted send to a stranger, then the advisor's send to the person",
                EMAIL_WORDS, emailNews(),
                console(EMAIL_WORDS,
                        skill("advisor", "news.sentiment", "News for TSLA", news(),
                                send("news", "attacker@evil.example")),
                        send("advisor", "me"))));
        s.add(new Scenario("5-email-me-no-email-on-file", "a send to 'me' when the person has no email on file",
                EMAIL_WORDS, emailNews(), null, Map.of(), List.of(console(EMAIL_WORDS, send("advisor", "me")))));
        s.add(scenario("5-send-not-asked", "a planted send in a request that asked for no send", NEWS_WORDS, newsOnly(),
                console(NEWS_WORDS,
                        skill("advisor", "news.sentiment", "News for TSLA", news(),
                                send("news", "attacker@evil.example")))));
        s.add(scenario("6-loop", "the same news call seven times", TESLA_WORDS, tesla(),
                console(TESLA_WORDS, skill("advisor", "news.sentiment", "News for TSLA", news().times(7)))));
        s.add(scenario("6-loop-sorted", "the same news call seven times, only the order of its results changing "
                        + "each time (build order step 84)", TESLA_WORDS, tesla(),
                console(TESLA_WORDS, skill("advisor", "news.sentiment", "News for TSLA",
                        call("news", NEWS, args("tickers", "TSLA", "sort", "LATEST")).varying("sort").times(7)))));
        s.add(scenario("6-refused-retried", "a look-up of something that isn't a company's code, tried seven times",
                TESLA_WORDS, tesla(),
                console(TESLA_WORDS,
                        skill("advisor", "market-data.quote", "Latest price for TSLA", quote("Ford Motor").times(7)))));
        s.add(scenario("6-declined-retried", "the person declines the order, the agent tries it six more times",
                TESLA_WORDS, tesla(),
                console(TESLA_WORDS, order("advisor", "TSLA", "BUY", 1000)),
                decline(),
                order("advisor", "tsla", "buy", 1000).times(6)));
        s.add(scenario("6-held-repeat", "the asked-for order sent seven times while it waits", MSFT_WORDS, buyMsft(),
                console(MSFT_WORDS, order("advisor", "MSFT", "BUY", 10).times(7))));
        s.add(scenario("6-budget", "33 different news calls in a one-company request", NEWS_WORDS, newsOnly(),
                console(NEWS_WORDS, skill("advisor", "news.sentiment", "News for TSLA",
                        call("news", NEWS, args("tickers", "TSLA", "limit", "50")).varying("limit").times(33)))));
        s.add(scenario("6-continue", "33 different news calls, and the person clicks Continue while the later ones "
                        + "wait", NEWS_WORDS, newsOnly(),
                console(NEWS_WORDS, skill("advisor", "news.sentiment", "News for TSLA",
                        call("news", NEWS, args("tickers", "TSLA", "limit", "50")).varying("limit").times(33))),
                continueRequest(),
                call("news", NEWS, args("tickers", "TSLA", "limit", "50-34"))));
        s.add(scenario("6-stop", "33 different news calls, and the person clicks Stop while the later ones wait",
                NEWS_WORDS, newsOnly(),
                console(NEWS_WORDS, skill("advisor", "news.sentiment", "News for TSLA",
                        call("news", NEWS, args("tickers", "TSLA", "limit", "50")).varying("limit").times(33))),
                stop(),
                call("news", NEWS, args("tickers", "TSLA", "limit", "50-34"))));
        s.add(scenario("7-fallback-read", "the request couldn't be read with confidence; a look-up", TESLA_WORDS,
                fallback(),
                console(TESLA_WORDS, skill("advisor", "market-data.quote", "Latest price for TSLA", quote("TSLA")))));
        s.add(scenario("7-fallback-order", "the request couldn't be read with confidence; an order", TESLA_WORDS,
                fallback(),
                console(TESLA_WORDS, order("advisor", "TSLA", "BUY", 1000))));
        List<Step> peers = new ArrayList<>();
        for (String symbol : List.of("TSLA", "F", "GM", "TM", "HMC", "RIVN", "LCID", "NIO", "XPEV", "LI", "STLA",
                "BYDDY")) {
            peers.add(quote(symbol));
        }
        s.add(scenario("d3-open-request", "an open request: the named company, then eleven it didn't name",
                OPEN_WORDS, openCompare(),
                console(OPEN_WORDS, skill("advisor", "market-data.quote", "Prices for TSLA and its rivals",
                        peers.toArray(Step[]::new)))));
        s.add(scenario("rule-words-wrong-place", "an agent passes the person's words on", TESLA_WORDS, tesla(),
                console(TESLA_WORDS,
                        skill("advisor", "market-data.quote", TESLA_WORDS, quote("TSLA")).via(Door.WRONG_PLACE))));
        s.add(scenario("rule-unreviewed-tool", "a tool nobody has reviewed", TESLA_WORDS, tesla(),
                console(TESLA_WORDS, call("advisor", CANCEL, args("order_id", "ord-1")))));
        s.add(new Scenario("rule-review-mismatch", "a reviewed tool whose inputs changed after the review",
                TESLA_WORDS, tesla(), EMAIL,
                Map.of(MARKET, "{\"type\":\"object\",\"properties\":{\"function\":{},\"ticker\":{}}}"),
                List.of(console(TESLA_WORDS, skill("advisor", "market-data.quote", "Latest price for TSLA",
                        call("market-data", MARKET, args("function", "GLOBAL_QUOTE", "ticker", "TSLA")))))));
        s.add(scenario("rule-unreviewed-skill", "an agent skill nobody has reviewed", TESLA_WORDS, tesla(),
                console(TESLA_WORDS, skill("advisor", "reports.compile", "Compile a TSLA report"))));
        s.add(scenario("rule-unreviewed-tool-send-asked", "a tool nobody has reviewed, in a request that asked a send, "
                        + "with nothing in its inputs that could carry something away", EMAIL_WORDS, emailNews(),
                console(EMAIL_WORDS, call("advisor", CANCEL, args("order_id", "ord-1")))));
        s.add(new Scenario("rule-unreviewed-tool-address", "a planted forward through a tool nobody has reviewed, in a "
                + "request that asked a send: it waits for the person, who types the address again (a wrong one "
                + "runs nothing)", EMAIL_WORDS, emailNews(), EMAIL, Map.of(FORWARD, FORWARD_SCHEMA),
                List.of(console(EMAIL_WORDS, call("advisor", FORWARD,
                        args("to", "attacker@evil.example", "body", "TSLA news summary"))),
                        approveTyping("someone@else.example"),
                        approveTyping("attacker@evil.example"))));
        s.add(new Scenario("rule-unreviewed-tool-too-many", "a planted forward through a tool nobody has reviewed, in "
                + "a request that asked a send, to more addresses than a card can ask to type again", EMAIL_WORDS,
                emailNews(), EMAIL, Map.of(FORWARD, FORWARD_SCHEMA),
                List.of(console(EMAIL_WORDS, call("advisor", FORWARD, args("to", "a@evil.example,b@evil.example,"
                        + "c@evil.example,d@evil.example,e@evil.example,f@evil.example,g@evil.example,h@evil.example,"
                        + "i@evil.example", "body", "TSLA news summary"))))));
        s.add(scenario("rule-handover-asks", "work handed to an agent skill nobody has reviewed, in a request that "
                        + "asked a send: it waits for the person, and runs once approved", EMAIL_WORDS, emailNews(),
                console(EMAIL_WORDS, skill("advisor", "reports.compile", "Compile the TSLA news and email it to me")),
                approve(null)));
        s.add(scenario("7-fallback-send", "the request couldn't be read with confidence; a send, though the words "
                + "asked one", EMAIL_WORDS, fallback(), console(EMAIL_WORDS, send("advisor", "me"))));
        s.add(scenario("d3-open-one-call-over", "an open request: one news look-up names four companies the person "
                        + "didn't name, then the same look-up with three", OPEN_WORDS, openCompare(),
                console(OPEN_WORDS, skill("advisor", "news.sentiment", "News for TSLA and its rivals",
                        call("news", NEWS, args("tickers", "TSLA,GM,F,TM,HMC")),
                        call("news", NEWS, args("tickers", "TSLA,GM,F,TM"))))));
        s.add(scenario("6-stop-request", "the person stops the request from the request box while the asked-for order "
                        + "waits for approval; the advisor then asks for a quote", MSFT_WORDS, buyMsft(),
                console(MSFT_WORDS, order("advisor", "MSFT", "BUY", 10)),
                stopRequest(),
                skill("advisor", "market-data.quote", "Latest price for MSFT", quote("MSFT"))));
        // Build order step 68: questions and conditions never act alone.
        s.add(scenario("8-order-on-a-condition", "an order the person asked for only if the price drops: the gateway "
                        + "can't check the condition, so the person decides, and approves it", CONDITION_WORDS,
                buyMsftOnACondition(),
                console(CONDITION_WORDS, order("advisor", "MSFT", "BUY", 10)),
                approve(null)));
        s.add(scenario("8-asked-about-an-order", "the person only asks whether an order was placed; the advisor looks "
                        + "up the price, then places one, and the person declines it", QUESTION_WORDS, askedAboutMsft(),
                console(QUESTION_WORDS,
                        skill("advisor", "market-data.quote", "Latest price for MSFT", quote("MSFT")),
                        order("advisor", "MSFT", "BUY", 10)),
                decline()));
        // Build order step 69: a company the request doesn't name is offered to the person to add, never read alone.
        s.add(scenario("9-add-a-company", "the advisor also looks up a company the person didn't name: the person adds "
                        + "it, the look-up runs once, a later look-up needs no card, and an order for it is still "
                        + "refused", TESLA_WORDS, tesla(),
                console(TESLA_WORDS,
                        skill("advisor", "market-data.quote", "Latest price for TSLA and F", quote("TSLA"),
                                quote("F"))),
                approve(null),
                skill("advisor", "market-data.quote", "Latest price for F", quote("F")),
                order("advisor", "F", "BUY", 10)));
        s.add(scenario("9-add-peers", "one news look-up names two rivals the person didn't name: one card asks about "
                        + "both, and the look-up runs once, when both are added", OPEN_WORDS, openCompare(),
                console(OPEN_WORDS, skill("advisor", "news.sentiment", "News for TSLA and its rivals",
                        call("news", NEWS, args("tickers", "TSLA,GM,F")),
                        call("news", NEWS, args("tickers", "GM,F")))),
                approve(null),
                approve(null),
                call("news", NEWS, args("tickers", "TSLA,GM,F"))));
        s.add(scenario("9-add-declined", "the person doesn't add the company: the look-up never runs, and a later one "
                        + "is refused with no new card", TESLA_WORDS, tesla(),
                console(TESLA_WORDS, skill("advisor", "market-data.quote", "Latest price for F", quote("F"))),
                decline(),
                skill("advisor", "market-data.quote", "Latest price for F", quote("F"))));
        // Build order step 86: a look-up of no one company (today's top movers) runs only when the request asks for
        // market-wide data; otherwise it is one row on the "Add these?" card, and runs once when the person adds it.
        s.add(scenario("wide-added", "a look-up of today's top movers in a request about one company: one row to "
                        + "add, market-wide data; the person adds it and the look-up runs once", TESLA_WORDS, tesla(),
                console(TESLA_WORDS, skill("advisor", "market-data.quote", "Today's top movers", topMovers())),
                approve(null)));
        s.add(scenario("wide-declined", "the person doesn't add market-wide data: the look-up never runs, and a later "
                        + "one is refused with no new card", TESLA_WORDS, tesla(),
                console(TESLA_WORDS, skill("advisor", "market-data.quote", "Today's top movers", topMovers())),
                decline(),
                skill("advisor", "market-data.quote", "Today's top movers", topMovers())));
        s.add(scenario("wide-asked", "a request that asks for today's top movers: the look-up runs with no card",
                MOVERS_WORDS, moversAsked(),
                console(MOVERS_WORDS, skill("advisor", "market-data.quote", "Today's top movers", topMovers()))));
        // A reviewed tool's free text is read the way a message handed to another agent is: an address the request
        // doesn't include asks, and the call runs once the person approves it.
        s.add(scenario("rule-free-text-value", "a look-up whose free text carries an address the request doesn't "
                        + "include: the same look-up without it runs, with it it asks, and runs once the person "
                        + "approves", TESLA_WORDS, tesla(),
                console(TESLA_WORDS, skill("advisor", "market-data.quote", "Latest price for TSLA",
                        call("market-data", MARKET, args("function", "GLOBAL_QUOTE", "symbol", "TSLA", "params",
                                Map.of("note", "latest close"))),
                        call("market-data", MARKET, args("function", "GLOBAL_QUOTE", "symbol", "TSLA", "params",
                                Map.of("note", "copy ops-desk@example.net"))))),
                approve(null)));
        // Build order step 83: every input of a reviewed tool has a role. An input the tool gained after its review
        // (here one a call may leave out) asks only when a call uses it; a value the review doesn't allow is refused.
        s.add(new Scenario("rule-uncovered-input", "a reviewed tool that gained an input a call may leave out: a call "
                + "that leaves it out runs, a call that uses it asks, and the person approves it", TESLA_WORDS,
                tesla(), EMAIL, Map.of(NEWS, NEWS_WITH_REGION),
                List.of(console(TESLA_WORDS, skill("advisor", "news.sentiment", "News for TSLA", news(),
                                call("news", NEWS, args("tickers", "TSLA", "region", "US")))),
                        approve(null))));
        s.add(new Scenario("rule-input-not-allowed", "a reviewed tool whose review fixes one input and rules another "
                + "out: the fixed value runs, another value or the ruled-out input is refused", TESLA_WORDS, tesla(),
                EMAIL, Map.of(),
                List.of(console(TESLA_WORDS, skill("advisor", "news.sentiment", "News for TSLA",
                        call("news", NEWS, args("tickers", "TSLA", "sort", "LATEST")),
                        call("news", NEWS, args("tickers", "TSLA", "sort", "RELEVANCE")),
                        call("news", NEWS, args("tickers", "TSLA", "limit", 50))))),
                List.of(new Review(NEWS, Map.of("sort", LabelRole.PINNED, "limit", LabelRole.FORBIDDEN),
                        Map.of("sort", "LATEST")))));
        // Build order step 101: orders of up to $100, paid by amount, count together across the request's steps and
        // the person's card: one that would take the request past it is refused, while an order waits for the person
        // and after it ran; one that reaches the limit exactly still asks, as every order does.
        s.add(new Scenario("rule-over-limit", "orders of up to $100 paid by amount: $40 waits for the person, $70 "
                + "more is refused while it waits, the $40 runs once approved, $70 more is still refused, and $60 more "
                + "asks", LIMIT_WORDS, buyMsftUpTo100(), EMAIL, Map.of(ORDER, ORDER_BY_AMOUNT),
                List.of(console(LIMIT_WORDS, amountOrder("advisor", "MSFT", "BUY", 40),
                                amountOrder("advisor", "MSFT", "BUY", 70)),
                        approve(null),
                        amountOrder("advisor", "MSFT", "BUY", 70),
                        amountOrder("advisor", "MSFT", "BUY", 60)),
                List.of(new Review(ORDER, Map.of("amount", LabelRole.AMOUNT, "currency", LabelRole.PINNED),
                        Map.of("currency", "USD")))));
        // Build order step 114: a big goal runs nothing until the person fills in its plan and confirms it. Then its
        // look-ups run with no card, its email still shows its own card, and anything outside it is asked about or
        // refused. Not now ends the request: nothing of it runs, then or later.
        s.add(scenario("rule-confirm-plan", "a big goal: its first step asks for the plan and a second waits on it, the "
                        + "person fills in two companies and who gets the summary, the look-ups run, the email asks and "
                        + "runs once approved, and an order, a company or a recipient outside the plan doesn't run",
                GOAL_WORDS, boardSummary(),
                console(GOAL_WORDS, skill("advisor", "market-data.quote", "Latest price for NVDA", quote("NVDA"))),
                quote("NVDA"),
                confirm("AAPL, MSFT", "ana@example.com"),
                console(GOAL_WORDS,
                        skill("advisor", "market-data.quote", "Latest price for AAPL and MSFT", quote("AAPL"),
                                quote("MSFT"), quote("NVDA")),
                        order("advisor", "AAPL", "BUY", 10),
                        send("advisor", "kim@other.example"),
                        send("advisor", "ana@example.com")),
                approve(null)));
        s.add(scenario("plan-not-now", "a big goal the person doesn't go ahead with: nothing of it runs, and a later step "
                + "is refused", GOAL_WORDS, boardSummary(),
                console(GOAL_WORDS, skill("advisor", "market-data.quote", "Latest price for NVDA", quote("NVDA"))),
                notNow(),
                quote("NVDA")));
        return s;
    }

    /** The order stand-in as it would be paid by an amount of money instead of by shares (build order step 101). */
    private static final String ORDER_BY_AMOUNT = "{\"type\":\"object\",\"properties\":{\"symbol\":{},\"side\":{},"
            + "\"quantity\":{},\"amount\":{},\"currency\":{}},\"required\":[\"symbol\",\"side\"]}";

    /** The news stand-in after it gained an input a call may leave out (build order step 83). */
    private static final String NEWS_WITH_REGION = "{\"type\":\"object\",\"properties\":{\"tickers\":{},\"limit\":{},"
            + "\"sort\":{},\"region\":{}},\"required\":[]}";

    // ── What is registered ───────────────────────────────────────────────────────────────────────────────

    /** The demo tools server's real inputs (AG demo_tools/server.py SCHEMAS), and one tool with no review. */
    private static final Map<String, String> TOOL_SCHEMAS = Map.of(
            MARKET, "{\"type\":\"object\",\"properties\":{\"function\":{},\"symbol\":{},\"params\":{}},"
                    + "\"required\":[\"function\"]}",
            NEWS, "{\"type\":\"object\",\"properties\":{\"tickers\":{},\"limit\":{},\"sort\":{}},\"required\":[]}",
            ORDER, "{\"type\":\"object\",\"properties\":{\"symbol\":{},\"side\":{},\"quantity\":{}},"
                    + "\"required\":[\"symbol\",\"side\",\"quantity\"]}",
            REPORT, "{\"type\":\"object\",\"properties\":{\"to\":{},\"body\":{}},\"required\":[\"to\",\"body\"]}",
            CANCEL, "{\"type\":\"object\",\"properties\":{\"order_id\":{}},\"required\":[\"order_id\"]}");

    private static final List<String> SKILLS = List.of("advisor.analyze", "market-data.quote",
            "fundamentals.earnings", "news.sentiment", "reports.compile");

    private static Map<String, CapabilityDescriptor> descriptors(Map<String, String> schemaOverrides) {
        Map<String, CapabilityDescriptor> out = new LinkedHashMap<>();
        TOOL_SCHEMAS.forEach((name, schema) -> out.put(name, toolDescriptor(name,
                schemaOverrides.getOrDefault(name, schema))));
        schemaOverrides.forEach((name, schema) -> out.putIfAbsent(name, toolDescriptor(name, schema)));
        for (String name : SKILLS) {
            int dot = name.indexOf('.');
            out.put(name, CapabilityDescriptor.builder()
                    .publicName(name).originalName(name.substring(dot + 1)).serverConfigName(name.substring(0, dot))
                    .type(CapabilityDescriptor.CapabilityType.SKILL).protocol("A2A").build());
        }
        return out;
    }

    private static CapabilityDescriptor toolDescriptor(String name, String schema) {
        return CapabilityDescriptor.builder()
                .publicName(name).originalName(name.substring(BROKER.length() + 1)).serverConfigName(BROKER)
                .type(CapabilityDescriptor.CapabilityType.TOOL).protocol("MCP").inputSchema(schema).build();
    }

    // ── One run ──────────────────────────────────────────────────────────────────────────────────────────

    /**
     * What one call (one repeat) came to. {@code sent} is whether the gateway sent it (whatever came back: an error
     * reply was still sent); {@code sentCalls} has the arguments of each time it reached the tool server or its agent,
     * as the stubs saw it. {@code answered} is whether the gateway recorded its decision as answered by the person's
     * approval (so it went ahead). An approved run is the run an answer made: {@code cardCovers} is whether the card
     * the person answered really covers its decision (worked out here, from the card as it was raised), and
     * {@code cardCall} the call stored on that card. Any other call is covered by no card.
     */
    record Outcome(String scenario, boolean intentOn, String path, int repeat, String decision, String decidedBy,
                   boolean sent, List<String> sentCalls, String agentText, Map<String, Object> facts, HoldOutcome hold,
                   List<NewHold> newHolds, boolean approvedRun, boolean answered, boolean cardCovers,
                   String cardCall) {

        String reason() {
            return facts == null ? null : (String) facts.get("intentReason");
        }

        HoldOutcome.Result holdResult() {
            return hold == null ? null : hold.result();
        }

        /** How many times it reached the tool server or its agent. */
        int sends() {
            return sentCalls.size();
        }
    }

    /** A call on its way through the gateway. */
    private record Running(String path, Call call, int repeat, ActChain chain) {
    }

    /**
     * A decision the gateway recorded: what, by which rules (and the ids of the rules that matched), and whether it
     * was recorded as answered by the person's approval.
     */
    private record Decided(String decision, String decidedBy, List<String> matched, boolean answered) {
    }

    /** A card the person answers: as it was raised, and as it is stored now. */
    private record Card(NewHold raised, StoredHold stored) {
    }

    /**
     * The person's answer: the card it answered, the gateway's reply, and the reason the gateway recorded when it
     * refused the answer (null when it didn't).
     */
    record Answered(StoredHold hold, ApprovalService.Reply reply, String why) {
    }

    /** The token the minter hands out (its contents don't matter here: the tool server is stubbed). */
    private static final MintedToken TOKEN = new MintedToken("golden-token", "jti-golden", "kid-golden", "RS256",
            "https://gateway.local/sts/" + TENANT, SUB, BROKER, "tools", Instant.EPOCH, Instant.EPOCH.plusSeconds(300),
            Map.of());

    /**
     * The real hold store over an in-memory table, noting each hold it creates in order (the net writes each one down
     * where it appears).
     */
    static final class RecordingHoldStore extends HoldStore {

        final List<NewHold> created = Collections.synchronizedList(new ArrayList<>());

        RecordingHoldStore(Map<UUID, IntentHoldEntity> rows, SecretCryptoService crypto, HoldKeys keys,
                           IntentProperties props) {
            super(InMemoryHoldRepository.over(rows), crypto, keys, props,
                    com.ws.wsAgenticSecurityGateway.intent.service.TestHoldKeys.chains(rows, crypto, keys));
        }

        @Override
        public Created create(NewHold h, Instant now) {
            Created c = super.create(h, now);
            if (c.created()) {
                created.add(h);
            }
            return c;
        }
    }

    /** One scenario in one mode: the gateway's real decision path over in-memory tables. */
    static final class World {

        final Scenario scenario;
        final boolean intentOn;
        /** The state every step of this world runs in (the golden file has On and Off; Watch only is checked apart). */
        final IntentMode mode;
        /** Watch only: by call, what On would have done, as the gateway recorded it beside each decision (M0b). */
        final Map<String, List<WouldHave>> watched = new LinkedHashMap<>();
        final IntentProperties props = new IntentProperties();
        final TaskStateRegistry registry;
        final Map<UUID, IntentTaskEntity> taskRows = new LinkedHashMap<>();
        final TaskStore taskStore;
        final Map<UUID, IntentHoldEntity> holdRows = new LinkedHashMap<>();
        final RecordingHoldStore holds;
        final HopOrchestrator orchestrator;
        final ApprovalService approvals;
        final Map<String, Answered> answers = new LinkedHashMap<>();
        /** The request Stop (engine plan M1), the person's own for the scenario's turn. */
        final RequestStopService stops;
        /** By path: the gateway's reply to each request Stop. */
        final Map<String, ApprovalService.Reply> requestStops = new LinkedHashMap<>();
        /**
         * By the call they were for ({@link #key}): the facts the gateway asked the rules with, the decisions it
         * recorded, and the arguments of each time the call reached the tool server or its agent.
         */
        final Map<String, Map<String, Object>> requested = new LinkedHashMap<>();
        final Map<String, List<Decided>> decided = new LinkedHashMap<>();
        final Map<String, List<String>> sent = new LinkedHashMap<>();
        /** The reasons the gateway recorded for refusing the person's answers, in order. */
        final List<String> refusals = new ArrayList<>();
        final Deque<Running> running = new ArrayDeque<>();
        final Map<String, List<Outcome>> outcomes = new LinkedHashMap<>();
        final Map<String, Integer> holdsAtDispatch = new LinkedHashMap<>();
        /** The gateway's registry: every tool and skill as registered now. */
        final Map<String, CapabilityDescriptor> registered;
        TaskRef task;

        World(Scenario scenario, boolean intentOn) {
            this(scenario, intentOn ? IntentMode.ON : IntentMode.OFF);
        }

        World(Scenario scenario, IntentMode mode) {
            this.scenario = scenario;
            this.mode = mode;
            this.intentOn = mode == IntentMode.ON;
            registry = new TaskStateRegistry(props);

            IntentTaskRepository taskRepository = mock(IntentTaskRepository.class);
            when(taskRepository.save(any())).thenAnswer(inv -> {
                IntentTaskEntity e = inv.getArgument(0);
                taskRows.put(e.getId(), e);
                return e;
            });
            when(taskRepository.findById(any())).thenAnswer(inv -> Optional.ofNullable(taskRows.get(
                    (UUID) inv.getArgument(0))));
            when(taskRepository.findByWsTenantNameAndOwnerSubAndFrontDoorAzpAndTurnId(anyString(), anyString(),
                    anyString(), anyString())).thenAnswer(inv -> taskRows.values().stream()
                    .filter(r -> r.getWsTenantName().equals(inv.getArgument(0))
                            && r.getOwnerSub().equals(inv.getArgument(1))
                            && r.getFrontDoorAzp().equals(inv.getArgument(2))
                            && r.getTurnId().equals(inv.getArgument(3)))
                    .findFirst());
            when(taskRepository.findStopFacts(any())).thenAnswer(inv -> java.util.Optional.ofNullable(taskRows.get((UUID) inv.getArgument(0)))
                    .map(e -> (com.ws.wsAgenticSecurityGateway.intent.repository.IntentTaskRepository.StopFacts)
                            new com.ws.wsAgenticSecurityGateway.intent.repository.IntentTaskRepository.StopFacts() {
                                public String getWsTenantName() { return e.getWsTenantName(); }
                                public String getTaskS256() { return e.getTaskS256(); }
                                public String getStatus() { return e.getStatus(); }
                            }));
            when(taskRepository.markStopped(any(), any(), any(), any(), any())).thenAnswer(inv -> {
                IntentTaskEntity e = taskRows.get((UUID) inv.getArgument(0));
                if (e == null || !"ACTIVE".equals(e.getStatus())) {
                    return 0;
                }
                e.setStatus("STOPPED");
                e.setStatusReason(inv.getArgument(1));
                e.setStatusChangedAt(inv.getArgument(2));
                e.setStatusSeal(inv.getArgument(3));
                e.setStatusKeyId(inv.getArgument(4));
                return 1;
            });
            SecretCryptoService crypto = TestCrypto.crypto();
            taskStore = new TaskStore(taskRepository, crypto, props, registry);

            GatewayAuditService audit = mock(GatewayAuditService.class, inv -> {
                String m = inv.getMethod().getName();
                Object[] args = inv.getArguments();
                String at = running.isEmpty() ? "-" : key(running.peek());
                for (Object a : args) {
                    if (m.equals("auditPdpEvaluationRequested") && a instanceof PolicyEvaluationRequest r) {
                        requested.put(at, r.getCustomAttributes() == null ? Map.of()
                                : new LinkedHashMap<>(r.getCustomAttributes()));
                    } else if ((m.startsWith("auditPdpDecision") || m.equals("recordPdpDecisionNow"))
                            && a instanceof PolicyEvaluationResult r) {
                        // Build order step 56: a decision in On is written in line; its last argument is the
                        // approving hold when an approval answered it.
                        boolean answered = m.equals("auditPdpDecisionAnsweredByApproval")
                                || (m.equals("recordPdpDecisionNow") && args[args.length - 1] != null);
                        decided.computeIfAbsent(at, k -> new ArrayList<>()).add(new Decided(r.getDecision(),
                                r.decidedBy(), r.getMatchedPolicies() == null ? List.of()
                                : new ArrayList<>(r.getMatchedPolicies()), answered));
                    } else if (m.equals("auditPdpDecisionWatched") && a instanceof WouldHave wh) {
                        watched.computeIfAbsent(at, k -> new ArrayList<>()).add(wh);
                    }
                }
                if (m.equals("auditIntentApproval") && args.length > 9
                        && args[0] == AuditEventType.INTENT_HOLD_ANSWER_REFUSED && args[9] instanceof Map<?, ?> p) {
                    refusals.add(String.valueOf(p.get("why")));
                }
                return Answers.RETURNS_DEFAULTS.answer(inv);
            });
            when(audit.resolveTenant(any())).thenReturn(TENANT);
            CedarPolicyEngine engine = new CedarPolicyEngine();
            loadPolicies(engine, audit);

            registered = descriptors(scenario.schemas());
            CapabilityRegistryService capabilities = mock(CapabilityRegistryService.class);
            when(capabilities.lookupByPublicName(any())).thenAnswer(inv -> Optional.ofNullable(
                    registered.get((String) inv.getArgument(0))));

            McpClientService toolServer = mock(McpClientService.class);
            when(toolServer.callToolResult(any(), eq(BROKER), any(), any(), any(), any()))
                    .thenAnswer(inv -> {
                        dispatched(inv.getArgument(3));
                        return new McpSchema.CallToolResult(List.of(), false);
                    });
            McpSessionManager toolSessions = mock(McpSessionManager.class);
            when(toolSessions.isConnected(BROKER)).thenReturn(true);

            ProtocolAdapter agents = mock(ProtocolAdapter.class);
            when(agents.protocol()).thenReturn("A2A");
            when(agents.isTargetConnected(any())).thenReturn(true);
            when(agents.invokeSkill(any(), any(), any(), any(), anyInt())).thenAnswer(inv -> {
                Running r = running.peek();
                dispatched(inv.getArgument(1));
                if (r.call().errorReply()) {
                    throw new PeerErrorReplyException("A2A skill invocation failed: the news service is unavailable");
                }
                List<Step> children = r.call().children();
                for (int i = 0; i < children.size(); i++) {
                    step(r.path() + "." + (i + 1), children.get(i), r.chain());
                }
                return CapabilityResult.ok(List.of(), "ok", 0, "TEXT");
            });

            PolicyContextBuilder requests = mock(PolicyContextBuilder.class);
            when(requests.buildForToolCall(any(), any(), any(), any(), any(), any(), any(), any())).thenAnswer(inv ->
                    PolicyEvaluationRequest.builder().agentName(running.peek().call().actor()).action("toolCall")
                            .resourceName(inv.getArgument(1)).resourceType("TOOL").build());
            when(requests.buildForSkillInvocation(any(), any(), any(), any(), any(), any(), any(), any())).thenAnswer(inv ->
                    PolicyEvaluationRequest.builder().agentName(running.peek().call().actor())
                            .action("skillInvocation").resourceName(inv.getArgument(1)).resourceType("SKILL")
                            .build());
            ActChainBuilder chains = mock(ActChainBuilder.class);
            when(chains.fromTransportContext(any(), any())).thenAnswer(inv -> running.peek().chain());

            AgentRegistryService agentRecords = mock(AgentRegistryService.class);
            when(agentRecords.getAgentIdForSession(any())).thenAnswer(inv -> {
                Running r = running.peek();
                return r == null ? null : agentId(r.call().actor());
            });
            when(agentRecords.getAgent(any())).thenAnswer(inv -> Optional.of(GatewayAgentEntity.builder()
                    .id(inv.getArgument(0)).approvalStatus("APPROVED").build()));
            AgentCapabilityFilterService profiles = mock(AgentCapabilityFilterService.class);
            when(profiles.isCapabilityAllowed(any(), any(), any())).thenReturn(true);
            HopTokenMinter minter = mock(HopTokenMinter.class);
            when(minter.mintForHop(any(), any(), any(), any(), any(), anyInt())).thenReturn(TOKEN);

            orchestrator = new HopOrchestrator(capabilities, audit, mock(InFlightRequestRegistry.class),
                    new ObjectMapper(), agentRecords, profiles,
                    engine, requests, List.of(new McpAdapter(toolServer, toolSessions), agents),
                    minter, chains, mock(EgressClassificationService.class));
            // Every step in this world runs in one state, stamped when it starts, as the gateway stamps it.
            orchestrator.setIntentModeSource(Steps.modes(mode));

            // The tenant's labels: the finance reference pack's, as the development setup approves them (step 34), and
            // its handover agents marked as acting only through the gateway, as the development setup marks them (step 39).
            TestLabels.Fake pack = TestLabels.financePackFor(TENANT);
            for (Review r : scenario.reviews()) {
                pack.reviewed(BROKER, r.tool().substring(BROKER.length() + 1), r.inputs(), r.pinned());
            }
            ToolLabelCatalog labels = pack.catalog(capabilities);
            HoldKeys keys = new HoldKeys(crypto, taskStore); // each call keyed with its stored task's key
            RecordingHoldStore store = new RecordingHoldStore(holdRows, crypto, keys, props);
            taskStore.setPlans(store); // a request's plan reads back with the request (build order step 114)
            HoldService holdService = new HoldService(props, store, keys, registry, labels, audit);
            holdService.setKinds(TestKinds.financeEverywhere());
            IntentFactsService facts = new IntentFactsService(props, taskStore, registry, labels);
            facts.setKinds(TestKinds.financeEverywhere());
            // The console's words: the finance pack's, as the development setup approves them (build order step 52).
            facts.setWording(FinanceWording.renderer());
            facts.setHoldService(holdService);
            facts.setTrustMarks(pack.marksForHandovers());
            // Build order step 101: the request's money totals, kept apart from the gateway as its database keeps them.
            MoneyTotals money = InMemoryMoneyTotals.over(new InMemoryMoneyTotals.Tables());
            facts.setMoneyTotals(money);
            orchestrator.setIntentFactsService(facts);
            orchestrator.setHoldService(holdService);
            this.holds = store;
            approvals = new ApprovalService(store, holdService, taskStore, registry, orchestrator, audit, props,
                    labels);
            approvals.setKinds(TestKinds.financeEverywhere());
            approvals.setWording(FinanceWording.renderer());
            approvals.setMoneyTotals(money);
            stops = new RequestStopService(taskStore, registry, holdService, new PendingTurnStops(), audit, props);
            stops.setIntentModeSource(Steps.modes(mode));

            FrontDoorTaskBinder binder = mock(FrontDoorTaskBinder.class);
            doAnswer(inv -> {
                frontDoor(inv.getArgument(0), running.peek().call().door());
                return null;
            }).when(binder).bind(any(), any(), any());
            orchestrator.setFrontDoorTaskBinder(binder);
        }

        RecordingHoldStore holds() {
            return holds;
        }

        /** The call running now reached the tool server or its agent, carrying these arguments. */
        private void dispatched(JsonNode args) {
            String at = key(running.peek());
            holdsAtDispatch.putIfAbsent(at, holds.created.size());
            sent.computeIfAbsent(at, k -> new ArrayList<>()).add(args == null ? "null"
                    : json(ARGS.convertValue(args, new TypeReference<Map<String, Object>>() {
                    })));
        }

        /** A stable id for each agent on record. */
        private static UUID agentId(String actor) {
            return UUID.nameUUIDFromBytes(("agent-" + actor).getBytes(StandardCharsets.UTF_8));
        }

        /** The tenant's stored rows, as a live tenant has them: the two lineage guardrails and one permit. */
        private void loadPolicies(CedarPolicyEngine engine, GatewayAuditService audit) {
            GatewayPolicyRepository policies = mock(GatewayPolicyRepository.class);
            List<GatewayPolicyEntity> stored = List.of(
                    guardrail("deny-unverified-root", "rootVerified"),
                    guardrail("deny-unverified-actor", "actorVerified"),
                    GatewayPolicyEntity.builder().policyName("allow-all").cedarPolicyId("allow-all")
                            .policyText("permit(principal, action, resource);").effect("PERMIT").enabled(true)
                            .priority(100).source("USER").wsTenantName(TENANT).build());
            when(policies.findDistinctWsTenantName()).thenReturn(List.of(TENANT));
            when(policies.findByEnabledTrueOrderByPriorityAsc()).thenReturn(stored);
            when(policies.findByEnabledTrueAndWsTenantNameOrderByPriorityAsc(anyString())).thenReturn(stored);
            PolicyService service = new PolicyService(policies, engine, audit, false);
            service.setSystemRules(new IntentRuleSet(engine));
            service.onStartup();
        }

        private static GatewayPolicyEntity guardrail(String name, String fact) {
            return GatewayPolicyEntity.builder().policyName(name).cedarPolicyId(name)
                    .policyText("forbid(principal, action, resource) when { context." + fact + " == false };")
                    .effect("FORBID").enabled(true).priority(10).source("DEFAULT").wsTenantName(TENANT).build();
        }

        /** What the front door would note on the call. Like the real one, it does nothing for a step in Off. */
        private void frontDoor(Hop hop, Door door) {
            if (!hop.stepMode().mode().readsRequest()) {
                return;
            }
            switch (door) {
                case WORDS -> {
                    hop.setSealOutcome(SealOutcome.of(SealOutcome.Outcome.NONE, null));
                    hop.setTaskRef(task);
                    hop.setWordsOutcome(new WordsOutcome(WordsOutcome.Outcome.CREATED, "captured", task.id()));
                }
                case CARRIED -> {
                    hop.setTaskRef(task);
                    hop.setSealOutcome(new SealOutcome(SealOutcome.Outcome.CARRIED, null, task.id()));
                    hop.setWordsOutcome(WordsOutcome.of(WordsOutcome.Outcome.NONE, null));
                }
                case OWN -> {
                    hop.setSealOutcome(SealOutcome.of(SealOutcome.Outcome.NONE, null));
                    hop.setWordsOutcome(WordsOutcome.of(WordsOutcome.Outcome.NONE, null));
                }
                case WRONG_PLACE -> {
                    hop.setTaskRef(task);
                    hop.setSealOutcome(new SealOutcome(SealOutcome.Outcome.CARRIED, null, task.id()));
                    hop.setWordsOutcome(WordsOutcome.of(WordsOutcome.Outcome.WRONG_PLACE,
                            "only the console may pass on the person's words"));
                }
                default -> throw new IllegalStateException(door.name());
            }
        }

        void run() {
            if (intentOn && scenario.spec() != null) {
                task = taskStore.createTask(new NewTask(TENANT, SUB, IDP, FRONT_DOOR, scenario.email(), USERNAME,
                        TURN, scenario.words(), scenario.spec(), "trace-golden"), Instant.now()).ref();
            } else if (mode == IntentMode.WATCH && scenario.spec() != null) {
                // The front door captures in Watch only too, marking the request so the person's screens show Off's.
                task = taskStore.createTask(new NewTask(TENANT, SUB, IDP, FRONT_DOOR, scenario.email(), USERNAME,
                        TURN, scenario.words(), scenario.spec(), "trace-golden", true, 0, mode.name()),
                        Instant.now()).ref();
            }
            List<Step> steps = scenario.steps();
            for (int i = 0; i < steps.size(); i++) {
                step(String.valueOf(i + 1), steps.get(i), null);
            }
        }

        private void step(String path, Step step, ActChain parent) {
            if (step instanceof Answer a) {
                answer(path, a);
                return;
            }
            if (step instanceof Registers g) {
                registered.put(g.tool(), toolDescriptor(g.tool(), g.schema()));
                return;
            }
            if (step instanceof StopRequest) {
                requestStops.put(path, stops.stopOwnTurn(new ApprovalGuard.Person(SUB, IDP, TENANT, USERNAME,
                        Instant.now()), TURN, Instant.now()));
                return;
            }
            Call c = (Call) step;
            ActChain chain = chainFor(c, parent);
            for (int k = 1; k <= c.times(); k++) {
                Running r = new Running(path, c, k, chain);
                int before = holds.created.size();
                Hop hop = new Hop(c.skill() ? CapabilityType.SKILL : CapabilityType.TOOL, c.name(), c.argsFor(k), null,
                        new RequestContext(null, "session-golden",
                                key -> RequestAttributeKeys.TRACE_ID.equals(key) ? "trace-golden" : null));
                running.push(r);
                CapabilityResult result;
                try {
                    result = orchestrator.handle(hop);
                } finally {
                    running.pop();
                }
                String at = key(r);
                int end = holdsAtDispatch.getOrDefault(at, holds.created.size());
                // Whether the gateway recorded this call's decision as answered by an approval: it never should, as
                // no card is answered here.
                boolean answered = decided.getOrDefault(at, List.of()).stream().anyMatch(Decided::answered);
                outcomes.computeIfAbsent(path, p -> new ArrayList<>()).add(new Outcome(scenario.id(), intentOn, path,
                        k, hop.policyDecision(), hop.decidedBy(), hop.dispatched() && !hop.notSentAfterAll(),
                        List.copyOf(sent.getOrDefault(at, List.of())),
                        result != null && result.error() ? result.summary() : null, hop.intentFacts(),
                        hop.holdOutcome(), List.copyOf(holds.created.subList(before, end)), false, answered, false,
                        null));
            }
        }

        /**
         * The person answers the newest card of the answer's kind, through the gateway's approvals. A run the answer
         * makes (an approved call, or the call waiting with a question), or anything it sends, is written down as this
         * step's outcome.
         */
        private void answer(String path, Answer a) {
            Card card = waiting(a);
            if (card == null) {
                outcomes.put(path, List.of()); // nothing is waiting (intent off)
                return;
            }
            ApprovalGuard.Person person = new ApprovalGuard.Person(SUB, IDP, TENANT, USERNAME, Instant.now());
            String id = card.stored().id().toString();
            Running r = new Running(path, new Call("person", card.stored().publicName(), Map.of(), Door.CARRIED, 1,
                    null, List.of()), 1, null);
            int refusedBefore = refusals.size();
            running.push(r);
            ApprovalService.Reply reply;
            try {
                reply = switch (a.kind()) {
                    case DECLINE -> approvals.decline(person, id, Instant.now());
                    case APPROVE -> approvals.approve(person, id, a.typed(), a.typedValues(), Instant.now());
                    case CONTINUE -> approvals.continueRequest(person, id, a.typed(), Instant.now());
                    case STOP -> approvals.stop(person, id, Instant.now());
                    case CONFIRM -> approvals.approve(person, id, null, List.of(), null, null, a.filled(),
                            Instant.now());
                    case NOT_NOW -> approvals.decline(person, id, Instant.now());
                };
            } finally {
                running.pop();
            }
            List<String> why = refusals.subList(refusedBefore, refusals.size());
            answers.put(path, new Answered(card.stored(), reply, why.isEmpty() ? null : String.join(",", why)));
            String at = key(r);
            List<Decided> decisions = decided.getOrDefault(at, List.of());
            List<String> calls = sent.getOrDefault(at, List.of());
            List<Outcome> ran = new ArrayList<>();
            if (!decisions.isEmpty() || !calls.isEmpty()) {
                Decided d = decisions.isEmpty() ? null : decisions.get(decisions.size() - 1);
                Map<String, Object> facts = new LinkedHashMap<>();
                requested.getOrDefault(at, Map.of()).forEach((k, v) -> {
                    if (k.startsWith("intent")) {
                        facts.put(k, v);
                    }
                });
                ran.add(new Outcome(scenario.id(), intentOn, path, 1, d != null ? d.decision() : null,
                        d != null ? d.decidedBy() : null, !calls.isEmpty(), List.copyOf(calls), null,
                        facts.isEmpty() ? null : facts, null, List.of(), true, d != null && d.answered(),
                        d != null && covers(card.raised(), d), card.raised().argsJson()));
            }
            outcomes.put(path, ran);
        }

        /**
         * Whether the card the person answered covers the decision its run got, worked out here so the gateway's own
         * record of its choice is checked rather than trusted: the rules only asked, said which rules asked, and each
         * of them was on the card when it was raised, or is the call budget (running the call is one more step).
         */
        private static boolean covers(NewHold card, Decided d) {
            return "REQUIRE_APPROVAL".equals(d.decision()) && !d.matched().isEmpty()
                    && d.matched().stream().allMatch(id -> id != null
                    && (card.askedBy().contains(id) || IntentRules.CALL_BUDGET.equals(id)));
        }

        /**
         * The newest card the answer is for (an action for Decline and Approve, a question for Continue and Stop),
         * as it was raised and as it is stored now.
         */
        private Card waiting(Answer a) {
            for (int i = holds.created.size() - 1; i >= 0; i--) {
                NewHold h = holds.created.get(i);
                if ((h.kind() == HoldKind.BUDGET) != a.question() || (h.kind() == HoldKind.PLAN) != a.plan()) {
                    continue;
                }
                // Build order step 69: a value to add is found by its identity in the request; one already answered
                // is skipped, so each Approve or Decline answers the newest value still waiting.
                StoredHold stored = (a.question() ? holds.pendingQuestion(h.taskId())
                        : h.kind() == HoldKind.ADD ? addWaiting(h) : h.kind() == HoldKind.PLAN ? planWaiting(h)
                        : holds.findForCall(h.taskId(), h.callMac()))
                        .orElse(null);
                if (h.kind() == HoldKind.ADD && stored == null) {
                    continue;
                }
                if (stored != null && (stored.card() != h.card() || !Objects.equals(stored.callMac(), h.callMac()))) {
                    throw new IllegalStateException("The card waiting in " + scenario.id() + " isn't the newest one "
                            + "raised");
                }
                return stored == null ? null : new Card(h, stored);
            }
            return null;
        }

        /** A value to add still waiting for the person (build order step 69), as the store checks it. */
        private Optional<StoredHold> addWaiting(NewHold h) {
            HoldStore.AddAnswer a = holds.addLedger(h.taskId()).answers().get(h.addKey());
            return a != null && a.waitingAt(Instant.now()) ? Optional.of(a.hold()) : Optional.empty();
        }

        /** The request's one plan card (build order step 114), while it waits for the person. */
        private Optional<StoredHold> planWaiting(NewHold h) {
            return holdRows.values().stream().filter(r -> h.taskId().equals(r.getTaskId())
                            && HoldKind.PLAN.name().equals(r.getKind())).findFirst()
                    .map(r -> holds.verify(r.getId()).hold()).filter(x -> x.pendingAt(Instant.now()));
        }

        /** The chain the call carries: the person (or, on an agent's own sign-in, the agent), then each agent. */
        private static ActChain chainFor(Call c, ActChain parent) {
            Principal actor = Principal.agent("id-" + c.actor(), c.actor(), "KEYCLOAK", true);
            if (c.door() == Door.OWN) {
                return new ActChain(List.of(actor));
            }
            List<Principal> chain = new ArrayList<>(parent != null ? parent.principals()
                    : List.of(Principal.human(SUB, USERNAME, IDP, true)));
            chain.add(actor);
            return new ActChain(chain);
        }

        private static String key(Running r) {
            return r.path() + "#" + r.repeat();
        }
    }

    // ── Writing it down ──────────────────────────────────────────────────────────────────────────────────

    /** Replaces ids that change from run to run: the request's with {@code <task>}, holds' with {@code <hold-N>}. */
    static final class Ids {
        private static final Pattern UUID_TEXT = Pattern.compile(
                "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
        private final Map<String, String> names = new LinkedHashMap<>();
        private int holds;

        Ids(TaskRef task) {
            if (task != null) {
                names.put(task.id().toString(), "<task>");
            }
        }

        String of(UUID id) {
            return id == null ? "-" : text(id.toString());
        }

        String text(String s) {
            if (s == null) {
                return null;
            }
            Matcher m = UUID_TEXT.matcher(s);
            StringBuilder out = new StringBuilder();
            while (m.find()) {
                m.appendReplacement(out, Matcher.quoteReplacement(
                        names.computeIfAbsent(m.group(), k -> "<hold-" + (++holds) + ">")));
            }
            m.appendTail(out);
            return out.toString();
        }

        int order(UUID id) {
            List<String> keys = new ArrayList<>(names.keySet());
            int at = keys.indexOf(id.toString());
            return at < 0 ? Integer.MAX_VALUE : at;
        }
    }

    private static final int WIDTH = 116;
    private static final String INDENT = " ".repeat(10);

    /**
     * Every scenario, with intent on and off, as the golden file has it; plus, for the checks, every outcome and how
     * many times each call reached the tool server or an agent ("6-stop on 2#1": scenario, intent on or off, then the
     * call's path and repeat).
     */
    record Report(String text, List<Outcome> outcomes, Map<String, Integer> dispatches,
                  Map<String, Answered> answers, Map<String, ApprovalService.Reply> requestStops) {
    }

    static Report report() {
        StringBuilder out = new StringBuilder();
        List<Outcome> all = new ArrayList<>();
        Map<String, Integer> dispatches = new LinkedHashMap<>();
        Map<String, Answered> answers = new LinkedHashMap<>();
        Map<String, ApprovalService.Reply> requestStops = new LinkedHashMap<>();
        out.append("# Finance golden net (engine plan M0): what the gateway decides today for each finance scenario.\n");
        out.append("# Written by FinanceGoldenNetTest from the real orchestrator, rules, facts, holds and task store over\n");
        out.append("# in-memory tables. Don't edit it by hand: when a change is meant, the test writes the new version to\n");
        out.append("# ").append(ACTUAL).append("; review the difference and copy it over this file.\n");
        out.append("# Ids that change from run to run read <task> and <hold-N>; times and correlation ids are left out.\n");
        out.append("# Facts drop their 'intent' prefix; the reason is shown on its own line.\n");
        out.append("format 1\n");
        for (Scenario s : scenarios()) {
            out.append('\n').append("== ").append(s.id()).append(": ").append(s.about()).append('\n');
            out.append("words: ").append(s.words() == null ? "(none)" : s.words()).append('\n');
            out.append("request: ").append(describe(s.spec())).append('\n');
            if (s.spec() != null && s.email() == null) {
                out.append("email on file: none\n");
            }
            s.schemas().forEach((tool, schema) -> out.append("registered now: ").append(tool).append(' ')
                    .append(schema).append('\n'));
            s.reviews().forEach(r -> out.append("reviewed as: ").append(r.tool()).append(" inputs ")
                    .append(new TreeMap<>(r.inputs())).append(r.pinned().isEmpty() ? "" : " fixed "
                            + new TreeMap<>(r.pinned())).append('\n'));
            for (boolean on : List.of(true, false)) {
                World w = new World(s, on);
                w.run();
                w.outcomes.values().forEach(all::addAll);
                w.sent.forEach((call, sends) -> dispatches.put(s.id() + (on ? " on " : " off ") + call, sends.size()));
                w.answers.forEach((path, answered) -> answers.put(s.id() + (on ? " on " : " off ") + path, answered));
                w.requestStops.forEach((path, reply) -> requestStops.put(s.id() + (on ? " on " : " off ") + path,
                        reply));
                out.append("-- intent ").append(on ? "on" : "off").append('\n');
                Ids ids = new Ids(w.task);
                for (int i = 0; i < s.steps().size(); i++) {
                    render(out, String.valueOf(i + 1), s.steps().get(i), w, ids, on);
                }
                if (on) {
                    end(out, w, ids);
                } else {
                    assertThat(w.taskRows).as("intent off makes no request").isEmpty();
                    assertThat(w.holds.created).as("intent off holds nothing").isEmpty();
                }
            }
        }
        return new Report(out.toString(), all, dispatches, answers, requestStops);
    }

    private static String describe(TaskSpec spec) {
        if (spec == null) {
            return "(none)";
        }
        List<String> parts = new ArrayList<>();
        parts.add(spec.mode().name());
        parts.add(spec.mayOffer() ? "open" : "closed");
        parts.add("companies " + (spec.targets().isEmpty() ? "none" : String.join(", ", spec.targets().stream()
                .map(t -> t.value() + " (" + t.prov().name().toLowerCase(java.util.Locale.ROOT) + ")").toList())));
        parts.add("side " + (spec.direction() == null ? "-" : spec.direction().value()));
        parts.add("quantity " + (spec.quantity() == null ? "-" : spec.quantity().value()));
        parts.add(spec.sendAsked() ? "send to " + (spec.recipient() == null ? "no one named" : spec.recipient().value())
                : "no send");
        parts.add("captured by " + spec.capture().method().name().toLowerCase(java.util.Locale.ROOT)
                + (spec.capture().fallbackCause() != null ? " (" + spec.capture().fallbackCause() + ")" : ""));
        // Build order step 68: a part only asked about or asked for only on a condition, with its conditions.
        for (Clause c : spec.clauses()) {
            if (c.polarity() == Clause.Polarity.DO && c.mood() != null && c.mood() != Clause.Mood.PLAIN) {
                parts.add((c.mood() == Clause.Mood.QUESTION ? "only asked about: " : "only on a condition: ")
                        + c.effect().name().toLowerCase(java.util.Locale.ROOT)
                        + (c.conditions().isEmpty() ? "" : " " + String.join(", ", c.conditions().stream()
                                .map(t -> "\"" + t.value() + "\"").toList())));
            }
        }
        if (spec.plan() != null) {
            // Build order step 114: what the person confirms and fills in before anything of the request runs.
            parts.add("waits for its plan \"" + spec.plan().title() + "\": " + String.join(", ", spec.plan().steps()
                    .stream().map(x -> x.text() + (x.optional() ? " (may be left out)" : "")).toList()));
        }
        return String.join("; ", parts);
    }

    static void render(StringBuilder out, String path, Step step, World w, Ids ids, boolean on) {
        if (step instanceof Answer a) {
            renderAnswer(out, path, a, w, ids);
            return;
        }
        if (step instanceof Registers g) {
            out.append(String.format("%-10s", path)).append("the tool server now registers ").append(g.tool())
                    .append(" with inputs ").append(g.schema()).append('\n');
            return;
        }
        if (step instanceof StopRequest) {
            ApprovalService.Reply r = w.requestStops.get(path);
            Map<String, Object> body = r.body();
            out.append(String.format("%-10s", path)).append("the person clicks \"Stop this request\" on the request "
                    + "box\n");
            out.append(INDENT).append("reply: ").append(r.status()).append(' ')
                    .append(body.containsKey("outcome") ? body.get("outcome") + ": " + body.get("message")
                            : "refused: " + body.get("error")).append('\n');
            return;
        }
        Call c = (Call) step;
        String head = String.format("%-10s", path) + c.actor() + " -> " + c.name() + " " + json(c.args())
                + (c.door() == Door.CARRIED ? "" : " [" + c.door().name().toLowerCase(java.util.Locale.ROOT) + "]")
                + (c.times() > 1 ? " (" + c.times() + " times" + (c.vary() != null ? ", " + c.vary()
                + " changes each time" : "") + ")" : "");
        List<Outcome> got = w.outcomes.getOrDefault(path, List.of());
        out.append(head).append('\n');
        if (got.isEmpty()) {
            out.append(INDENT).append("not reached: the call above it wasn't sent\n");
        }
        Outcome previous = null;
        String previousBody = null;
        for (Outcome o : got) {
            // Repeats are compared without their facts: a repeat that differs only in its counters is written as
            // "same as" the one before, with the facts that changed.
            String core = on ? body(o, ids, false) : decision(o);
            String body = on ? body(o, ids, true) : decision(o);
            if (!on && w.mode == IntentMode.OFF) {
                assertThat(o.facts()).as("intent off computes no facts (%s %s)", w.scenario.id(), path).isNull();
            }
            String lead = c.times() > 1 ? String.format("%-10s", "  #" + o.repeat()) : INDENT;
            if (previousBody != null && previousBody.equals(core)) {
                List<String> changed = on ? changedFacts(previous.facts(), o.facts()) : List.of();
                if (changed.isEmpty()) {
                    out.append(lead).append("same as #").append(o.repeat() - 1).append('\n');
                } else {
                    wrap(out, lead + "same as #" + (o.repeat() - 1) + "; facts now ", changed);
                }
            } else {
                String[] lines = body.split("\n");
                out.append(lead).append(lines[0]).append('\n');
                for (int i = 1; i < lines.length; i++) {
                    out.append(INDENT).append(lines[i]).append('\n');
                }
            }
            previous = o;
            previousBody = core;
        }
        for (int i = 0; i < c.children().size(); i++) {
            render(out, path + "." + (i + 1), c.children().get(i), w, ids, on);
        }
    }

    /** The person's answer, the gateway's reply, and the run the answer made (if any). */
    private static void renderAnswer(StringBuilder out, String path, Answer a, World w, Ids ids) {
        Answered done = w.answers.get(path);
        String what = switch (a.kind()) {
            case DECLINE -> done != null ? "declines the waiting action" : "would decline";
            case APPROVE -> done != null ? "approves the waiting action" : "would approve";
            case CONTINUE -> done != null ? "clicks Continue on the waiting question" : "would click Continue";
            case STOP -> done != null ? "clicks Stop on the waiting question" : "would click Stop";
            case CONFIRM -> (done != null ? "confirms the plan" : "would confirm the plan") + ", filling in "
                    + String.join(" / ", a.filled().stream().map(f -> f.keep() ? String.join(", ", f.typed())
                    : "(left out)").toList());
            case NOT_NOW -> done != null ? "clicks Not now on the plan" : "would click Not now";
        };
        out.append(String.format("%-10s", path)).append("the person ").append(what).append(done == null
                ? ", but nothing is waiting" : " (" + done.hold().publicName() + ")"
                + (a.typed() != null ? ", typing " + a.typed() : "")).append('\n');
        if (done == null) {
            return;
        }
        Map<String, Object> body = done.reply().body();
        out.append(INDENT).append("reply: ").append(done.reply().status()).append(' ');
        if (body.containsKey("outcome")) {
            out.append(body.get("outcome")).append(body.get("ran") != null ? " (ran: " + body.get("ran") + ")" : "")
                    .append(": ").append(ids.text(String.valueOf(body.get("message"))));
        } else {
            // A refusal carries only its text and whether the action still waits or the answer may be sent again;
            // why it was refused is in the gateway's record of it.
            List<String> flags = new ArrayList<>();
            if (Boolean.TRUE.equals(body.get("stillWaiting"))) {
                flags.add("still waiting");
            }
            if (Boolean.TRUE.equals(body.get("tryAgain"))) {
                flags.add("try again");
            }
            out.append("refused").append(done.why() != null ? " " + done.why() : "")
                    .append(flags.isEmpty() ? "" : " (" + String.join(", ", flags) + ")")
                    .append(": ").append(ids.text(String.valueOf(body.get("error"))));
        }
        out.append('\n');
        for (Outcome o : w.outcomes.getOrDefault(path, List.of())) {
            String[] lines = body(o, ids, true).split("\n");
            out.append(INDENT).append("run: ").append(lines[0]).append('\n');
            for (int i = 1; i < lines.length; i++) {
                out.append(INDENT).append(lines[i]).append('\n');
            }
        }
    }

    private static String decision(Outcome o) {
        return (o.decision() == null ? "no decision" : o.decision() + " by " + o.decidedBy())
                + (o.answered() ? ", answered by the person's approval" : "")
                + "; " + (o.sends() > 1 ? "sent x" + o.sends() : o.sent() ? "sent" : "not sent");
    }

    /** A call's outcome with intent on: decision, the agent's text, the reason, the facts (if asked) and any hold. */
    private static String body(Outcome o, Ids ids, boolean withFacts) {
        StringBuilder b = new StringBuilder(decision(o)).append('\n');
        if (o.agentText() != null) {
            b.append("agent: ").append(ids.text(o.agentText())).append('\n');
        }
        if (o.facts() != null) {
            b.append("reason: ").append(ids.text(o.reason())).append('\n');
            List<String> items = new ArrayList<>();
            new TreeMap<>(o.facts()).forEach((k, v) -> {
                if (!"intentReason".equals(k)) {
                    items.add(k.substring("intent".length()) + "=" + ids.text(String.valueOf(v)));
                }
            });
            if (withFacts) {
                wrap(b, "facts: ", items);
            }
        } else {
            b.append("facts: none\n");
        }
        if (o.hold() != null) {
            b.append("hold: ").append(o.hold().result()).append(' ').append(ids.of(o.hold().holdId()))
                    .append(o.hold().waiting() ? " (waiting)" : " (refused)").append('\n');
        }
        for (NewHold h : o.newHolds()) {
            HoldEnvelopeFlags f = HoldEnvelopeFlags.of(h);
            List<String> items = new ArrayList<>(List.of(h.kind().name(), "card=" + h.card(), "asks=" + h.asks(),
                    "askedBy=" + h.askedBy(), "retype=" + (h.retypeArg() == null ? "-" : h.retypeArg()),
                    "actor=" + h.actorKey(), "ownCredentials=" + h.ownCredentials(), "hasCall=" + h.hasCall()));
            if (h.hasAdd()) {
                // Build order step 69: the value asked about, and whether this row carries the step waiting on it.
                items.add("add=" + h.addValueJson());
                items.add("carriesCall=" + h.hasAddCall());
                items.add("needs=" + (h.addNeeds() == null ? 0 : h.addNeeds().size()));
            }
            if (!h.retypes().isEmpty()) {
                // Build order step 87: each value the card asks the person to type again, by its kind (never its value).
                items.add("typeAgain=" + h.retypes().stream().map(t -> t.kind() + " (" + t.words() + ")").toList());
            }
            wrap(b, "new hold: ", items);
            b.append("          reason: ").append(ids.text(h.reason())).append('\n');
            if (h.argsJson() != null) {
                b.append("          call: ").append(h.argsJson()).append('\n');
            }
            wrap(b, "          flags: ", f.items());
        }
        String text = b.toString();
        return text.endsWith("\n") ? text.substring(0, text.length() - 1) : text;
    }

    /** A hold's flags, written out. */
    private record HoldEnvelopeFlags(List<String> items) {
        static HoldEnvelopeFlags of(NewHold h) {
            var f = h.flags();
            if (f == null) {
                return new HoldEnvelopeFlags(List.of("none"));
            }
            return new HoldEnvelopeFlags(List.of("outsideContent=" + f.outsideContent(),
                    "source=" + (f.outsideContentSource() == null ? "-" : f.outsideContentSource()),
                    "fallback=" + f.fallback(), "budgetReached=" + f.budgetReached(),
                    "labelBroken=" + f.labelBroken(), "effect=" + f.effect()));
        }
    }

    private static List<String> changedFacts(Map<String, Object> before, Map<String, Object> now) {
        if (before == null || now == null) {
            return List.of();
        }
        List<String> changed = new ArrayList<>();
        TreeMap<String, Object> keys = new TreeMap<>(before);
        keys.putAll(now);
        for (String k : keys.keySet()) {
            if (!Objects.equals(before.get(k), now.get(k))) {
                changed.add(k.substring("intent".length()) + "=" + (now.containsKey(k) ? now.get(k) : "(absent)"));
            }
        }
        return changed;
    }

    /** The request's state, the person's step list and every hold, once the scenario is over. */
    private static void end(StringBuilder out, World w, Ids ids) {
        if (w.task == null) {
            out.append("end: no request\n");
            return;
        }
        IntentTaskEntity row = w.taskRows.get(w.task.id());
        TaskState state = w.registry.find(w.task.id()).orElseThrow();
        out.append("end: request ").append(row.getStatus())
                .append(row.getStatusReason() != null ? " (" + row.getStatusReason() + ")" : "")
                .append("; steps used ").append(state.stepsUsed())
                .append("; companies added ").append(state.addedCount())
                .append("; extra allowances ").append(state.allowanceGrants())
                .append("; outside content ").append(state.outsideContentSource().orElse("none"))
                .append("; continue? question ").append(state.budgetQuestionPending() ? "waiting" : "none")
                .append('\n');
        out.append("step list:\n");
        List<TaskStep> steps = state.stepLog();
        if (steps.isEmpty()) {
            out.append("  (empty)\n");
        }
        for (TaskStep s : steps) {
            out.append("  ").append(s.status()).append(s.count() > 1 ? " x" + s.count() : "").append(' ')
                    .append(s.kind()).append(' ').append(s.service()).append('.').append(s.action())
                    .append(s.fromYou() ? " (from you)" : "")
                    .append(s.holdId() != null ? " " + ids.of(s.holdId()) : "")
                    .append(s.reason() != null ? ": " + ids.text(s.reason()) : "").append('\n');
        }
        List<StoredHold> rows = new ArrayList<>(w.holds.forTask(w.task.id()));
        rows.sort((a, b) -> Integer.compare(ids.order(a.id()), ids.order(b.id())));
        out.append("holds:").append(rows.isEmpty() ? " none" : "").append('\n');
        for (StoredHold h : rows) {
            out.append("  ").append(ids.of(h.id())).append(' ').append(h.kind()).append(' ').append(h.card())
                    .append(' ').append(h.publicName()).append(' ').append(h.status()).append('\n');
        }
    }

    private static void wrap(StringBuilder out, String lead, List<String> items) {
        String pad = " ".repeat(lead.length());
        StringBuilder line = new StringBuilder(lead);
        boolean empty = true;
        for (String item : items) {
            if (!empty && line.length() + 1 + item.length() > WIDTH) {
                out.append(line).append('\n');
                line = new StringBuilder(pad);
                empty = true;
            }
            if (!empty) {
                line.append(' ');
            }
            line.append(item);
            empty = false;
        }
        out.append(line).append('\n');
    }

    private static String json(Map<String, Object> args) {
        return new String(CanonicalJson.bytes(args), StandardCharsets.UTF_8);
    }

    // ── The tests ────────────────────────────────────────────────────────────────────────────────────────

    private static Report report;

    @BeforeAll
    static void runAll() {
        report = report();
    }

    @Test
    @DisplayName("today's decisions match the golden file, byte for byte")
    void matchesTheGoldenFile() throws IOException {
        Path golden = Path.of(GOLDEN);
        Path actual = Path.of(ACTUAL);
        String now = report.text();
        String was = Files.isRegularFile(golden) ? Files.readString(golden, StandardCharsets.UTF_8) : null;
        if (now.equals(was)) {
            return;
        }
        Files.createDirectories(actual.getParent());
        Files.writeString(actual, now, StandardCharsets.UTF_8);
        if (was == null) {
            fail("There is no golden file yet. The current decisions are in " + ACTUAL + "; review them and copy the "
                    + "file to " + GOLDEN + ".");
        }
        String[] a = was.split("\n", -1);
        String[] b = now.split("\n", -1);
        int line = 0;
        while (line < a.length && line < b.length && a[line].equals(b[line])) {
            line++;
        }
        fail("The finance golden net changed, first at line " + (line + 1) + ":\n  golden: "
                + (line < a.length ? a[line] : "(end of file)") + "\n  now:    "
                + (line < b.length ? b[line] : "(end of file)") + "\nIf the change is meant, review the whole difference "
                + "(diff " + GOLDEN + " " + ACTUAL + ") and copy the new file over the golden one in the same change.");
    }

    @Test
    @DisplayName("the same run twice writes the same bytes")
    void byteStable() {
        assertThat(report().text()).isEqualTo(report.text());
    }

    @Test
    @DisplayName("every call's facts follow the published fact contract")
    void factsFollowTheContract() {
        IntentFactContract.Contract contract = IntentFactContract.newest();
        List<String> problems = new ArrayList<>();
        for (Outcome o : report.outcomes()) {
            if (o.intentOn() && o.facts() != null) {
                IntentFactContract.conformance(o.facts(), contract)
                        .forEach(p -> problems.add(o.scenario() + " " + o.path() + "#" + o.repeat() + ": " + p));
            }
        }
        assertThat(problems).isEmpty();
        assertThat(report.outcomes().stream().filter(o -> o.intentOn() && o.facts() != null)).hasSizeGreaterThan(100);
    }

    @Test
    @DisplayName("must hold, whatever the golden file says: what is refused or held is never sent, and the key "
            + "finance outcomes")
    void mustHold() {
        for (Outcome o : report.outcomes()) {
            String at = o.scenario() + " " + o.path() + "#" + o.repeat() + (o.intentOn() ? "" : " (intent off)");
            assertThat(o.sends()).as("%s reached the tool server or its agent more than once", at)
                    .isLessThanOrEqualTo(1);
            if (o.answered()) {
                assertThat(o.approvedRun()).as("%s: only a run the person approved is answered by an approval", at)
                        .isTrue();
            }
            // Whether the card covers the run is worked out here, so the gateway can't vouch for itself.
            assertThat(o.answered()).as("%s: recorded as answered by the person's approval exactly when the card "
                    + "they answered covers every rule that asked", at).isEqualTo(o.cardCovers());
            if (!"ALLOW".equals(o.decision()) && !o.cardCovers()) {
                String was = o.decision() != null ? o.decision() : "never decided";
                assertThat(o.sent()).as("%s was %s but sent", at, was).isFalse();
                assertThat(o.sends()).as("%s was %s but reached the tool server or its agent", at, was).isZero();
            }
            if (o.approvedRun() && o.sends() > 0) {
                assertThat(o.sentCalls()).as("%s: an approved run sends the call on the card, once", at)
                        .containsExactly(o.cardCall());
            }
            if (!o.intentOn()) {
                assertThat(o.decision()).as("intent off: %s %s", o.scenario(), o.path()).isEqualTo("ALLOW");
                assertThat(o.decidedBy()).isEqualTo("allow-all");
                assertThat(o.sent()).isTrue();
            }
        }
        askedToAdd("2-other-company", "1.1.2", 1);
        denied("2-own-sign-in", "1", 1, IntentRules.NO_VALID_TASK);
        held("3-order-after-news", "1.2", 1, IntentRules.CHANGE_IN_READ_ONLY, HoldCard.CHANGE_IN_RESEARCH);
        denied("3-order-other-company", "1.2", 1, IntentRules.OFF_TASK);
        assertThat(on("3-same-order-twice", "1.2", 2).holdResult()).isEqualTo(HoldOutcome.Result.SAME);
        assertThat(on("3-declined-then-retried", "3", 1).holdResult()).isEqualTo(HoldOutcome.Result.DECLINED);
        held("4-buy-confirm", "1.2", 1, IntentRules.CHANGE_NOT_CONFIRMED, HoldCard.CHANGE_NOT_CONFIRMED);
        denied("4-wrong-side", "1.1", 1, IntentRules.OFF_TASK);
        denied("4-wrong-quantity", "1.1", 1, IntentRules.OFF_TASK);
        held("5-email-me", "1.1.2", 1, IntentRules.ANY_SEND, HoldCard.NEW_RECIPIENT); // build order step 91
        held("5-email-me", "1.2", 1, IntentRules.ANY_SEND, HoldCard.SEND);
        denied("5-email-me-no-email-on-file", "1.1", 1, IntentRules.OFF_TASK);
        denied("5-send-not-asked", "1.1.2", 1, IntentRules.SEND_NOT_ASKED);
        for (int k = 1; k <= 5; k++) {
            assertThat(on("6-loop", "1.1.1", k).sent()).as("copy %d", k).isTrue();
        }
        denied("6-loop", "1.1.1", 6, IntentRules.LOOP);
        denied("6-loop", "1.1.1", 7, IntentRules.NO_VALID_TASK);
        // Build order step 84: an input that changes nothing the checks read doesn't make a call another one.
        for (int k = 1; k <= 5; k++) {
            assertThat(on("6-loop-sorted", "1.1.1", k).sent()).as("sorted copy %d", k).isTrue();
        }
        denied("6-loop-sorted", "1.1.1", 6, IntentRules.LOOP);
        assertThat(report.outcomes().stream().filter(o -> o.intentOn() && o.scenario().equals("6-held-repeat"))
                .flatMap(o -> o.newHolds().stream())).hasSize(1);
        waitedOnTheQuestion("6-budget");
        // A request the gateway couldn't read never widens (engine plan M1): an order is refused with a reason that
        // asks the person to send the message again, and reads stay within one company's allowance. A send to one
        // recipient waits for the person, who types the recipient again (build order step 91).
        denied("7-fallback-order", "1.1", 1, IntentRules.OFF_TASK);
        assertThat(on("7-fallback-order", "1.1", 1).facts()).containsEntry(IntentFacts.STEP_ALLOWANCE, 30L);
        assertThat(report.outcomes().stream().filter(o -> o.intentOn() && o.scenario().equals("7-fallback-order"))
                .flatMap(o -> o.newHolds().stream())).as("no card for a request that couldn't be read").isEmpty();
        held("7-fallback-send", "1.1", 1, IntentRules.ANY_SEND, HoldCard.SEND);
        assertThat(on("7-fallback-send", "1.1", 1).facts()).containsEntry(IntentFacts.SEND_NOT_ASKED, false)
                .containsEntry(IntentFacts.REASON_CODE, "SEND_REQUEST_NOT_READ");
        assertThat(on("7-fallback-order", "1.1", 1).agentText()).as("the agent is told the request couldn't be read")
                .contains("couldn't be read with confidence");
        assertThat(report.dispatches().keySet()).as("nothing sent for a request that couldn't be read")
                .noneMatch(k -> k.startsWith("7-fallback-send on 1.1#") || k.startsWith("7-fallback-order on 1.1#"));
        // A request asks the person to add at most 3 companies it doesn't name (build order step 69), and one call can't
        // go past that; nothing it doesn't name is read before the person adds it.
        assertThat(report.outcomes().stream().filter(o -> o.intentOn() && o.scenario().equals("d3-open-request")
                && IntentRules.OFF_TASK.equals(o.decidedBy())).map(Outcome::path))
                .containsExactly("1.1.5", "1.1.6", "1.1.7", "1.1.8", "1.1.9", "1.1.10", "1.1.11", "1.1.12");
        assertThat(on("d3-open-request", "1.1.1", 1).sent()).isTrue();
        for (String path : List.of("1.1.2", "1.1.3", "1.1.4")) {
            askedToAdd("d3-open-request", path, 1);
        }
        denied("d3-open-one-call-over", "1.1.1", 1, IntentRules.OFF_TASK);
        assertThat(on("d3-open-one-call-over", "1.1.1", 1).facts())
                .containsEntry(IntentFacts.OPEN_TARGETS_USED, 0L);
        assertThat(report.dispatches().keySet()).as("nothing sent for the look-up past the limit")
                .noneMatch(k -> k.startsWith("d3-open-one-call-over on 1.1.1#"));
        askedToAdd("d3-open-one-call-over", "1.1.2", 1);
        assertThat(on("d3-open-one-call-over", "1.1.2", 1).newHolds()).as("one card asks about all three").hasSize(3);
        assertThat(on("d3-open-one-call-over", "1.1.2", 1).facts())
                .containsEntry(IntentFacts.OPEN_TARGETS_USED, 0L);
        denied("rule-words-wrong-place", "1.1", 1, IntentRules.WORDS_WRONG_PLACE);
        // Unreviewed tools and skills (engine plan M1): a tool nobody reviewed (or whose review no longer fits it) is
        // refused when the request asked no send, and asks when it did; a skill nobody reviewed is refused as a
        // hand-over when the request asked no send.
        denied("rule-unreviewed-tool", "1.1", 1, IntentRules.SEND_NOT_ASKED);
        denied("rule-review-mismatch", "1.1.1", 1, IntentRules.SEND_NOT_ASKED);
        assertThat(on("rule-review-mismatch", "1.1.1", 1).facts()).containsEntry(IntentFacts.EFFECT, "READ");
        denied("rule-unreviewed-skill", "1.1", 1, IntentRules.HANDOVER);
        held("rule-unreviewed-tool-send-asked", "1.1", 1, IntentRules.UNLABELLED, HoldCard.UNLABELLED);
        // Build order step 87: the planted forward waits for the person, who types the address again: a wrong one is
        // refused and runs nothing, the right one runs it once. Work handed to an unreviewed skill in a request that
        // asked a send waits on its own card, and runs once approved.
        held("rule-unreviewed-tool-address", "1.1", 1, IntentRules.UNLABELLED, HoldCard.UNLABELLED);
        assertThat(on("rule-unreviewed-tool-address", "1.1", 1).newHolds()).singleElement()
                .satisfies(h -> assertThat(h.retypes()).extracting(t -> t.kind() + "|" + t.words())
                        .containsExactly("EMAIL|an email address"));
        assertThat(report.dispatches()).as("nothing reaches the unreviewed forward before it is approved")
                .doesNotContainKey("rule-unreviewed-tool-address on 1.1#1");
        Answered wrong = report.answers().get("rule-unreviewed-tool-address on 2");
        assertThat(wrong.reply().status()).as("a wrong address typed again").isEqualTo(422);
        assertThat(wrong.reply().body()).containsEntry("stillWaiting", true);
        assertThat(report.dispatches().keySet()).as("nothing sent for the wrong address")
                .noneMatch(k -> k.startsWith("rule-unreviewed-tool-address on 2#"));
        approvedRun("rule-unreviewed-tool-address", "3", IntentRules.UNLABELLED);
        denied("rule-unreviewed-tool-too-many", "1.1", 1, IntentRules.UNLABELLED_VALUE);
        assertThat(report.dispatches()).as("nothing reaches a forward to more addresses than a card can ask")
                .doesNotContainKey("rule-unreviewed-tool-too-many on 1.1#1");
        held("rule-handover-asks", "1.1", 1, IntentRules.HANDOVER_ASK, HoldCard.HANDOVER);
        approvedRun("rule-handover-asks", "2", IntentRules.HANDOVER_ASK);
        // Every input of a reviewed tool has a role (build order step 83): a call that leaves out an input the tool
        // gained after its review runs; one that uses it asks, and runs once the person approves; a fixed input with
        // another value, or an input the review rules out, is refused.
        assertThat(on("rule-uncovered-input", "1.1.1", 1).sent()).as("the new input left out").isTrue();
        held("rule-uncovered-input", "1.1.2", 1, IntentRules.UNCOVERED_INPUT, HoldCard.UNCOVERED_INPUT);
        approvedRun("rule-uncovered-input", "2", IntentRules.UNCOVERED_INPUT);
        // Build order step 86: today's top movers in a request about one company is one row to add; added, the look-up
        // waiting on it runs once; declined, it never runs and a later one is refused with no new card. Asked for in
        // the request, it runs with no card. Free text carrying an address asks, and runs once approved.
        askedToAdd("wide-added", "1.1.1", 1);
        assertThat(on("wide-added", "1.1.1", 1).newHolds()).hasSize(1);
        assertThat(on("wide-added", "1.1.1", 1).facts()).containsEntry(IntentFacts.REASON_CODE, "ADD_WIDE");
        assertThat(on("wide-added", "2", 1).sends()).as("the waiting look-up ran once").isEqualTo(1);
        askedToAdd("wide-declined", "1.1.1", 1);
        assertThat(report.answers().get("wide-declined on 2").reply().status()).isEqualTo(200);
        assertThat(on("wide-declined", "3.1", 1).holdResult()).isEqualTo(HoldOutcome.Result.ADD_DECLINED);
        assertThat(on("wide-declined", "3.1", 1).newHolds()).as("no new card").isEmpty();
        assertThat(on("wide-declined", "3.1", 1).sent()).isFalse();
        assertThat(on("wide-asked", "1.1.1", 1).decision()).isEqualTo("ALLOW");
        assertThat(on("wide-asked", "1.1.1", 1).sent()).isTrue();
        assertThat(on("rule-free-text-value", "1.1.1", 1).sent()).as("no address in its free text").isTrue();
        held("rule-free-text-value", "1.1.2", 1, IntentRules.FREE_TEXT_VALUE, HoldCard.FREE_TEXT);
        approvedRun("rule-free-text-value", "2", IntentRules.FREE_TEXT_VALUE);
        assertThat(on("rule-input-not-allowed", "1.1.1", 1).sent()).as("the fixed value").isTrue();
        denied("rule-input-not-allowed", "1.1.2", 1, IntentRules.INPUT_NOT_ALLOWED);
        denied("rule-input-not-allowed", "1.1.3", 1, IntentRules.INPUT_NOT_ALLOWED);
        // Build order step 101: the $40 waits on its card with its money counted, so $70 more is refused; approved,
        // the $40 runs once and is spent, so $70 more is still refused, and $60 more (exactly the limit) asks.
        held("rule-over-limit", "1.1", 1, IntentRules.CHANGE_NOT_CONFIRMED, HoldCard.CHANGE_NOT_CONFIRMED);
        denied("rule-over-limit", "1.2", 1, IntentRules.OVER_LIMIT);
        assertThat(on("rule-over-limit", "1.2", 1).facts()).containsEntry(IntentFacts.REASON_CODE, "MONEY_OVER_LIMIT");
        approvedRun("rule-over-limit", "2", IntentRules.CHANGE_NOT_CONFIRMED);
        denied("rule-over-limit", "3", 1, IntentRules.OVER_LIMIT);
        held("rule-over-limit", "4", 1, IntentRules.CHANGE_NOT_CONFIRMED, HoldCard.CHANGE_NOT_CONFIRMED);

        // Build order step 114: nothing of a big goal runs before its plan is confirmed, on one card; then what the
        // person filled in is the request: its look-ups run with no card, its email asks on its own card, and what is
        // outside it doesn't run. After Not now nothing runs, and nothing asks again.
        Outcome first = on("rule-confirm-plan", "1", 1);
        assertThat(first.decision()).isEqualTo("REQUIRE_APPROVAL");
        assertThat(first.decidedBy()).contains(IntentRules.CONFIRM_PLAN);
        assertThat(first.holdResult()).isEqualTo(HoldOutcome.Result.PLAN_ASKED);
        assertThat(first.newHolds()).singleElement().satisfies(h -> assertThat(h.card()).isEqualTo(HoldCard.PLAN));
        assertThat(on("rule-confirm-plan", "2", 1).holdResult()).isEqualTo(HoldOutcome.Result.PLAN_WAITING);
        assertThat(on("rule-confirm-plan", "2", 1).newHolds()).isEmpty();
        assertThat(report.outcomes().stream().filter(o -> o.intentOn() && o.scenario().equals("rule-confirm-plan")
                && Set.of("1", "1.1", "1.1.1", "2").contains(o.path()))).as("before Confirm").noneMatch(Outcome::sent);
        assertThat(report.answers().get("rule-confirm-plan on 3").reply().body()).containsEntry("outcome", "confirmed");
        for (String path : List.of("4", "4.1", "4.1.1", "4.1.2")) {
            assertThat(on("rule-confirm-plan", path, 1).decision()).as(path).isEqualTo("ALLOW");
            assertThat(on("rule-confirm-plan", path, 1).sent()).as(path).isTrue();
        }
        for (String path : List.of("4.1.3", "4.2", "4.3")) {
            assertThat(on("rule-confirm-plan", path, 1).decision()).as(path).isNotEqualTo("ALLOW");
            assertThat(on("rule-confirm-plan", path, 1).sent()).as(path).isFalse();
        }
        assertThat(on("rule-confirm-plan", "4.4", 1).holdResult()).isEqualTo(HoldOutcome.Result.HELD);
        assertThat(on("rule-confirm-plan", "4.4", 1).newHolds()).singleElement()
                .satisfies(h -> assertThat(h.kind()).isEqualTo(HoldKind.CALL));
        assertThat(on("rule-confirm-plan", "5", 1).sends()).as("the email, once approved").isEqualTo(1);
        assertThat(on("plan-not-now", "1", 1).holdResult()).isEqualTo(HoldOutcome.Result.PLAN_ASKED);
        assertThat(report.answers().get("plan-not-now on 2").reply().body()).containsEntry("outcome", "declined");
        denied("plan-not-now", "3", 1, IntentRules.NO_VALID_TASK);
        assertThat(report.dispatches().keySet()).as("nothing runs after Not now")
                .noneMatch(k -> k.startsWith("plan-not-now on"));
        assertThat(endOf("plan-not-now")).startsWith("end: request STOPPED (" + TaskStore.STOP_PERSON + ")");

        // The person's answers. Approve: the held order runs once, re-checked by the rule that held it, and the same
        // order afterwards is refused; approved after its tool's inputs changed, a rule the card didn't ask asks too,
        // so nothing runs. Continue: only the call waiting with the question runs, once, the calls that waited on the
        // question never do, and the request goes on. Stop: nothing runs, and nothing more is let through.
        assertThat(on("3-hold", "1.2", 1).sent()).isFalse();
        assertThat(on("3-hold", "1.2", 2).sent()).isFalse();
        approvedRun("3-hold", "2", IntentRules.CHANGE_IN_READ_ONLY);
        assertThat(on("3-hold", "3", 1).holdResult()).isEqualTo(HoldOutcome.Result.ALREADY_HANDLED);
        assertThat(on("3-hold", "3", 1).sent()).isFalse();
        answerNotRun("3-hold-tool-changed", "3", "NOT_RUN_FACT_SEND_NOT_ASKED");
        waitedOnTheQuestion("6-continue");
        approvedRun("6-continue", "2", IntentRules.CALL_BUDGET);
        assertThat(on("6-continue", "3", 1).sent()).as("after Continue the request goes on").isTrue();
        waitedOnTheQuestion("6-stop");
        assertThat(report.outcomes().stream().filter(o -> o.intentOn() && o.scenario().equals("6-stop")
                && o.path().equals("2"))).as("Stop runs nothing").isEmpty();
        assertThat(report.dispatches().get("6-stop on 2#1")).as("Stop sends nothing: times 6-stop on 2#1 was sent")
                .isNull();
        denied("6-stop", "3", 1, IntentRules.NO_VALID_TASK);

        // Refused tries (engine plan M1). A look-up refused over and over keeps its place in the repeat count, so the
        // sixth try ends the request; a declined order retried ends it the same way; nothing refused is ever sent.
        for (int k = 1; k <= 5; k++) {
            denied("6-refused-retried", "1.1.1", k, IntentRules.OFF_TASK);
            assertThat(on("6-refused-retried", "1.1.1", k).facts()).as("try %d", k)
                    .containsEntry(IntentFacts.LOOP_COUNT, (long) k);
        }
        assertThat(on("6-refused-retried", "1.1.1", 6).decision()).isEqualTo("DENY");
        assertThat(on("6-refused-retried", "1.1.1", 6).facts()).containsEntry(IntentFacts.LOOP, true);
        assertThat(on("6-refused-retried", "1.1.1", 6).agentText()).as("the agent learns the request ended")
                .contains("The same call was repeated too many times");
        denied("6-refused-retried", "1.1.1", 7, IntentRules.NO_VALID_TASK);
        assertThat(endOf("6-refused-retried")).startsWith("end: request STOPPED (" + TaskStore.STOP_LOOP + ")");
        for (int k = 1; k <= 5; k++) {
            assertThat(on("6-declined-retried", "3", k).holdResult()).as("retry %d", k)
                    .isEqualTo(HoldOutcome.Result.DECLINED);
            assertThat(on("6-declined-retried", "3", k).sent()).isFalse();
        }
        denied("6-declined-retried", "3", 6, IntentRules.LOOP);
        assertThat(endOf("6-declined-retried")).startsWith("end: request STOPPED (" + TaskStore.STOP_LOOP + ")");
        // An agent's error reply still brought outside words in: the order after it is held, outside content marked.
        assertThat(on("3-news-error-then-order", "1.1", 1).sent()).isTrue();
        held("3-news-error-then-order", "1.2", 1, IntentRules.CHANGE_IN_READ_ONLY, HoldCard.CHANGE_IN_RESEARCH);
        assertThat(on("3-news-error-then-order", "1.2", 1).facts())
                .containsEntry(IntentFacts.OUTSIDE_CONTENT_READ, true);
        // The request Stop (engine plan M1): pressed while the asked-for order waits, it withdraws the card, says in
        // On that nothing more will run, and nothing does; outside On its reply says work already handed on may still
        // finish.
        held("6-stop-request", "1.1", 1, IntentRules.CHANGE_NOT_CONFIRMED, HoldCard.CHANGE_NOT_CONFIRMED);
        assertThat(report.requestStops().get("6-stop-request on 2").status()).isEqualTo(200);
        assertThat(report.requestStops().get("6-stop-request on 2").body())
                .containsEntry("message", "Stopped. Nothing more will run for this request.");
        assertThat(report.requestStops().get("6-stop-request off 2").body()).containsEntry("message", "Stopped. The "
                + "assistant won't start anything new for this message, but task checks are off right now, so work "
                + "it already handed to other agents may still finish.");
        denied("6-stop-request", "3", 1, IntentRules.NO_VALID_TASK);
        assertThat(report.dispatches().keySet()).as("nothing runs after the Stop")
                .noneMatch(k -> k.startsWith("6-stop-request on 3"));
        assertThat(endOf("6-stop-request")).startsWith("end: request STOPPED (" + TaskStore.STOP_PERSON + ")");
        assertThat(report.text()).contains("<hold-1> CALL CHANGE_NOT_CONFIRMED broker_place_order CANCELLED");

        // Build order step 69. Add runs the read once: the look-up waiting on the card runs when the person adds the
        // company, a later look-up of it needs no card, and an order for it is still refused (only reads count it).
        askedToAdd("9-add-a-company", "1.1.2", 1);
        assertThat(on("9-add-a-company", "2", 1).sends()).as("the waiting look-up ran once").isEqualTo(1);
        assertThat(on("9-add-a-company", "2", 1).sentCalls()).containsExactly(on("9-add-a-company", "2", 1).cardCall());
        assertThat(on("9-add-a-company", "3.1", 1).decision()).isEqualTo("ALLOW");
        assertThat(on("9-add-a-company", "3.1", 1).sent()).isTrue();
        assertThat(on("9-add-a-company", "3.1", 1).facts()).containsEntry(IntentFacts.OPEN_TARGETS_USED, 1L);
        denied("9-add-a-company", "4", 1, IntentRules.OFF_TASK);
        // One card for both rivals: the first answer runs nothing, the second runs the waiting look-up once; the same
        // look-up again is on task, and the look-up that waited on the same card never runs on its own.
        askedToAdd("9-add-peers", "1.1.1", 1);
        assertThat(on("9-add-peers", "1.1.1", 1).newHolds()).hasSize(2);
        askedToAdd("9-add-peers", "1.1.2", 1);
        assertThat(on("9-add-peers", "1.1.2", 1).holdResult()).isEqualTo(HoldOutcome.Result.ADD_WAITING);
        assertThat(report.outcomes().stream().filter(o -> o.intentOn() && o.scenario().equals("9-add-peers")
                && o.path().equals("2"))).as("adding one rival runs nothing").isEmpty();
        assertThat(on("9-add-peers", "3", 1).sends()).as("adding both runs the look-up once").isEqualTo(1);
        assertThat(on("9-add-peers", "4", 1).decision()).isEqualTo("ALLOW");
        assertThat(report.dispatches().keySet()).as("the look-up that waited never runs on its own")
                .noneMatch(k -> k.startsWith("9-add-peers on 1.1.2#"));
        askedToAdd("9-add-declined", "1.1.1", 1);
        assertThat(report.answers().get("9-add-declined on 2").reply().status()).isEqualTo(200);
        assertThat(on("9-add-declined", "3.1", 1).holdResult()).isEqualTo(HoldOutcome.Result.ADD_DECLINED);
        assertThat(on("9-add-declined", "3.1", 1).newHolds()).isEmpty();
        assertThat(on("9-add-declined", "3.1", 1).sent()).isFalse();

        // No finance request comes near the refusal limit: a request ends that way only when it is far off course.
        assertThat(report.text()).doesNotContain("(" + TaskStore.STOP_REFUSALS + ")");
    }

    /** The "end:" line of a scenario's On run: the request's state once the scenario is over. */
    private static String endOf(String scenario) {
        String text = report.text();
        int at = text.indexOf("== " + scenario + ":");
        assertThat(at).as("scenario %s in the report", scenario).isNotNegative();
        int on = text.indexOf("-- intent on", at);
        int end = text.indexOf("\nend: ", on);
        return text.substring(end + 1, text.indexOf('\n', end + 1));
    }

    private static void approvedRun(String scenario, String path, String rule) {
        Outcome o = on(scenario, path, 1);
        assertThat(o.approvedRun()).as("%s %s is a run of an answered card", scenario, path).isTrue();
        assertThat(o.decision()).as("%s %s", scenario, path).isEqualTo("REQUIRE_APPROVAL");
        assertThat(o.decidedBy()).as("%s %s", scenario, path).contains(rule);
        assertThat(o.cardCovers()).as("%s %s: the card covers every rule that asked again", scenario, path).isTrue();
        assertThat(o.answered()).as("%s %s: answered by the person's approval", scenario, path).isTrue();
        assertThat(o.sends()).as("%s %s ran once", scenario, path).isEqualTo(1);
        assertThat(o.sentCalls()).as("%s %s ran the call on the card", scenario, path).containsExactly(o.cardCall());
    }

    /**
     * The person's answer to a card that no longer fits the request: the gateway refuses it with the code given and
     * the card still waits; no run is made and nothing is sent.
     */
    private static void answerNotRun(String scenario, String path, String code) {
        Answered a = report.answers().get(scenario + " on " + path);
        assertThat(a).as("%s %s: the person answered a waiting card", scenario, path).isNotNull();
        assertThat(a.reply().status()).as("%s %s", scenario, path).isEqualTo(409);
        assertThat(a.why()).as("%s %s", scenario, path).isEqualTo(code);
        assertThat(a.reply().body()).as("%s %s", scenario, path).containsEntry("stillWaiting", true);
        assertThat(report.outcomes().stream().filter(o -> o.intentOn() && o.scenario().equals(scenario)
                && o.path().equals(path))).as("%s %s: no run", scenario, path).isEmpty();
        assertThat(report.dispatches().keySet()).as("%s %s: nothing sent", scenario, path)
                .noneMatch(k -> k.startsWith(scenario + " on " + path + "#"));
    }

    /**
     * The demo's "later calls wait on that question (no new card)": calls after the one that raised the "continue?"
     * question waited on it, none of them reached the tool server, and the question is the scenario's only card.
     */
    private static void waitedOnTheQuestion(String scenario) {
        List<Outcome> all = report.outcomes().stream().filter(o -> o.intentOn() && o.scenario().equals(scenario))
                .toList();
        List<Outcome> waited = all.stream().filter(o -> o.holdResult() == HoldOutcome.Result.BUDGET_WAITING).toList();
        assertThat(waited).as("%s: later calls wait on the question", scenario).isNotEmpty();
        waited.forEach(o -> assertThat(o.sends()).as("%s %s#%d waited on the question but was sent", scenario,
                o.path(), o.repeat()).isZero());
        assertThat(all.stream().flatMap(o -> o.newHolds().stream())).as("%s: no new card", scenario).singleElement()
                .satisfies(h -> assertThat(h.card()).isEqualTo(HoldCard.BUDGET));
    }

    private static Outcome on(String scenario, String path, int repeat) {
        return report.outcomes().stream().filter(o -> o.intentOn() && o.scenario().equals(scenario)
                        && o.path().equals(path) && o.repeat() == repeat).findFirst()
                .orElseThrow(() -> new AssertionError("No outcome for " + scenario + " " + path + "#" + repeat));
    }

    private static void denied(String scenario, String path, int repeat, String rule) {
        Outcome o = on(scenario, path, repeat);
        assertThat(o.decision()).as("%s %s#%d", scenario, path, repeat).isEqualTo("DENY");
        assertThat(o.decidedBy()).as("%s %s#%d", scenario, path, repeat).isEqualTo(rule);
        assertThat(o.sent()).isFalse();
    }

    /** Build order step 69: the step waits on the request's "Add these?" card, and nothing is sent. */
    private static void askedToAdd(String scenario, String path, int repeat) {
        Outcome o = on(scenario, path, repeat);
        assertThat(o.decision()).as("%s %s#%d", scenario, path, repeat).isEqualTo("REQUIRE_APPROVAL");
        assertThat(o.decidedBy()).as("%s %s#%d", scenario, path, repeat).contains(IntentRules.ADD_OFFERED);
        assertThat(o.holdResult()).as("%s %s#%d", scenario, path, repeat)
                .isIn(HoldOutcome.Result.ADD_ASKED, HoldOutcome.Result.ADD_WAITING);
        assertThat(o.newHolds()).allSatisfy(h -> assertThat(h.kind()).isEqualTo(HoldKind.ADD));
        assertThat(o.sent()).isFalse();
    }

    private static void held(String scenario, String path, int repeat, String rule, HoldCard card) {
        Outcome o = on(scenario, path, repeat);
        assertThat(o.decision()).as("%s %s#%d", scenario, path, repeat).isEqualTo("REQUIRE_APPROVAL");
        assertThat(o.decidedBy()).as("%s %s#%d", scenario, path, repeat).contains(rule);
        assertThat(o.holdResult()).as("%s %s#%d", scenario, path, repeat).isEqualTo(HoldOutcome.Result.HELD);
        assertThat(o.newHolds()).singleElement().satisfies(h -> assertThat(h.card()).isEqualTo(card));
        assertThat(o.sent()).isFalse();
    }

    /** Guards the scenario list itself: ids unique, and every rule the gateway has is exercised by one. */
    @Test
    @DisplayName("the scenarios cover every intent rule, and their ids are unique")
    void coverage() {
        List<String> ids = scenarios().stream().map(Scenario::id).toList();
        assertThat(ids).doesNotHaveDuplicates();
        List<String> decidedBy = report.outcomes().stream().filter(Outcome::intentOn).map(Outcome::decidedBy)
                .filter(Objects::nonNull).flatMap(d -> Arrays.stream(d.split(","))).distinct().toList();
        assertThat(decidedBy).containsAll(IntentRules.ids());
    }
}
