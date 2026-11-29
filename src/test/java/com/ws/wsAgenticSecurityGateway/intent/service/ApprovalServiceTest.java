package com.ws.wsAgenticSecurityGateway.intent.service;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus;
import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.entity.IntentHoldEntity;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldRequest;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentReservation;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredTask;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskRef;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.orchestration.HopOrchestrator;
import com.ws.wsAgenticSecurityGateway.orchestration.model.ApprovedCall;
import com.ws.wsAgenticSecurityGateway.orchestration.model.ApprovedRun;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityResult;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestContext;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationRequest;
import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import com.ws.wsAgenticSecurityGateway.sts.model.ActChain;
import com.ws.wsAgenticSecurityGateway.sts.model.Principal;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.slf4j.LoggerFactory;

import java.time.Instant;
import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.BooleanSupplier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * The person's answers (intent-authZ MVP, piece 9), against the real hold store and hold service over the hold table
 * in memory. Holds are made the way the gateway makes them (sealed, the call encrypted); the run itself is the
 * orchestrator's, mocked here. A refused answer changes nothing; an approved call is claimed once and always finished;
 * values, what the person typed and results never reach a log or a record.
 */
class ApprovalServiceTest {

    private static final String TENANT = "amitdev.local";
    private static final String SUB = "person-sub";
    private static final String IDP = "http://localhost:8180/realms/ws-gateway";
    private static final String EMAIL = "person@example.com";
    private static final String S256 = CanonicalJson.s256("the task's canonical bytes");
    private static final String QUOTE = "alphavantage_GLOBAL_QUOTE";
    private static final String ORDER = "broker_place_order";
    private static final String QUOTE_SCHEMA = "{\"properties\":{\"symbol\":{}}}";
    private static final String ORDER_SCHEMA = "{\"properties\":{\"symbol\":{},\"side\":{},\"quantity\":{}}}";
    private static final String SECRET_VALUE = "TSLA-value-that-must-not-leak";
    private static final String RESULT_TEXT = "Global Quote result text that must not leak";
    private static final UUID AGENT_ID = UUID.randomUUID();

    private final Map<UUID, IntentHoldEntity> rows = new LinkedHashMap<>();
    private IntentProperties props;
    private HoldStore store;
    private HoldService holds;
    private TaskStore tasks;
    private TaskStateRegistry registry;
    private HopOrchestrator orchestrator;
    private GatewayAuditService audit;
    private ApprovalService service;
    private UUID taskId;
    private TaskState state;
    private TaskEnvelope envelope;
    private ApprovalGuard.Person person;
    private ListAppender<ILoggingEvent> logs;

    @BeforeEach
    void setUp() {
        props = new IntentProperties();
        props.setEnabled(true);
        props.setMaxPendingHoldsPerTask(10);
        SecretCryptoService crypto = new SecretCryptoService("test-only-key-material");
        HoldKeys keys = new HoldKeys(crypto, props);
        store = new HoldStore(InMemoryHoldRepository.over(rows), crypto, keys, props);
        registry = new TaskStateRegistry(props);
        ToolLabelCatalog labels = mock(ToolLabelCatalog.class);
        when(labels.find(any(), anyString())).thenReturn(Optional.empty());
        when(labels.find(CapabilityType.TOOL, QUOTE)).thenReturn(Optional.of(new ToolLabel(CapabilityType.TOOL, QUOTE,
                ToolEffect.READ, "symbol", false, null, null, null, false, "n")));
        when(labels.find(CapabilityType.TOOL, ORDER)).thenReturn(Optional.of(new ToolLabel(CapabilityType.TOOL, ORDER,
                ToolEffect.WRITE, "symbol", false, "side", "quantity", null, false, "n")));
        holds = new HoldService(props, store, keys, registry, labels, mock(GatewayAuditService.class));
        tasks = mock(TaskStore.class);
        orchestrator = mock(HopOrchestrator.class);
        audit = mock(GatewayAuditService.class);
        service = new ApprovalService(store, holds, tasks, registry, orchestrator, audit, props);

        taskId = UUID.randomUUID();
        long exp = Instant.now().getEpochSecond() + 900;
        state = registry.register(taskId, Instant.ofEpochSecond(exp));
        envelope = new TaskEnvelope(1, taskId.toString(), TENANT, new TaskEnvelope.Owner(SUB, IDP, "agent-console",
                EMAIL), "turn", "w", new TaskSpec(TaskMode.WRITE, false, List.of(), null, null, false, null,
                new CaptureInfo(CaptureMethod.MODEL, null, "m", "h", "p", "v")), exp - 900, exp);
        taskIs(TaskCheck.Result.VALID);
        person = new ApprovalGuard.Person(SUB, IDP, TENANT, "amit", Instant.now().minusSeconds(30));

        logs = new ListAppender<>();
        logs.start();
        ((Logger) LoggerFactory.getLogger(ApprovalService.class)).addAppender(logs);
    }

    @AfterEach
    void tearDown() {
        ((Logger) LoggerFactory.getLogger(ApprovalService.class)).detachAppender(logs);
    }

    // ── Builders ───────────────────────────────────────────────────────────────────────────────────────────

    private void taskIs(TaskCheck.Result result) {
        StoredTask task = new StoredTask(taskId, envelope, result == TaskCheck.Result.STOPPED ? "STOPPED" : "ACTIVE",
                "trace");
        when(tasks.check(eq(taskId), eq(S256), eq(SUB), eq(IDP), eq(TENANT), any(), anyBoolean()))
                .thenReturn(new TaskCheck(result, result == TaskCheck.Result.EDITED ? null : task));
    }

    private static ActChain chain(String actor, boolean rootVerified) {
        return new ActChain(List.of(Principal.human(SUB, "person", IDP, rootVerified),
                Principal.agent("id-" + actor, actor, "KEYCLOAK", true)));
    }

    private Hop hop(CapabilityType type, String name, Map<String, Object> args) {
        Hop h = new Hop(type, name, args, null, RequestContext.empty());
        h.resolve(type == CapabilityType.TOOL ? "alphavantage" : "news", name);
        h.setTraceId("trace-held");
        h.setTaskRef(new TaskRef(taskId, S256));
        h.setIntentReservation(new IntentReservation(taskId, state, "loop-key", true, Set.of(), false, false, name,
                envelope));
        return h;
    }

    private Map<String, Object> facts(String effect, String... trueFacts) {
        Map<String, Object> f = new HashMap<>();
        f.put(IntentFacts.ON, true);
        f.put(IntentFacts.TASK_VALID, true);
        f.put(IntentFacts.TASK_ID, taskId.toString());
        f.put(IntentFacts.EFFECT, effect);
        f.put(IntentFacts.REASON, "on task");
        for (String name : List.of(IntentFacts.WORDS_WRONG_PLACE, IntentFacts.SEND_NOT_ASKED, IntentFacts.OFF_TASK,
                IntentFacts.LOOP, IntentFacts.UNLABELLED, IntentFacts.CHANGE_IN_RESEARCH,
                IntentFacts.CHANGE_NOT_CONFIRMED, IntentFacts.ANY_SEND, IntentFacts.BUDGET_REACHED,
                IntentFacts.OUTSIDE_CONTENT_READ, IntentFacts.FALLBACK)) {
            f.put(name, false);
        }
        for (String t : trueFacts) {
            f.put(t, true);
        }
        return f;
    }

    /** A held tool call, made the way the gateway makes it. */
    private UUID hold(String tool, Map<String, Object> args, String schema, Map<String, Object> facts,
                      ActChain recorded, boolean ownCredentials, UUID agentId, String... askedBy) {
        Hop h = hop(CapabilityType.TOOL, tool, args);
        PolicyEvaluationRequest pdp = PolicyEvaluationRequest.builder().agentName("advisor").action("toolCall")
                .resourceType("Tool").resourceName(tool).serverName("alphavantage").arguments(args)
                .actChain(recorded.toClaim()).customAttributes(facts).build();
        HoldOutcome o = holds.hold(new HoldRequest(h, chain("advisor", true), TENANT, "MCP", agentId, "session-1",
                "corr-held", "advisor", pdp, PolicyEvaluationResult.requireApproval(Set.of(askedBy), 1L), 3,
                ownCredentials, schema));
        assertThat(o.holdId()).as(o.result().name()).isNotNull();
        return o.holdId();
    }

    private UUID quoteHold() {
        return hold(QUOTE, new HashMap<>(Map.of("symbol", SECRET_VALUE)), QUOTE_SCHEMA, facts("READ"),
                chain("advisor", true), false, AGENT_ID, "admin-quotes");
    }

    /** A "continue?" question with no call (an agent-to-agent step went over the allowance). */
    private UUID question() {
        Hop skill = hop(CapabilityType.SKILL, "news.sentiment", Map.of("input", "x"));
        PolicyEvaluationRequest pdp = PolicyEvaluationRequest.builder()
                .customAttributes(facts("READ", IntentFacts.BUDGET_REACHED)).build();
        HoldOutcome o = holds.hold(new HoldRequest(skill, chain("advisor", true), TENANT, "A2A", AGENT_ID,
                "session-1", "corr-held", "advisor", pdp, PolicyEvaluationResult.requireApproval(
                Set.of(IntentRules.CALL_BUDGET), 1L), 3, false, null));
        assertThat(o.result()).isEqualTo(HoldOutcome.Result.BUDGET_ASKED);
        return o.holdId();
    }

    /** A "continue?" question carrying the tool call that went over. */
    private UUID questionWithCall(boolean ownCredentials) {
        return hold(QUOTE, new HashMap<>(Map.of("symbol", SECRET_VALUE)), QUOTE_SCHEMA,
                facts("READ", IntentFacts.BUDGET_REACHED), chain("advisor", true), ownCredentials, AGENT_ID,
                IntentRules.CALL_BUDGET);
    }

    private HoldStatus status(UUID id) {
        return HoldStatus.valueOf(rows.get(id).getStatus());
    }

    /** The orchestrator runs: claims, then sends (DONE with the result text). */
    private void runs(ApprovedRun.Outcome outcome, CapabilityResult result) {
        doAnswer(inv -> {
            BooleanSupplier claim = inv.getArgument(2);
            Hop hop = inv.getArgument(1);
            if (!claim.getAsBoolean()) {
                return ApprovedRun.notClaimed("corr-run", "trace-held");
            }
            hop.markDispatched();
            String code = outcome == ApprovedRun.Outcome.DONE ? "DONE" : outcome == ApprovedRun.Outcome.FAILED
                    ? "TOOL_ERROR" : "UNKNOWN";
            return new ApprovedRun(outcome, code, "what happened", false, result, "corr-run", "trace-held");
        }).when(orchestrator).runApproved(any(), any(), any());
    }

    private static CapabilityResult ok() {
        return CapabilityResult.ok(null, "summary", RESULT_TEXT, 1, "TEXT");
    }

    private ApprovalService.Reply approve(UUID id) {
        return service.approve(person, id.toString(), null, Instant.now());
    }

    // ── Approve ────────────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("approve: the exact held call runs once from the verified hold, and the result goes to the person")
    void approveRunsOnce() {
        UUID id = quoteHold();
        runs(ApprovedRun.Outcome.DONE, ok());

        ApprovalService.Reply r = approve(id);
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body()).containsEntry("outcome", "done").containsEntry("ref", id.toString().substring(0, 8));
        assertThat(r.body().get("result")).isEqualTo(Map.of("text", RESULT_TEXT, "truncated", false));
        assertThat(status(id)).isEqualTo(HoldStatus.DONE);
        assertThat(rows.get(id).getStatusReason()).isEqualTo("ran once");

        ArgumentCaptor<ApprovedCall> call = ArgumentCaptor.forClass(ApprovedCall.class);
        ArgumentCaptor<Hop> hop = ArgumentCaptor.forClass(Hop.class);
        verify(orchestrator).runApproved(call.capture(), hop.capture(), any());
        assertThat(hop.getValue().arguments()).isEqualTo(Map.of("symbol", SECRET_VALUE));
        assertThat(hop.getValue().capabilityType()).isEqualTo(CapabilityType.TOOL);
        ApprovedCall c = call.getValue();
        assertThat(c.holdId()).isEqualTo(id);
        assertThat(c.tenant()).isEqualTo(TENANT);
        assertThat(c.taskRef()).isEqualTo(new TaskRef(taskId, S256));
        assertThat(c.publicName()).isEqualTo(QUOTE);
        assertThat(c.server()).isEqualTo("alphavantage");
        assertThat(c.protocol()).isEqualTo("MCP");
        assertThat(c.agentId()).isEqualTo(AGENT_ID);
        assertThat(c.agentSessionId()).isEqualTo("session-1");
        assertThat(c.askedBy()).containsExactly("admin-quotes");
        assertThat(c.traceId()).isEqualTo("trace-held");
        assertThat(c.heldCorrelationId()).isEqualTo("corr-held");
        assertThat(c.request().getAgentName()).isEqualTo("advisor");
        assertThat(c.chain().root().id()).isEqualTo(SUB);
        assertThat(c.chain().root().verified()).isTrue();

        ApprovalService.Reply again = approve(id);
        assertThat(again.status()).isEqualTo(409);
        assertThat(again.body()).containsEntry("error", "This was already answered and handled.");
        verify(orchestrator).runApproved(any(), any(), any()); // still once
    }

    @Test
    @DisplayName("not found, malformed, someone else's, another sign-in provider or tenant, or an edited hold: one 404, "
            + "and the hold is untouched")
    void notFound() {
        UUID id = quoteHold();
        List<ApprovalGuard.Person> others = List.of(
                new ApprovalGuard.Person("someone-else", IDP, TENANT, "x", Instant.now()),
                new ApprovalGuard.Person(SUB, "https://other-idp/realms/x", TENANT, "x", Instant.now()),
                new ApprovalGuard.Person(SUB, IDP, "other-tenant", "x", Instant.now()));
        for (ApprovalGuard.Person p : others) {
            assertThat(service.approve(p, id.toString(), null, Instant.now()).status()).isEqualTo(404);
            assertThat(service.decline(p, id.toString(), Instant.now()).status()).isEqualTo(404);
            assertThat(service.status(p, id.toString(), Instant.now()).status()).isEqualTo(404);
        }
        for (String bad : new String[]{null, "", "nope", id.toString().toUpperCase() + "x", UUID.randomUUID().toString()}) {
            assertThat(service.approve(person, bad, null, Instant.now()).body()).containsEntry("error",
                    ApprovalService.NOT_FOUND);
        }
        rows.get(id).setHoldJson(rows.get(id).getHoldJson().replace("admin-quotes", "admin-quotez"));
        assertThat(approve(id).status()).isEqualTo(404);
        assertThat(rows.get(id).getStatus()).isEqualTo("PENDING");
        verify(orchestrator, never()).runApproved(any(), any(), any());
    }

    @Test
    @DisplayName("the wrong answer for the card, or a hold that no longer waits, is refused and nothing changes")
    void wrongAnswerAndNotWaiting() {
        UUID call = quoteHold();
        UUID q = question();
        assertThat(service.approve(person, q.toString(), null, Instant.now()).body())
                .containsEntry("error", ApprovalService.USE_CONTINUE).containsEntry("stillWaiting", true);
        assertThat(service.decline(person, q.toString(), Instant.now()).body())
                .containsEntry("error", ApprovalService.USE_CONTINUE);
        assertThat(service.continueRequest(person, call.toString(), null, Instant.now()).body())
                .containsEntry("error", ApprovalService.USE_APPROVE);
        assertThat(service.stop(person, call.toString(), Instant.now()).body())
                .containsEntry("error", ApprovalService.USE_DECLINE).containsEntry("stillWaiting", true);
        assertThat(status(call)).isEqualTo(HoldStatus.PENDING);
        assertThat(status(q)).isEqualTo(HoldStatus.PENDING);

        Instant later = Instant.ofEpochSecond(rows.get(call).getExpiresAt().toEpochSecond(java.time.ZoneOffset.UTC));
        assertThat(service.approve(person, call.toString(), null, later).status()).isEqualTo(410);
        for (HoldStatus s : List.of(HoldStatus.EXECUTING, HoldStatus.DONE, HoldStatus.REJECTED, HoldStatus.CANCELLED,
                HoldStatus.EXPIRED)) {
            rows.get(call).setStatus(s.name());
            assertThat(approve(call).status()).as(s.name()).isEqualTo(s == HoldStatus.EXPIRED ? 410 : 409);
        }
        verify(orchestrator, never()).runApproved(any(), any(), any());
    }

    @Test
    @DisplayName("a call that can't run from here (the agent's own credentials, no recorded agent, a record that doesn't "
            + "match who asked) is refused and stays waiting, so the person can decline it")
    void cannotRunFromHere() {
        UUID own = hold(QUOTE, Map.of("symbol", "A"), QUOTE_SCHEMA, facts("READ"), chain("advisor", true), true,
                AGENT_ID, "admin-quotes");
        UUID noAgent = hold(QUOTE, Map.of("symbol", "B"), QUOTE_SCHEMA, facts("READ"), chain("advisor", true), false,
                null, "admin-quotes");
        UUID otherActor = hold(QUOTE, Map.of("symbol", "C"), QUOTE_SCHEMA, facts("READ"), chain("market-data", true),
                false, AGENT_ID, "admin-quotes");
        UUID unverifiedRoot = hold(QUOTE, Map.of("symbol", "D"), QUOTE_SCHEMA, facts("READ"), chain("advisor", false),
                false, AGENT_ID, "admin-quotes");
        for (UUID id : List.of(own, noAgent, otherActor, unverifiedRoot)) {
            ApprovalService.Reply r = approve(id);
            assertThat(r.status()).isEqualTo(409);
            assertThat((String) r.body().get("error")).contains("can't be run from here").endsWith("You can decline it.");
            assertThat(r.body()).containsEntry("stillWaiting", true);
            assertThat(status(id)).isEqualTo(HoldStatus.PENDING);
            assertThat(service.decline(person, id.toString(), Instant.now()).status()).isEqualTo(200);
        }
        verify(orchestrator, never()).runApproved(any(), any(), any());
    }

    @Test
    @DisplayName("a stopped request withdraws the action (CANCELLED); a request that can't be checked changes nothing")
    void requestEnded() {
        UUID id = quoteHold();
        taskIs(TaskCheck.Result.EDITED);
        assertThat(approve(id).body()).containsEntry("stillWaiting", true);
        assertThat(status(id)).isEqualTo(HoldStatus.PENDING);
        taskIs(TaskCheck.Result.STOPPED);
        assertThat(approve(id).body()).containsEntry("error", ApprovalService.STOPPED).doesNotContainKey("stillWaiting");
        assertThat(status(id)).isEqualTo(HoldStatus.CANCELLED);
        verify(orchestrator, never()).runApproved(any(), any(), any());
    }

    @Test
    @DisplayName("a flagged order needs its amount re-typed: missing or different is refused (nothing runs), the same "
            + "amount in another plain form runs; an unflagged one ignores what was typed")
    void retype() {
        state.markOutsideContentRead("alphavantage_NEWS_SENTIMENT");
        UUID id = hold(ORDER, new HashMap<>(Map.of("symbol", "TSLA", "side", "BUY", "quantity", 10)), ORDER_SCHEMA,
                facts("WRITE", IntentFacts.CHANGE_NOT_CONFIRMED), chain("advisor", true), false, AGENT_ID,
                "intent-confirm-order");
        runs(ApprovedRun.Outcome.DONE, ok());

        ApprovalService.Reply missing = service.approve(person, id.toString(), null, Instant.now());
        assertThat(missing.status()).isEqualTo(422);
        assertThat(missing.body()).containsEntry("error", "Type the quantity to confirm this action.")
                .containsEntry("stillWaiting", true);
        ApprovalService.Reply wrong = service.approve(person, id.toString(), "11", Instant.now());
        assertThat(wrong.status()).isEqualTo(422);
        assertThat(service.approve(person, id.toString(), "1e1", Instant.now()).status()).isEqualTo(422);
        assertThat(service.approve(person, id.toString(), "1".repeat(321), Instant.now()).status()).isEqualTo(422);
        assertThat(status(id)).isEqualTo(HoldStatus.PENDING);
        verify(orchestrator, never()).runApproved(any(), any(), any());

        assertThat(service.approve(person, id.toString(), " 10.0 ", Instant.now()).status()).isEqualTo(200);
        assertThat(status(id)).isEqualTo(HoldStatus.DONE);

        UUID plain = quoteHold();
        assertThat(service.approve(person, plain.toString(), "anything", Instant.now()).status()).isEqualTo(200);
        assertThat(logs.list).noneMatch(e -> e.getFormattedMessage().contains("10.0")
                || e.getFormattedMessage().contains("anything"));
    }

    // ── Run outcomes ───────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("a refused re-check leaves the action waiting (409, or 503 to try again when the service is down)")
    void reCheckRefused() {
        UUID id = quoteHold();
        doReturn(ApprovedRun.notRun("RULES_DENY", "The rules no longer allow this action.", false, "c", "t")).when(orchestrator).runApproved(any(), any(), any());
        ApprovalService.Reply r = approve(id);
        assertThat(r.status()).isEqualTo(409);
        assertThat(r.body()).containsEntry("stillWaiting", true)
                .containsEntry("error", "The rules no longer allow this action.");
        assertThat(status(id)).isEqualTo(HoldStatus.PENDING);

        doReturn(ApprovedRun.notRun("SERVER_DOWN", "down", true, "c", "t")).when(orchestrator).runApproved(any(), any(), any());
        ApprovalService.Reply down = approve(id);
        assertThat(down.status()).isEqualTo(503);
        assertThat(down.retryAfter()).isEqualTo(5);
        assertThat(down.body()).containsEntry("tryAgain", true).containsEntry("stillWaiting", true);
        assertThat(status(id)).isEqualTo(HoldStatus.PENDING);

        doThrow(new IllegalStateException("before the claim")).when(orchestrator).runApproved(any(), any(), any());
        assertThat(approve(id).body()).containsEntry("stillWaiting", true);
        assertThat(status(id)).isEqualTo(HoldStatus.PENDING);
    }

    @Test
    @DisplayName("once claimed, the hold is always finished: the tool's own error is FAILED (its text goes to the person), "
            + "no clear answer is OUTCOME_UNKNOWN, a failure after sending is unknown and before sending FAILED")
    void claimedRunsAlwaysFinish() {
        UUID failed = quoteHold();
        runs(ApprovedRun.Outcome.FAILED, CapabilityResult.error("the tool said no"));
        ApprovalService.Reply f = approve(failed);
        assertThat(f.body()).containsEntry("outcome", "failed");
        assertThat(f.body().get("result")).isEqualTo(Map.of("text", "the tool said no", "truncated", false));
        assertThat(status(failed)).isEqualTo(HoldStatus.FAILED);

        UUID unknown = hold(QUOTE, Map.of("symbol", "U"), QUOTE_SCHEMA, facts("READ"), chain("advisor", true), false,
                AGENT_ID, "admin-quotes");
        runs(ApprovedRun.Outcome.OUTCOME_UNKNOWN, null);
        assertThat(approve(unknown).body()).containsEntry("outcome", "unknown").containsEntry("result", null);
        assertThat(status(unknown)).isEqualTo(HoldStatus.OUTCOME_UNKNOWN);

        for (boolean dispatched : new boolean[]{true, false}) {
            UUID id = hold(QUOTE, Map.of("symbol", "T" + dispatched), QUOTE_SCHEMA, facts("READ"),
                    chain("advisor", true), false, AGENT_ID, "admin-quotes");
            doAnswer(inv -> {
                ((BooleanSupplier) inv.getArgument(2)).getAsBoolean();
                if (dispatched) {
                    ((Hop) inv.getArgument(1)).markDispatched();
                }
                throw new IllegalStateException("after the claim");
            }).when(orchestrator).runApproved(any(), any(), any());
            ApprovalService.Reply r = approve(id);
            assertThat(r.status()).isEqualTo(200);
            assertThat(r.body()).containsEntry("outcome", dispatched ? "unknown" : "failed");
            assertThat(status(id)).isEqualTo(dispatched ? HoldStatus.OUTCOME_UNKNOWN : HoldStatus.FAILED);
        }
    }

    @Test
    @DisplayName("a long result is cut at 64 KiB for the person")
    void longResult() {
        UUID id = quoteHold();
        String big = "x".repeat(ApprovalService.MAX_RESULT_CHARS + 10);
        runs(ApprovedRun.Outcome.DONE, CapabilityResult.ok(null, "s", big, 1, "TEXT"));
        @SuppressWarnings("unchecked")
        Map<String, Object> result = (Map<String, Object>) approve(id).body().get("result");
        assertThat((String) result.get("text")).hasSize(ApprovalService.MAX_RESULT_CHARS);
        assertThat(result.get("truncated")).isEqualTo(true);
    }

    @Test
    @DisplayName("an answer that loses to another answer says where the hold is now, and runs nothing")
    void lostClaim() {
        UUID id = quoteHold();
        doAnswer(inv -> {
            assertThat(service.decline(person, id.toString(), Instant.now()).status()).isEqualTo(200);
            return ((BooleanSupplier) inv.getArgument(2)).getAsBoolean()
                    ? null : ApprovedRun.notClaimed("c", "t");
        }).when(orchestrator).runApproved(any(), any(), any());
        ApprovalService.Reply r = approve(id);
        assertThat(r.status()).isEqualTo(409);
        assertThat(r.body()).containsEntry("error", "This was already declined.");
        assertThat(status(id)).isEqualTo(HoldStatus.REJECTED);
    }

    // ── Decline ────────────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("decline: REJECTED, it never runs, a later approve is refused, and the agent's retry is told it was "
            + "declined")
    void decline() {
        UUID id = quoteHold();
        ApprovalService.Reply r = service.decline(person, id.toString(), Instant.now());
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body()).containsEntry("outcome", "declined").containsEntry("message", ApprovalService.DECLINED);
        assertThat(status(id)).isEqualTo(HoldStatus.REJECTED);
        assertThat(approve(id).body()).containsEntry("error", "This was already declined.");

        Hop retry = hop(CapabilityType.TOOL, QUOTE, Map.of("symbol", SECRET_VALUE));
        Optional<HoldOutcome> prior = holds.priorHold(new HoldRequest(retry, chain("advisor", true), TENANT, "MCP",
                AGENT_ID, "session-1", "corr-2", "advisor", PolicyEvaluationRequest.builder()
                .customAttributes(facts("READ")).build(), PolicyEvaluationResult.allow(Set.of("permit"), 1L), 4, false,
                QUOTE_SCHEMA));
        assertThat(prior).hasValueSatisfying(o -> assertThat(o.result()).isEqualTo(HoldOutcome.Result.DECLINED));
        verify(orchestrator, never()).runApproved(any(), any(), any());
    }

    // ── Continue and Stop ──────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("continue on a question with no call: DONE, one more allowance, the question closed; an ended request "
            + "can't be continued")
    void continueWithoutCall() {
        UUID q = question();
        assertThat(state.budgetQuestionPending()).isTrue();
        ApprovalService.Reply r = service.continueRequest(person, q.toString(), null, Instant.now());
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body()).containsEntry("outcome", "continued").containsEntry("ran", null)
                .containsEntry("message", ApprovalService.CONTINUED);
        assertThat(status(q)).isEqualTo(HoldStatus.DONE);
        assertThat(state.allowanceGrants()).isEqualTo(1);
        assertThat(state.budgetQuestionPending()).isFalse();
        verify(tasks).check(eq(taskId), eq(S256), eq(SUB), eq(IDP), eq(TENANT), any(), eq(false));

        UUID q2 = question();
        taskIs(TaskCheck.Result.EXPIRED);
        assertThat(service.continueRequest(person, q2.toString(), null, Instant.now()).status()).isEqualTo(410);
        assertThat(status(q2)).isEqualTo(HoldStatus.PENDING);
        assertThat(state.allowanceGrants()).isEqualTo(1);
    }

    @Test
    @DisplayName("continue on a question carrying a call: the allowance is granted at the claim, before anything is "
            + "sent, and the call runs once")
    void continueWithCall() {
        UUID q = questionWithCall(false);
        AtomicInteger grantsAtSend = new AtomicInteger(-1);
        doAnswer(inv -> {
            assertThat(((BooleanSupplier) inv.getArgument(2)).getAsBoolean()).isTrue();
            grantsAtSend.set(state.allowanceGrants());
            ((Hop) inv.getArgument(1)).markDispatched();
            return new ApprovedRun(ApprovedRun.Outcome.DONE, "DONE", "Done. It ran once.", false, ok(), "c", "t");
        }).when(orchestrator).runApproved(any(), any(), any());
        ApprovalService.Reply r = service.continueRequest(person, q.toString(), null, Instant.now());
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body()).containsEntry("outcome", "continued").containsEntry("ran", "done")
                .containsEntry("message", "More lookups are allowed. Done. It ran once.");
        assertThat(grantsAtSend.get()).isEqualTo(1);
        assertThat(state.budgetQuestionPending()).isFalse();
        assertThat(status(q)).isEqualTo(HoldStatus.DONE);
    }

    @Test
    @DisplayName("continue when the waiting call can't run (here, or any more): the question is still answered, the call "
            + "isn't sent and is recorded as not run")
    void continueWhenTheCallCantRun() {
        UUID own = questionWithCall(true);
        ApprovalService.Reply r = service.continueRequest(person, own.toString(), null, Instant.now());
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body()).containsEntry("ran", "not_run");
        assertThat((String) r.body().get("message")).startsWith("More lookups are allowed, but the waiting lookup "
                + "wasn't run.");
        assertThat(status(own)).isEqualTo(HoldStatus.FAILED);
        assertThat(state.allowanceGrants()).isEqualTo(1);
        verify(orchestrator, never()).runApproved(any(), any(), any());

        newTaskState();
        UUID refused = questionWithCall(false);
        doReturn(ApprovedRun.notRun("RULES_DENY", "The rules no longer allow this action.", false, "c", "t")).when(orchestrator).runApproved(any(), any(), any());
        ApprovalService.Reply r2 = service.continueRequest(person, refused.toString(), null, Instant.now());
        assertThat(r2.body()).containsEntry("ran", "not_run");
        assertThat(status(refused)).isEqualTo(HoldStatus.FAILED);
        assertThat(state.allowanceGrants()).isEqualTo(1);

        UUID down = questionWithCall2();
        doReturn(ApprovedRun.notRun("SERVER_DOWN", "down", true, "c", "t")).when(orchestrator).runApproved(any(), any(), any());
        assertThat(service.continueRequest(person, down.toString(), null, Instant.now()).status()).isEqualTo(503);
        assertThat(status(down)).isEqualTo(HoldStatus.PENDING);
    }

    /** A second question with a call, in a fresh task (one question per task). */
    private UUID questionWithCall2() {
        newTaskState();
        return questionWithCall(false);
    }

    private void newTaskState() {
        taskId = UUID.randomUUID();
        long exp = Instant.now().getEpochSecond() + 900;
        state = registry.register(taskId, Instant.ofEpochSecond(exp));
        envelope = new TaskEnvelope(1, taskId.toString(), TENANT, new TaskEnvelope.Owner(SUB, IDP, "agent-console",
                EMAIL), "turn", "w", envelope.task(), exp - 900, exp);
        taskIs(TaskCheck.Result.VALID);
    }

    @Test
    @DisplayName("stop: the request is stopped and every waiting action in it withdrawn; repeating it is fine")
    void stop() {
        UUID call = quoteHold();
        UUID q = question();
        when(tasks.stop(eq(taskId), any(), any())).thenReturn(true, false);
        ApprovalService.Reply r = service.stop(person, q.toString(), Instant.now());
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.body()).containsEntry("outcome", "stopped").containsEntry("message", ApprovalService.STOPPED_NOW);
        assertThat(status(q)).isEqualTo(HoldStatus.CANCELLED);
        assertThat(status(call)).isEqualTo(HoldStatus.CANCELLED);
        assertThat(state.isStopped()).isTrue();
        verify(tasks).stop(eq(taskId), eq("stopped by the person"), any());

        assertThat(service.stop(person, q.toString(), Instant.now()).status()).isEqualTo(200);
        assertThat(approve(call).status()).isEqualTo(409);
    }

    // ── Reading ────────────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("the list shows only this person's waiting actions, in plain words with every exact value, and never "
            + "rule ids or internal names")
    void list() throws Exception {
        UUID call = quoteHold();
        UUID q = question();
        UUID expired = hold(QUOTE, Map.of("symbol", "OLD"), QUOTE_SCHEMA, facts("READ"), chain("advisor", true), false,
                AGENT_ID, "admin-quotes");
        rows.get(expired).setStatus("EXPIRED");

        ApprovalService.Reply r = service.list(person, Instant.now());
        assertThat(r.status()).isEqualTo(200);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> cards = (List<Map<String, Object>>) r.body().get("approvals");
        assertThat(cards).extracting(c -> c.get("id")).containsExactly(call.toString(), q.toString());
        Map<String, Object> card = cards.get(0);
        assertThat(card).containsEntry("kind", "action")
                .containsEntry("title", "An approval rule asks you to confirm this action")
                .containsEntry("reason", "An approval rule asked for this action.")
                .containsEntry("values", Map.of("symbol", SECRET_VALUE))
                .containsEntry("retype", null)
                .containsEntry("answers", List.of("approve", "reject"))
                .containsEntry("canRun", true)
                .containsEntry("note", null);
        assertThat(card.get("tool")).isEqualTo(Map.of("name", QUOTE, "service", "alphavantage", "action", QUOTE));
        assertThat(cards.get(1)).containsEntry("kind", "continue").containsEntry("values", null)
                .containsEntry("answers", List.of("continue", "stop"));
        @SuppressWarnings("unchecked")
        Map<String, Object> signIn = (Map<String, Object>) r.body().get("signIn");
        assertThat(signIn).containsEntry("maxAgeSeconds", 300L);
        assertThat((Long) signIn.get("signedInSecondsAgo")).isBetween(29L, 31L);

        String json = new ObjectMapper().writeValueAsString(r.body());
        assertThat(json).doesNotContain("admin-quotes").doesNotContain(IntentRules.CALL_BUDGET)
                .doesNotContain("REQUIRE_APPROVAL").doesNotContain("POLICY").doesNotContain("PENDING");

        assertThat((List<?>) service.list(new ApprovalGuard.Person("someone-else", IDP, TENANT, "x", null),
                Instant.now()).body().get("approvals")).isEmpty();
    }

    @Test
    @DisplayName("a card for an action that can't run here says so, and offers Decline")
    void cardCantRun() {
        hold(QUOTE, Map.of("symbol", "A"), QUOTE_SCHEMA, facts("READ"), chain("advisor", true), true, AGENT_ID,
                "admin-quotes");
        @SuppressWarnings("unchecked")
        Map<String, Object> card = ((List<Map<String, Object>>) service.list(person, Instant.now()).body()
                .get("approvals")).get(0);
        assertThat(card).containsEntry("canRun", false).containsEntry("values", Map.of("symbol", "A"));
        assertThat((String) card.get("note")).contains("assistant's own sign-in").endsWith("You can decline it.");
    }

    @Test
    @DisplayName("a flagged order's card asks to re-type its amount and warns about the outside content")
    void cardFlagged() {
        state.markOutsideContentRead("alphavantage_NEWS_SENTIMENT");
        hold(ORDER, new HashMap<>(Map.of("symbol", "TSLA", "side", "BUY", "quantity", 10)), ORDER_SCHEMA,
                facts("WRITE", IntentFacts.CHANGE_NOT_CONFIRMED), chain("advisor", true), false, AGENT_ID,
                "intent-confirm-order");
        @SuppressWarnings("unchecked")
        Map<String, Object> card = ((List<Map<String, Object>>) service.list(person, Instant.now()).body()
                .get("approvals")).get(0);
        assertThat(card).containsEntry("title", "Confirm this order")
                .containsEntry("retype", Map.of("field", "quantity", "what", "quantity"));
        assertThat((List<?>) card.get("warnings")).anySatisfy(w -> assertThat((String) w).contains("outside content"));
    }

    @Test
    @DisplayName("an action's status reads in plain words, for every status, and never shows values")
    void statusRead() {
        UUID id = quoteHold();
        Map<HoldStatus, String> words = Map.of(HoldStatus.PENDING, "waiting", HoldStatus.EXECUTING, "running",
                HoldStatus.DONE, "done", HoldStatus.FAILED, "failed", HoldStatus.OUTCOME_UNKNOWN, "unknown",
                HoldStatus.REJECTED, "declined", HoldStatus.EXPIRED, "expired", HoldStatus.CANCELLED, "cancelled");
        for (Map.Entry<HoldStatus, String> e : words.entrySet()) {
            rows.get(id).setStatus(e.getKey().name());
            ApprovalService.Reply r = service.status(person, id.toString(), Instant.now());
            assertThat(r.status()).isEqualTo(200);
            assertThat(r.body()).containsEntry("status", e.getValue()).containsEntry("kind", "action");
            assertThat(r.body().toString()).doesNotContain(SECRET_VALUE);
        }
    }

    // ── Records ────────────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("answers and runs are recorded with ids and codes only: no values, typed text, results or rule ids")
    void records() {
        UUID id = quoteHold();
        runs(ApprovedRun.Outcome.DONE, ok());
        approve(id);
        service.decline(person, UUID.randomUUID().toString(), Instant.now());

        ArgumentCaptor<AuditEventType> type = ArgumentCaptor.forClass(AuditEventType.class);
        ArgumentCaptor<AuditStatus> status = ArgumentCaptor.forClass(AuditStatus.class);
        @SuppressWarnings("unchecked")
        ArgumentCaptor<Map<String, Object>> payload = ArgumentCaptor.forClass(Map.class);
        verify(audit, atLeastOnce()).auditIntentApproval(type.capture(), status.capture(), eq(TENANT), any(), any(),
                eq("amit"), eq(SUB), any(), any(), payload.capture(), any(), any(LocalDateTime.class));
        assertThat(type.getAllValues()).contains(AuditEventType.INTENT_HOLD_ANSWERED,
                AuditEventType.INTENT_HOLD_ANSWER_REFUSED);
        verify(audit).auditIntentApproval(eq(AuditEventType.INTENT_HOLD_RUN), eq(AuditStatus.SUCCESS), eq(TENANT),
                eq("trace-held"), eq("corr-run"), isNull(), isNull(), eq(QUOTE), eq("alphavantage"), any(), any(),
                any(LocalDateTime.class));
        String all = payload.getAllValues().toString();
        assertThat(all).doesNotContain(SECRET_VALUE).doesNotContain(RESULT_TEXT).doesNotContain("admin-quotes");
        assertThat(logs.list).noneMatch(e -> e.getFormattedMessage().contains(SECRET_VALUE)
                || e.getFormattedMessage().contains(RESULT_TEXT));
    }

    @Test
    @DisplayName("the answer's record says the re-type MATCHED only when one was needed and checked")
    @SuppressWarnings("unchecked")
    void retypeRecord() {
        runs(ApprovedRun.Outcome.DONE, ok());
        UUID plain = quoteHold();
        service.approve(person, plain.toString(), "typed but not needed", Instant.now());
        state.markOutsideContentRead("alphavantage_NEWS_SENTIMENT");
        UUID flagged = hold(ORDER, new HashMap<>(Map.of("symbol", "TSLA", "side", "BUY", "quantity", 10)),
                ORDER_SCHEMA, facts("WRITE", IntentFacts.CHANGE_NOT_CONFIRMED), chain("advisor", true), false, AGENT_ID,
                "intent-confirm-order");
        service.approve(person, flagged.toString(), "10", Instant.now());

        ArgumentCaptor<Map<String, Object>> payload = ArgumentCaptor.forClass(Map.class);
        verify(audit, org.mockito.Mockito.times(2)).auditIntentApproval(eq(AuditEventType.INTENT_HOLD_ANSWERED),
                any(), any(), any(), any(), any(), any(), any(), any(), payload.capture(), any(), any());
        assertThat(payload.getAllValues()).extracting(m -> m.get("holdId"), m -> m.get("retype")).containsExactly(
                org.assertj.core.groups.Tuple.tuple(plain.toString(), "NOT_NEEDED"),
                org.assertj.core.groups.Tuple.tuple(flagged.toString(), "MATCHED"));
    }

    @Test
    @DisplayName("a refused sign-in is recorded only when its token verified (it names someone)")
    void refusedSignIn() {
        service.recordRefusedSignIn(new ApprovalGuard.Refusal(401, "STALE_SIGN_IN", "m", "h",
                new ApprovalGuard.Person(SUB, IDP, TENANT, "amit", null)), "APPROVE", UUID.randomUUID().toString());
        service.recordRefusedSignIn(new ApprovalGuard.Refusal(401, "BAD_TOKEN", "m", "h", null), "APPROVE", "x");
        verify(audit).auditIntentApproval(eq(AuditEventType.INTENT_HOLD_ANSWER_REFUSED), eq(AuditStatus.DENIED),
                eq(TENANT), any(), any(), eq("amit"), eq(SUB), any(), any(), any(), any(), any(LocalDateTime.class));
    }
}
