package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.wording.Wording;
import com.ws.wsAgenticSecurityGateway.intent.wording.WordingRenderer;
import com.ws.wsAgenticSecurityGateway.intent.wording.FinanceWording;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCard;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCheck;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldKind;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredTask;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskState;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskStep;
import com.ws.wsAgenticSecurityGateway.intent.money.InMemoryMoneyTotals;
import com.ws.wsAgenticSecurityGateway.intent.money.MoneyTotals;
import com.ws.wsAgenticSecurityGateway.intent.run.RunKey;
import com.ws.wsAgenticSecurityGateway.intent.run.RunStore;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.EMAIL;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.FRONT_DOOR;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.IDP;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.REVOKED;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.STOPPED;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.SUB;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.TENANT;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.TURN;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.envelope;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.fallback;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.order;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.research;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.stored;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * The person's view of one request (piece 13): what they asked, where it stands, the steps the assistant took and
 * the approvals it raised. Only their own request, and never a value, an address, a rule id or a fact name.
 */
class TaskViewServiceTest {

    private static final long IAT = Instant.parse("2026-11-28T10:00:00Z").getEpochSecond();
    private static final long EXP = IAT + 900;
    private static final Instant DURING = Instant.ofEpochSecond(IAT + 60);

    private final IntentProperties props = new IntentProperties();
    private final TaskStore tasks = mock(TaskStore.class);
    private final HoldStore holds = mock(HoldStore.class);
    private TaskStateRegistry registry;
    private TaskViewService view;
    private final ApprovalGuard.Person person = new ApprovalGuard.Person(SUB, IDP, TENANT, "person", DURING);
    private final UUID taskId = UUID.randomUUID();

    @BeforeEach
    void setUp() {
        registry = new TaskStateRegistry(props);
        IntentFactsService facts = new IntentFactsService(props, tasks, registry, mock(ToolLabelCatalog.class));
        facts.setKinds(TestKinds.financeEverywhere());
        view = new TaskViewService(tasks, registry, holds, facts, props);
        view.setWording(FinanceWording.renderer()); // the finance demo's words (build order step 52)
        when(holds.forTask(any())).thenReturn(List.of());
        when(holds.answersChain(any())).thenReturn(new GrantChain.Check(GrantChain.State.INTACT, null, Map.of(), 0,
                null));
    }

    private StoredTask given(TaskSpec spec, String status) {
        TaskEnvelope env = envelope(taskId, spec).times(IAT, EXP).build();
        StoredTask t = stored(env, status);
        when(tasks.findOwnTurn(TENANT, SUB, IDP, FRONT_DOOR, TURN)).thenReturn(Optional.of(t));
        return t;
    }

    private StoredTask given(TaskSpec spec) {
        return given(spec, "ACTIVE");
    }

    private TaskState known() {
        return registry.register(taskId, Instant.ofEpochSecond(EXP));
    }

    private ApprovalService.Reply reply(Instant now) {
        return view.forTurn(person, TURN, now);
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object o) {
        return (Map<String, Object>) o;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> list(Object o) {
        return (List<Map<String, Object>>) o;
    }

    private Map<String, Object> task(Instant now) {
        return map(reply(now).body().get("task"));
    }

    // ── Follow-ups (build order step 113) ────────────────────────────────────────────────────────────────

    private static com.ws.wsAgenticSecurityGateway.intent.model.EarlierValue about(String value) {
        return new com.ws.wsAgenticSecurityGateway.intent.model.EarlierValue(value, "r1", 1_766_300_000L);
    }

    private static com.ws.wsAgenticSecurityGateway.intent.model.EarlierValue person(String address) {
        return new com.ws.wsAgenticSecurityGateway.intent.model.EarlierValue(address, "r1", 1_766_300_000L,
                com.ws.wsAgenticSecurityGateway.intent.model.EarlierValue.RECIPIENT, null);
    }

    @Test
    @DisplayName("build order step 113: the request box says what a message that leaves something open may go on with: "
            + "what the earlier messages were about, and who they asked to send to; nothing for a message that says all "
            + "it is about, and for one with nothing earlier")
    void followsUp() {
        TaskSpec pointing = research("MSFT").open().build();
        assertThat(TaskViewService.followsUp(pointing.withEarlier(List.of(about("AAPL"), about("TSLA"))))).isEqualTo(
                "Your message also points at something it doesn't name, so it may use what your earlier messages were "
                        + "about: AAPL and TSLA.");
        TaskSpec nothingNamed = research().open().build();
        assertThat(TaskViewService.followsUp(nothingNamed.withEarlier(List.of(about("AAPL"))))).isEqualTo(
                "Your message doesn't name anything to work on, so it may use what your earlier messages were about: "
                        + "AAPL.");
        TaskSpec ofIt = new TaskSpec(nothingNamed.clauses(), nothingNamed.excluded(), nothingNamed.ceilings(),
                List.of(com.ws.wsAgenticSecurityGateway.intent.model.OfferCause.NOTHING_NAMED,
                        com.ws.wsAgenticSecurityGateway.intent.model.OfferCause.UNNAMED), nothingNamed.capture(),
                List.of(about("AAPL")), nothingNamed.unmatched());
        assertThat(TaskViewService.followsUp(ofIt)).as("\"buy 10 of it\"").isEqualTo("Your message doesn't say which one "
                + "you mean, so it may use what your earlier messages were about: AAPL.");
        List<com.ws.wsAgenticSecurityGateway.intent.model.EarlierValue> many = new java.util.ArrayList<>();
        for (int i = 1; i <= 9; i++) {
            many.add(about("V" + i));
        }
        assertThat(TaskViewService.followsUp(nothingNamed.withEarlier(many)))
                .endsWith("were about: V1, V2, V3, V4, V5, V6 and 3 more.");

        TaskSpec send = research("AAPL").send(null).build();
        assertThat(TaskViewService.followsUp(send.withEarlier(List.of(about("TSLA"), person("ann@example.com")))))
                .as("never the address: its card shows who").isEqualTo("Your message doesn't say who to send to, so it "
                        + "may go to someone an earlier message of yours asked to send to. Before anything is changed or "
                        + "sent, a card shows you who.");
        TaskSpec both = research().open().send(null).build();
        assertThat(TaskViewService.followsUp(both.withEarlier(List.of(about("TSLA"), person("ann@example.com"),
                person("bob@example.com"))))).isEqualTo("Your message doesn't name anything to work on, so it may use "
                        + "what your earlier messages were about: TSLA. Your message doesn't say who to send to, so it "
                        + "may go to one of the 2 people your earlier messages asked to send to. Before anything is "
                        + "changed or sent, a card shows you which one, and who.");

        assertThat(TaskViewService.followsUp(research("MSFT").build().withEarlier(List.of(about("AAPL")))))
                .as("it says all it is about").isNull();
        assertThat(TaskViewService.followsUp(nothingNamed)).as("nothing earlier").isNull();
        assertThat(TaskViewService.followsUp(fallback("TIMEOUT"))).isNull();
        assertThat(TaskViewService.followsUp(null)).isNull();
    }

    @Test
    @DisplayName("build order step 113: the person's own request box carries the line; a request that needs none carries "
            + "nothing")
    void followsUpInTheBox() {
        given(research().open().build().withEarlier(List.of(about("AAPL"))));
        assertThat((String) task(DURING).get("followsUp")).endsWith("were about: AAPL.");
        given(research("MSFT").build());
        assertThat(task(DURING)).containsEntry("followsUp", null);
    }

    // ── The door's limits (build order step 62) ──────────────────────────────────────────────────────────

    @Test
    @DisplayName("the request box shows the open room and step allowance of the door the request came through")
    void doorLimits() {
        IntentFactsService facts = new IntentFactsService(props, tasks, registry, mock(ToolLabelCatalog.class));
        facts.setKinds(TestKinds.financeEverywhere());
        facts.setLimits(com.ws.wsAgenticSecurityGateway.intent.limit.RequestLimits.from((tenant, door) ->
                FRONT_DOOR.equals(door) ? com.ws.wsAgenticSecurityGateway.intent.limit.DoorLimits.of(props, Map.of(
                        com.ws.wsAgenticSecurityGateway.intent.limit.DoorLimits.OPEN_ROOM, 1,
                        com.ws.wsAgenticSecurityGateway.intent.limit.DoorLimits.CALLS_PER_VALUE, 7)) : null, props));
        view = new TaskViewService(tasks, registry, holds, facts, props);
        view.setWording(FinanceWording.renderer());
        given(research().open().build());
        known();
        Map<String, Object> t = task(DURING);
        assertThat(t.get("openLimit")).isEqualTo(1);
        assertThat(map(t.get("steps")).get("allowance")).isEqualTo(7L);
    }

    // ── Not found ────────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("not found, not theirs or not verifiable: the same 404 and the same words, with intent off (no task "
            + "view for this turn; Off keeps no requests, M0b step 5)")
    void notFound() {
        ApprovalService.Reply r = reply(DURING);
        assertThat(r.status()).isEqualTo(404);
        assertThat(r.body()).isEqualTo(Map.of("error", "This request wasn't found.", "intent", "off"));
        assertThat(r.retryAfter()).isNull();
    }

    @Test
    @DisplayName("M0b: a request captured in Watch only (no On step used it yet) reads as Off shows it: the same 404 "
            + "and words")
    void watchOnlyReadsAsOff() {
        TaskEnvelope env = envelope(taskId, research("TSLA").build()).times(IAT, EXP).build();
        when(tasks.findOwnTurn(TENANT, SUB, IDP, FRONT_DOOR, TURN)).thenReturn(Optional.of(
                new StoredTask(taskId, env, "ACTIVE", "trace", null, true)));
        known();

        ApprovalService.Reply r = reply(DURING);

        assertThat(r.status()).isEqualTo(404);
        assertThat(r.body()).isEqualTo(Map.of("error", "This request wasn't found.", "intent", "off"));
        verifyNoInteractions(holds);
    }

    @Test
    @DisplayName("the lookup is keyed by the person, their IdP and the configured front door")
    void frontDoorFromSettings() {
        given(research("TSLA").build());
        assertThat(reply(DURING).status()).isEqualTo(200);
        props.setFrontDoorAzp("another-console");
        assertThat(reply(DURING).status()).isEqualTo(404);
    }

    @Test
    @DisplayName("doors (step 44): a person signed in through another app reads their turn at that app's door, never "
            + "the console's")
    void appsOwnDoor() {
        given(research("TSLA").build());
        ApprovalGuard.Person portal = new ApprovalGuard.Person(SUB, IDP, TENANT, "person", DURING, "support-portal");
        assertThat(view.forTurn(portal, TURN, DURING).status()).as("the console's turn isn't the portal's")
                .isEqualTo(404);
        verify(tasks).findOwnTurn(TENANT, SUB, IDP, "support-portal", TURN);
        assertThat(reply(DURING).status()).as("the console person still reads it").isEqualTo(200);
    }

    // ── The request ──────────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("money (build order step 101): each currency the request names an amount in, with its limit, what was "
            + "spent and what waits, as people read them; none until a step that moves money is checked, and none "
            + "when the totals can't be read")
    void money() {
        given(research("TSLA").build());
        known();
        assertThat(reply(DURING).body().get("money")).as("no totals").isEqualTo(List.of());
        InMemoryMoneyTotals.Tables tables = new InMemoryMoneyTotals.Tables();
        MoneyTotals totals = InMemoryMoneyTotals.over(tables);
        view.setMoneyTotals(totals);
        assertThat(reply(DURING).body().get("money")).as("nothing checked yet").isEqualTo(List.of());

        Map<String, Long> limits = Map.of("USD", 10_000L);
        Instant until = DURING.plusSeconds(600);
        totals.spend(totals.reserve(TENANT, taskId, limits, MoneyTotals.Ask.of(Map.of("USD", 4_000L)), "order", "a",
                DURING, until, false).ids(), DURING);
        List<Map<String, Object>> money = list(reply(DURING).body().get("money"));
        assertThat(money).singleElement().satisfies(m -> assertThat(m).containsEntry("currency", "USD")
                .containsEntry("limit", "USD 100.00").containsEntry("spent", "USD 40.00")
                .containsEntry("waiting", null).containsEntry("over", null));
        totals.reserve(TENANT, taskId, limits, MoneyTotals.Ask.of(Map.of("USD", 2_500L)), "order", "b", DURING, until,
                false);
        assertThat(list(reply(DURING).body().get("money"))).singleElement()
                .satisfies(m -> assertThat(m).containsEntry("waiting", "USD 25.00"));

        tables.down = true;
        assertThat(reply(DURING).body().get("money")).as("can't be read").isEqualTo(List.of());
    }

    @Test
    @DisplayName("body: task, steps, stepsDropped, approvals, in that order; the task has the summary plus status, "
            + "why it fell back or stopped (step 19), the stop's limit, steps, and what the person can do next "
            + "(step 23)")
    void shape() {
        given(research("TSLA").build());
        known();
        ApprovalService.Reply r = reply(DURING);
        assertThat(r.status()).isEqualTo(200);
        assertThat(r.retryAfter()).isNull();
        assertThat(r.body().keySet()).containsExactly("task", "steps", "stepsDropped", "approvals", "values", "bound",
                "money", "found", "plan", "finish");
        assertThat(r.body()).as("a request with no plan").containsEntry("plan", null);
        Map<String, Object> values = map(r.body().get("values"));
        assertThat(values.keySet()).containsExactly("added", "notAdded", "record", "note");
        assertThat(values).containsEntry("added", List.of()).containsEntry("notAdded", List.of())
                .containsEntry("record", "intact").containsEntry("note", null);
        assertThat(map(r.body().get("task")).keySet()).containsExactly("kind", "named", "moreNamed", "open",
                "openLimit", "fallback", "direction", "quantity", "send", "parts", "ceilings", "offer", "excluded",
                "checks", "createdAt", "expiresAt", "line", "safeDefaults",
                "status", "readCause", "followsUp", "stopCause", "stopLimit", "steps", "nextStep");
    }

    @Test
    @DisplayName("an order sent to someone else: side, quantity and 'named', never the address")
    void orderSummary() throws Exception {
        given(order("TSLA", "BUY", "10").send("someone@example.com").build());
        known();
        Map<String, Object> t = task(DURING);
        assertThat(t.get("kind")).isEqualTo("change");
        assertThat(t.get("named")).isEqualTo(List.of("TSLA"));
        assertThat(t.get("direction")).isEqualTo("BUY");
        assertThat(t.get("quantity")).isEqualTo("10");
        assertThat(t.get("send")).isEqualTo(Map.of("to", "named"));
        assertThat(t.get("line")).isEqualTo("An order: buy 10 TSLA, then send the result to a named recipient");
        String json = new ObjectMapper().writeValueAsString(reply(DURING).body());
        assertThat(json).doesNotContain("someone").doesNotContain(taskId.toString()).doesNotContain(EMAIL)
                .doesNotContain("trace-1").doesNotContain("intent-");
    }

    @Test
    @DisplayName("at most 10 companies are listed, as in the recorded summary; the rest are counted")
    void companiesCapped() {
        given(research("TSLA", "F", "GM", "NVDA", "AAPL", "MSFT", "AMZN", "META", "NFLX", "INTC", "AMD", "IBM")
                .build());
        Map<String, Object> t = task(DURING);
        assertThat(t.get("named")).isEqualTo(List.of("TSLA", "F", "GM", "NVDA", "AAPL", "MSFT", "AMZN", "META",
                "NFLX", "INTC"));
        assertThat(t.get("moreNamed")).isEqualTo(2);
        assertThat(t.get("line")).isEqualTo("Research on TSLA, F, GM, NVDA, AAPL, MSFT, AMZN, META, NFLX, INTC "
                + "and 2 more");
    }

    @Nested
    @DisplayName("status")
    class Status {

        @Test
        @DisplayName("active until it ends")
        void active() {
            given(research("TSLA").build());
            assertThat(task(DURING).get("status")).isEqualTo("active");
            assertThat(task(Instant.ofEpochSecond(EXP - 1)).get("status")).isEqualTo("active");
        }

        @Test
        @DisplayName("ended exactly at its end time")
        void endedAtExp() {
            given(research("TSLA").build());
            assertThat(task(Instant.ofEpochSecond(EXP)).get("status")).isEqualTo("ended");
        }

        @Test
        @DisplayName("stopped or revoked reads 'stopped', even after its end time")
        void stopped() {
            given(research("TSLA").build(), STOPPED);
            assertThat(task(DURING).get("status")).isEqualTo("stopped");
            assertThat(task(Instant.ofEpochSecond(EXP + 10)).get("status")).isEqualTo("stopped");
            given(research("TSLA").build(), REVOKED);
            assertThat(task(DURING).get("status")).isEqualTo("stopped");
            given(research("TSLA").build(), null);
            assertThat(task(DURING).get("status")).isEqualTo("stopped");
        }
    }

    @Nested
    @DisplayName("step counts")
    class Counts {

        @Test
        @DisplayName("known: steps used and the allowance (30 per named company)")
        void known_() {
            given(research("TSLA").build());
            TaskState s = known();
            s.reserveStep();
            s.reserveStep();
            assertThat(task(DURING).get("steps")).isEqualTo(Map.of("used", 2, "allowance", 30L, "detail", "full",
                    "text", "2 of 30 lookups used"));
        }

        @Test
        @DisplayName("each 'continue' adds one more allowance")
        void granted() {
            given(research("TSLA").build());
            known().grantAllowance();
            assertThat(map(task(DURING).get("steps")).get("allowance")).isEqualTo(60L);
        }

        @Test
        @DisplayName("capped at 100; an open or fallback request gets one company's 30, no more than a closed one")
        void capped() {
            given(research("TSLA", "F", "GM", "NVDA").build());
            known();
            assertThat(map(task(DURING).get("steps")).get("allowance")).isEqualTo(100L);
            given(fallback("timeout"));
            assertThat(map(task(DURING).get("steps")).get("allowance")).isEqualTo(30L);
            given(research().open().build());
            assertThat(map(task(DURING).get("steps")).get("allowance")).isEqualTo(30L);
        }

        @Test
        @DisplayName("details lost (after a restart): 'partial', no counts")
        void partial() {
            given(research("TSLA").build());
            registry.get(taskId, Instant.ofEpochSecond(EXP)); // an unknown state, as after a restart
            Map<String, Object> counts = map(task(DURING).get("steps"));
            assertThat(counts).containsEntry("detail", "partial");
            assertThat(counts.get("used")).isNull();
            assertThat(counts.get("allowance")).isNull();
        }

        @Test
        @DisplayName("no details kept: 'none', and reading creates none")
        void none() {
            given(research("TSLA").build());
            Map<String, Object> counts = map(task(DURING).get("steps"));
            assertThat(counts).containsEntry("detail", "none");
            assertThat(counts.get("used")).isNull();
            assertThat(registry.find(taskId)).isEmpty();
            assertThat(reply(DURING).body().get("steps")).isEqualTo(List.of());
            assertThat(reply(DURING).body().get("stepsDropped")).isEqualTo(0);
        }
    }

    @Nested
    @DisplayName("the step list")
    class Steps {

        private TaskStep step(long at, String action, TaskStep.Status status, String reason, UUID hold) {
            return TaskStep.of(Instant.ofEpochSecond(at), "tool", "broker", action, false, status, reason, hold);
        }

        @Test
        @DisplayName("in the order they were decided, nulls last, ties keep filing order")
        void order() {
            given(research("TSLA").build());
            TaskState s = known();
            s.recordStep(step(IAT + 30, "second", TaskStep.Status.DONE, null, null));
            s.recordStep(TaskStep.of(null, "tool", "broker", "undated", false, TaskStep.Status.DONE, null, null));
            s.recordStep(step(IAT + 10, "first", TaskStep.Status.DONE, null, null));
            s.recordStep(step(IAT + 30, "second-tie", TaskStep.Status.DONE, null, null));
            assertThat(list(reply(DURING).body().get("steps"))).extracting(r -> r.get("action"))
                    .containsExactly("first", "second", "second-tie", "undated");
        }

        @Test
        @DisplayName("each row: 10 keys, the status in lower case, the approval as text")
        void rows() {
            given(research("TSLA").build());
            TaskState s = known();
            UUID hold = UUID.randomUUID();
            s.recordStep(step(IAT + 1, "a", TaskStep.Status.DONE, null, null));
            s.recordStep(step(IAT + 2, "b", TaskStep.Status.FAILED, "it didn't go through", null));
            s.recordStep(step(IAT + 3, "c", TaskStep.Status.BLOCKED, "outside the request", null));
            s.recordStep(step(IAT + 4, "d", TaskStep.Status.WAITING, null, hold));
            s.recordStep(step(IAT + 5, "e", TaskStep.Status.NOT_RUN, "you declined this exact action earlier", hold));
            List<Map<String, Object>> rows = list(reply(DURING).body().get("steps"));
            assertThat(rows).extracting(r -> r.get("status"))
                    .containsExactly("done", "failed", "blocked", "waiting", "not_run");
            assertThat(rows.get(0).keySet()).containsExactly("at", "lastAt", "count", "kind", "service", "action",
                    "fromYou", "status", "reason", "reasonCode", "ruleKind", "approvalId");
            assertThat(rows.get(0).get("at")).isEqualTo(Instant.ofEpochSecond(IAT + 1).toString());
            assertThat(rows.get(0).get("approvalId")).isNull();
            assertThat(rows.get(3).get("approvalId")).isEqualTo(hold.toString());
            assertThat(rows.get(2).get("reason")).isEqualTo("outside the request");
        }

        @Test
        @DisplayName("the same step again is one row with a count and the latest time")
        void merged() {
            given(research("TSLA").build());
            TaskState s = known();
            s.recordStep(step(IAT + 1, "quote", TaskStep.Status.DONE, null, null));
            s.recordStep(step(IAT + 9, "quote", TaskStep.Status.DONE, null, null));
            List<Map<String, Object>> rows = list(reply(DURING).body().get("steps"));
            assertThat(rows).hasSize(1);
            assertThat(rows.get(0).get("count")).isEqualTo(2);
            assertThat(rows.get(0).get("at")).isEqualTo(Instant.ofEpochSecond(IAT + 1).toString());
            assertThat(rows.get(0).get("lastAt")).isEqualTo(Instant.ofEpochSecond(IAT + 9).toString());
        }

        @Test
        @DisplayName("past the row limit the dropped rows are counted")
        void dropped() {
            given(research("TSLA").build());
            TaskState s = known();
            for (int i = 0; i < TaskState.MAX_STEP_ROWS + 5; i++) {
                s.recordStep(step(IAT + i, "a" + i, TaskStep.Status.DONE, null, null));
            }
            ApprovalService.Reply r = reply(DURING);
            assertThat(r.body().get("stepsDropped")).isEqualTo(5);
            assertThat(list(r.body().get("steps"))).hasSize(TaskState.MAX_STEP_ROWS);
        }
    }

    // ── Values the person added or chose not to add (build order step 70) ─────────────────────────────────

    @Nested
    @DisplayName("values added and not added")
    class Values {

        private StoredHold add(HoldStatus status, String shown, String ownerSub, UUID forTask) {
            UUID id = UUID.randomUUID();
            HoldEnvelope env = new HoldEnvelope(HoldStore.FORMAT_VERSION, id.toString(), TENANT,
                    new HoldEnvelope.Task(forTask.toString(), "s"), new HoldEnvelope.Owner(ownerSub, IDP),
                    HoldKind.ADD.name(), HoldCard.ADD.name(), List.of(), List.of(), null,
                    new HoldEnvelope.Capability("TOOL", "alphavantage_quote", "alphavantage", "quote", "MCP"),
                    new HoldEnvelope.Actor("k", null, "session", false), null,
                    new HoldEnvelope.Flags(false, null, false, false, false, "READ"), null, null, "corr", "trace",
                    new HoldEnvelope.Add("add:" + shown, "value-mac", List.of()), IAT, IAT + 600);
            StoredHold h = new StoredHold(id, HoldKind.ADD, HoldCard.ADD, status, forTask, null,
                    "alphavantage_quote", TENANT, Instant.ofEpochSecond(IAT + 600), env);
            HoldCheck c = new HoldCheck(HoldCheck.Result.VALID, h);
            when(holds.verify(id)).thenReturn(c);
            when(holds.addValueShown(c)).thenReturn(Optional.of(shown));
            return h;
        }

        private void chain(GrantChain.State state, Map<UUID, GrantChain.Answer> answers) {
            when(holds.answersChain(taskId)).thenReturn(new GrantChain.Check(state,
                    state == GrantChain.State.CHANGED ? GrantChain.Problem.LINK_CHANGED : null, answers,
                    answers.size(), null));
        }

        private Map<String, Object> values() {
            return map(reply(DURING).body().get("values"));
        }

        @BeforeEach
        void task() {
            given(research("TSLA").open().build());
            known();
        }

        @Test
        @DisplayName("Build order step 115: once the person added a value, the answer can be finished with it while the "
                + "request may still run; a kept result of an action comes first, and a card that still waits before "
                + "either")
        void finishWithWhatWasAdded() {
            GoOnWithAdded go = mock(GoOnWithAdded.class);
            view.setGoOnWithAdded(go);
            when(go.ready(any(), org.mockito.ArgumentMatchers.isNull(), any())).thenReturn(true);
            assertThat(map(reply(DURING).body().get("finish"))).as("nothing added: never looked up")
                    .containsEntry("available", false).containsEntry("added", null);
            org.mockito.Mockito.verifyNoInteractions(go);

            StoredHold left = add(HoldStatus.REJECTED, "NVDA", SUB, taskId);
            chain(GrantChain.State.INTACT, Map.of(left.id(), GrantChain.Answer.NOT_ADDED));
            assertThat(map(reply(DURING).body().get("finish"))).as("only a no").containsEntry("available", false);
            org.mockito.Mockito.verifyNoInteractions(go);

            StoredHold msft = add(HoldStatus.DONE, "MSFT", SUB, taskId);
            chain(GrantChain.State.INTACT, Map.of(msft.id(), GrantChain.Answer.ADDED));
            ApprovalService.Reply r = reply(DURING);
            assertThat(map(r.body().get("finish"))).containsEntry("available", true).containsEntry("added", true)
                    .containsEntry("until", Instant.ofEpochSecond(EXP).toString())
                    .containsEntry("note", TaskViewService.ADDED_NOTE).containsEntry("plan", null)
                    .containsEntry("released", null);
            assertThat(map(r.body().get("task"))).containsEntry("nextStep", "finish-answer");

            com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore results =
                    mock(com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore.class);
            when(results.window(any(), any(), any())).thenReturn(Optional.of(
                    new com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore.Window(
                            Instant.ofEpochSecond(EXP + 60), 1, 0, Map.of())));
            view.setResultStore(results);
            assertThat(map(reply(DURING).body().get("finish"))).as("the action that ran comes first")
                    .containsEntry("note", TaskViewService.FINISH_NOTE).containsEntry("added", null);
            view.setResultStore(null);

            when(go.ready(any(), org.mockito.ArgumentMatchers.isNull(), any())).thenReturn(false);
            assertThat(map(reply(DURING).body().get("finish"))).as("gone on with since")
                    .containsEntry("available", false).containsEntry("note", null).containsEntry("added", null);
            when(go.ready(any(), org.mockito.ArgumentMatchers.isNull(), any())).thenReturn(true);
            assertThat(map(reply(Instant.ofEpochSecond(EXP + 1)).body().get("finish"))).as("its time is up")
                    .containsEntry("available", false);
            given(research("TSLA").open().build(), STOPPED);
            assertThat(map(reply(DURING).body().get("finish"))).as("stopped").containsEntry("available", false);
        }

        @Test
        @DisplayName("each value the person added, and each they chose not to add, in the order they answered, with "
                + "its card's reference")
        void addedAndNotAdded() {
            StoredHold msft = add(HoldStatus.APPROVED, "MSFT", SUB, taskId);
            StoredHold nvda = add(HoldStatus.REJECTED, "NVDA", SUB, taskId);
            StoredHold aapl = add(HoldStatus.DONE, "AAPL", SUB, taskId);
            Map<UUID, GrantChain.Answer> answers = new java.util.LinkedHashMap<>();
            answers.put(aapl.id(), GrantChain.Answer.ADDED);
            answers.put(nvda.id(), GrantChain.Answer.NOT_ADDED);
            answers.put(msft.id(), GrantChain.Answer.ADDED);
            chain(GrantChain.State.INTACT, answers);
            Map<String, Object> v = values();
            assertThat(list(v.get("added"))).containsExactly(
                    Map.of("value", "AAPL", "ref", ApprovalService.ref(aapl.id())),
                    Map.of("value", "MSFT", "ref", ApprovalService.ref(msft.id())));
            assertThat(list(v.get("notAdded"))).containsExactly(
                    Map.of("value", "NVDA", "ref", ApprovalService.ref(nvda.id())));
            assertThat(v.get("record")).isEqualTo("intact");
            assertThat(v.get("note")).isNull();
        }

        @Test
        @DisplayName("a record of answers that doesn't check out: no value is listed, and the box says why")
        void changedRecord() {
            StoredHold msft = add(HoldStatus.APPROVED, "MSFT", SUB, taskId);
            chain(GrantChain.State.CHANGED, Map.of(msft.id(), GrantChain.Answer.ADDED));
            Map<String, Object> v = values();
            assertThat(list(v.get("added"))).isEmpty();
            assertThat(list(v.get("notAdded"))).isEmpty();
            assertThat(v.get("record")).isEqualTo("changed");
            assertThat(v.get("note")).isEqualTo(TaskViewService.VALUES_CHANGED);
        }

        @Test
        @DisplayName("a record this gateway can't check (its key isn't here, or it can't be read now): nothing listed")
        void uncheckedRecord() {
            chain(GrantChain.State.KEY_UNAVAILABLE, Map.of());
            assertThat(values()).containsEntry("record", "unchecked")
                    .containsEntry("note", TaskViewService.VALUES_UNCHECKED);
            when(holds.answersChain(taskId)).thenThrow(new IllegalStateException("database down"));
            Map<String, Object> v = values();
            assertThat(v).containsEntry("record", "unchecked").containsEntry("note", TaskViewService.VALUES_UNCHECKED);
            assertThat(list(v.get("added"))).isEmpty();
        }

        @Test
        @DisplayName("an answer on someone else's card, or another request's, is never listed")
        void onlyTheirOwn() {
            StoredHold theirs = add(HoldStatus.APPROVED, "MSFT", "someone-else", taskId);
            StoredHold other = add(HoldStatus.APPROVED, "AAPL", SUB, UUID.randomUUID());
            StoredHold mine = add(HoldStatus.REJECTED, "NVDA", SUB, taskId);
            Map<UUID, GrantChain.Answer> answers = new java.util.LinkedHashMap<>();
            answers.put(theirs.id(), GrantChain.Answer.ADDED);
            answers.put(other.id(), GrantChain.Answer.ADDED);
            answers.put(mine.id(), GrantChain.Answer.NOT_ADDED);
            chain(GrantChain.State.INTACT, answers);
            Map<String, Object> v = values();
            assertThat(list(v.get("added"))).isEmpty();
            assertThat(list(v.get("notAdded"))).extracting(m -> m.get("value")).containsExactly("NVDA");
        }
    }

    @Nested
    @DisplayName("approvals")
    class Approvals {

        private final List<StoredHold> newestFirst = new ArrayList<>();
        /** The effect the next hold's record has. */
        private String effect = "WRITE";

        private StoredHold hold(HoldKind kind, HoldCard card, HoldStatus status, boolean carriesCall,
                                String ownerSub, String tenant, UUID forTask, long exp) {
            UUID id = UUID.randomUUID();
            HoldEnvelope env = new HoldEnvelope(HoldStore.FORMAT_VERSION, id.toString(), tenant, new HoldEnvelope.Task(forTask.toString(), "s"),
                    new HoldEnvelope.Owner(ownerSub, IDP), kind.name(), card.name(), List.of(), List.of(), null,
                    new HoldEnvelope.Capability("TOOL", "broker_place_order", "broker", "place_order", "MCP"),
                    new HoldEnvelope.Actor("k", null, "session", false),
                    carriesCall ? new HoldEnvelope.Call("mac", "argsMac", "pdpMac") : null,
                    new HoldEnvelope.Flags(false, null, false, false, false, effect), null, null, "corr", "trace",
                    null, IAT, exp);
            StoredHold h = new StoredHold(id, kind, card, status, forTask, "mac", "broker_place_order", tenant,
                    Instant.ofEpochSecond(exp), env);
            when(holds.verify(id)).thenReturn(new HoldCheck(HoldCheck.Result.VALID, h));
            newestFirst.add(0, h);
            when(holds.forTask(taskId)).thenReturn(List.copyOf(newestFirst));
            return h;
        }

        private StoredHold hold(HoldKind kind, HoldCard card, HoldStatus status) {
            return hold(kind, card, status, kind == HoldKind.CALL, SUB, TENANT, taskId, IAT + 600);
        }

        private List<Map<String, Object>> approvals(Instant now) {
            return list(reply(now).body().get("approvals"));
        }

        @BeforeEach
        void task() {
            given(order("TSLA", "BUY", "10").build());
            known();
        }

        @Test
        @DisplayName("Build order step 98: an answer the person released is finished with that answer, so the box says "
                + "so, never that an action ran; once an approved action ran too, it says that")
        void releasedAnswerNote() {
            com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore results =
                    mock(com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore.class);
            when(results.window(any(), any(), any())).thenReturn(Optional.of(
                    new com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore.Window(
                            Instant.ofEpochSecond(IAT + 900), 1, 0, Map.of())));
            view.setResultStore(results);
            hold(HoldKind.CALL, HoldCard.ANSWER_HELD, HoldStatus.DONE);
            ApprovalService.Reply r = reply(DURING);
            assertThat(list(r.body().get("approvals")).get(0)).containsEntry("answerHeld", true);
            assertThat(map(r.body().get("finish"))).containsEntry("available", true)
                    .containsEntry("note", TaskViewService.RELEASED_NOTE).containsEntry("released", true);
            hold(HoldKind.CALL, HoldCard.CHANGE_NOT_CONFIRMED, HoldStatus.DONE);
            assertThat(map(reply(DURING).body().get("finish"))).containsEntry("note", TaskViewService.FINISH_NOTE)
                    .containsEntry("released", null);
        }

        @Test
        @DisplayName("an answer already finished since the approved action ran isn't offered again, though its result "
                + "was never used; it is while that turn failed or hasn't answered, once another action ran, and while "
                + "an answer the person released is unused")
        void finishedSinceItRan() {
            com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore results =
                    mock(com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore.class);
            RunStore runs = mock(RunStore.class);
            view.setResultStore(results);
            view.setRunStore(runs);
            UUID refund = UUID.randomUUID();
            given(research("TSLA").build());
            TaskState s = known();
            kept(results, Map.of(refund, Instant.ofEpochSecond(IAT + 30)));
            ownStep(s, IAT + 5, true, TaskStep.Status.DONE); // the message's first turn
            assertThat(offered()).as("no turn finished it yet").isTrue();

            when(runs.lastGoneOnWith(TENANT, taskId, null)).thenReturn(Optional.of(at(IAT + 40)));
            assertThat(offered()).as("its turn hasn't answered yet").isTrue();
            ownStep(s, IAT + 41, false, TaskStep.Status.DONE);
            ownStep(s, IAT + 41, true, TaskStep.Status.FAILED);
            ownStep(s, IAT + 41, true, TaskStep.Status.WAITING);
            assertThat(offered()).as("its own step failed, so they can try again").isTrue();
            ownStep(s, IAT + 42, true, TaskStep.Status.DONE); // the same step as the first turn's: one row, seen again
            ApprovalService.Reply r = reply(Instant.ofEpochSecond(IAT + 60));
            assertThat(map(r.body().get("finish"))).containsEntry("available", false).containsEntry("until", null)
                    .containsEntry("note", null);
            assertThat(map(r.body().get("task"))).containsEntry("status", "active").containsEntry("nextStep", null);

            kept(results, Map.of(refund, Instant.ofEpochSecond(IAT + 30), UUID.randomUUID(),
                    Instant.ofEpochSecond(IAT + 50)));
            assertThat(offered()).as("another action ran since").isTrue();
            kept(results, Map.of(refund, Instant.ofEpochSecond(IAT + 40)));
            assertThat(offered()).as("the same second: which came first isn't known").isTrue();

            UUID released = hold(HoldKind.CALL, HoldCard.ANSWER_HELD, HoldStatus.DONE).id();
            kept(results, Map.of(refund, Instant.ofEpochSecond(IAT + 30)));
            assertThat(offered()).as("the released answer was used").isFalse();
            kept(results, Map.of(refund, Instant.ofEpochSecond(IAT + 30), released, Instant.ofEpochSecond(IAT + 31)));
            assertThat(offered()).as("the released answer wasn't").isTrue();

            kept(results, Map.of(refund, Instant.ofEpochSecond(IAT + 30)));
            when(runs.lastGoneOnWith(TENANT, taskId, null)).thenThrow(new IllegalStateException("db down"));
            assertThat(offered()).as("unread").isTrue();
            view.setRunStore(null);
            assertThat(offered()).as("no runs kept").isTrue();
        }

        private boolean offered() {
            return Boolean.TRUE.equals(map(reply(Instant.ofEpochSecond(IAT + 60)).body().get("finish"))
                    .get("available"));
        }

        /** These results are kept for the request, none of them used. */
        private void kept(com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore results,
                          Map<UUID, Instant> unused) {
            when(results.window(any(), any(), any())).thenReturn(Optional.of(
                    new com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore.Window(
                            Instant.ofEpochSecond(EXP + 60), unused.size(), 0, unused)));
        }

        /** One hand-over to the same agent: the message's own ({@code own}) or an agent's. */
        private void ownStep(TaskState s, long at, boolean own, TaskStep.Status status) {
            s.recordStep(TaskStep.of(Instant.ofEpochSecond(at), "agent", "support-desk", "help", own, status, null,
                    null));
        }

        private java.time.LocalDateTime at(long epochSecond) {
            return java.time.LocalDateTime.ofEpochSecond(epochSecond, 0, java.time.ZoneOffset.UTC);
        }

        @Test
        @DisplayName("oldest first, each with the same keys, the short reference and the tool, never its arguments")
        void shapeAndOrder() {
            StoredHold first = hold(HoldKind.CALL, HoldCard.CHANGE_NOT_CONFIRMED, HoldStatus.PENDING);
            StoredHold second = hold(HoldKind.BUDGET, HoldCard.BUDGET, HoldStatus.PENDING);
            List<Map<String, Object>> a = approvals(DURING);
            assertThat(a).extracting(m -> m.get("id")).containsExactly(first.id().toString(), second.id().toString());
            assertThat(a.get(0).keySet()).containsExactly("id", "ref", "kind", "title", "step", "effect", "status",
                    "message", "label", "meaning", "ruleKind", "carriesCall", "expiresAt", "tool");
            assertThat(a.get(0).get("step")).as("build order step 88: what kind of step waits").isEqualTo("tool");
            // Build order step 53: the label and meaning every screen shows, in the request's door's words.
            assertThat(a.get(0).get("label")).isEqualTo("Waiting for you");
            assertThat(a.get(0).get("meaning")).isNull();
            assertThat(a.get(1).get("label")).isEqualTo("Waiting for you");
            assertThat(a.get(1).get("meaning")).isEqualTo("Continue allows more lookups for this request. Stop ends "
                    + "this request.");
            assertThat(a.get(0).get("ref")).isEqualTo(first.id().toString().substring(0, 8));
            assertThat(a.get(0).get("kind")).isEqualTo("action");
            assertThat(a.get(0).get("carriesCall")).isEqualTo(true);
            assertThat(a.get(0).get("expiresAt")).isEqualTo(Instant.ofEpochSecond(IAT + 600).toString());
            assertThat(a.get(0).get("tool")).isEqualTo(Map.of("service", "broker", "action", "place_order"));
            assertThat(a.get(1).get("kind")).isEqualTo("continue");
            assertThat(a.get(1).get("carriesCall")).isEqualTo(false);
        }

        @Test
        @DisplayName("each says whether its step looks something up, changes it or sends it, as its record has it, so "
                + "the app can tell a look-up that ran from an action that did")
        void effects() {
            for (String recorded : new String[]{"READ", "WRITE", "SEND", null, "something else"}) {
                effect = recorded;
                hold(HoldKind.CALL, "READ".equals(recorded) ? HoldCard.ANSWER_HELD : HoldCard.CHANGE_NOT_CONFIRMED,
                        HoldStatus.DONE);
            }
            assertThat(approvals(DURING)).extracting(m -> m.get("effect"))
                    .containsExactly("READ", "WRITE", "SEND", null, null);
            assertThat(approvals(DURING)).extracting(m -> m.get("answerHeld"))
                    .containsExactly(true, null, null, null, null);
        }

        @Test
        @DisplayName("the request's cards read the words of the door it came through (build order step 52); a door "
                + "without wording of its own reads the neutral words")
        void wordsOfTheRequestsDoor() {
            view.setWording(new WordingRenderer((tenant, door) ->
                    FRONT_DOOR.equals(door) ? FinanceWording.get() : Wording.NEUTRAL));
            hold(HoldKind.CALL, HoldCard.CHANGE_NOT_CONFIRMED, HoldStatus.PENDING);
            hold(HoldKind.BUDGET, HoldCard.BUDGET, HoldStatus.PENDING);
            assertThat(approvals(DURING)).extracting(m -> m.get("title"))
                    .containsExactly("Confirm this order", "This request needs more lookups. Continue?");

            TaskEnvelope there = envelope(taskId, order("TSLA", "BUY", "10").build()).times(IAT, EXP)
                    .frontDoor("support-portal").build();
            when(tasks.findOwnTurn(TENANT, SUB, IDP, "support-portal", TURN))
                    .thenReturn(Optional.of(stored(there, "ACTIVE")));
            ApprovalGuard.Person inPortal = new ApprovalGuard.Person(SUB, IDP, TENANT, "person", DURING,
                    "support-portal");
            assertThat(list(view.forTurn(inPortal, TURN, DURING).body().get("approvals")))
                    .extracting(m -> map(m).get("title"))
                    .containsExactly("Confirm this change", "This request needs more steps. Continue?");
        }

        @ParameterizedTest
        @EnumSource(HoldCard.class)
        @DisplayName("every card has its plain title")
        void titles(HoldCard card) {
            hold(card == HoldCard.BUDGET ? HoldKind.BUDGET : card == HoldCard.ADD ? HoldKind.ADD
                    : card == HoldCard.PLAN ? HoldKind.PLAN : HoldKind.CALL, card, HoldStatus.PENDING);
            String title = (String) approvals(DURING).get(0).get("title");
            assertThat(approvals(DURING).get(0).get("answerHeld")).as("only an answer waiting to be released")
                    .isEqualTo(card == HoldCard.ANSWER_HELD ? Boolean.TRUE : null);
            assertThat(title).isEqualTo(switch (card) {
                case PLAN -> "A plan for you to confirm before anything runs"; // build order step 114
                case HANDOVER -> "This hands your request to another assistant";
                case CHANGED_TOOL -> "This uses a tool that changed since it was reviewed";
                case UNLABELLED -> "This uses a tool nobody has reviewed yet";
                case UNCOVERED_INPUT -> "This uses an input of the tool nobody has reviewed";
                case CONDITION -> "Your request asked for this only on a condition";
                case QUESTION -> "Your request only asked about this";
                case CHANGE_IN_RESEARCH -> "This places an order, but your request was research-only";
                case CHANGE_NOT_CONFIRMED -> "Confirm this order";
                case NEW_RECIPIENT -> "This sends to someone your request didn't name"; // build order step 91
                case SEND -> "Confirm this send";
                case FREE_TEXT -> "This step's text carries an address or an amount your request doesn't include";
                case BUDGET -> "This request needs more lookups. Continue?";
                case ADD -> "Add these companies to your request?";
                case POLICY -> "An approval rule asks you to confirm this action";
                case PEER_INTERRUPTED -> "The other assistant stopped partway and needs more from you";
                case ANSWER_HELD -> "This answer waits for you: what it read came from an earlier answer, not your "
                        + "words";
            });
        }

        /** A row of the request's "Add these?" card asking to add this value, shown so, under this key. */
        private StoredHold addRow(HoldStatus status, String shown, String key) {
            StoredHold h = hold(HoldKind.ADD, HoldCard.ADD, status);
            HoldCheck c = new HoldCheck(HoldCheck.Result.VALID, h);
            when(holds.addValueShown(c)).thenReturn(Optional.of(shown));
            when(holds.addValueKey(c)).thenReturn(Optional.of(key));
            return h;
        }

        @Test
        @DisplayName("build order step 86: the values waiting to be added share the approvals page's title, which "
                + "names market-wide data alone and says 'these' beside a company; one already answered keeps its own")
        void addTitles() {
            addRow(HoldStatus.PENDING, "market-wide data", AddAnswers.WIDE);
            assertThat(approvals(DURING)).extracting(m -> m.get("title"))
                    .containsExactly("Add market-wide data to your request?");
            addRow(HoldStatus.PENDING, "NVDA", "NVDA");
            assertThat(approvals(DURING)).extracting(m -> m.get("title"))
                    .containsExactly("Add these to your request?", "Add these to your request?");
            addRow(HoldStatus.REJECTED, "AAPL", "AAPL");
            assertThat(approvals(DURING)).extracting(m -> m.get("title")).containsExactly(
                    "Add these to your request?", "Add these to your request?", "Add these companies to your request?");
            assertThat(approvals(Instant.ofEpochSecond(IAT + 601))).extracting(m -> m.get("title"))
                    .as("past their expiry nothing waits: each row its own").containsExactly(
                            "Add market-wide data to your request?", "Add these companies to your request?",
                            "Add these companies to your request?");
        }

        @Test
        @DisplayName("build order step 86: a value to add that can't be read now leaves the app's own title for values "
                + "to add, and every row still listed")
        void addTitleUnread() {
            StoredHold h = hold(HoldKind.ADD, HoldCard.ADD, HoldStatus.PENDING);
            when(holds.addValueShown(new HoldCheck(HoldCheck.Result.VALID, h)))
                    .thenThrow(new IllegalStateException("db down"));
            assertThat(approvals(DURING)).extracting(m -> m.get("title"))
                    .containsExactly("Add these companies to your request?");
        }

        @ParameterizedTest
        @EnumSource(HoldStatus.class)
        @DisplayName("every status has its word and message, for an action")
        void statuses(HoldStatus status) {
            hold(HoldKind.CALL, HoldCard.CHANGE_NOT_CONFIRMED, status);
            Map<String, Object> a = approvals(DURING).get(0);
            String[] expected = switch (status) {
                case PENDING -> new String[] {"waiting", "Waiting for your answer."};
                case EXECUTING -> new String[] {"running", "It's running now."};
                case APPROVED -> new String[] {"approved", "It was approved."};
                case DONE -> new String[] {"done", "It ran once."};
                case FAILED -> new String[] {"failed", "It didn't go through."};
                case OUTCOME_UNKNOWN -> new String[] {"unknown", "Whether it ran is unknown. It won't run again."};
                case REJECTED -> new String[] {"declined", "You declined it. It won't run."};
                case EXPIRED -> new String[] {"expired", "Nobody answered in time. It won't run."};
                case CANCELLED -> new String[] {"cancelled", "The request was stopped. It won't run."};
            };
            assertThat(a.get("status")).isEqualTo(expected[0]);
            assertThat(a.get("message")).isEqualTo(expected[1]);
        }

        @Test
        @DisplayName("Build order step 113: a card closed because the person meant another of their earlier values offers "
                + "asking again with that one, read from the request's own list; not for a plain no, a place that isn't "
                + "in the list, or a request their newer message ended")
        void askAgain() {
            StoredHold base = hold(HoldKind.CALL, HoldCard.CHANGE_NOT_CONFIRMED, HoldStatus.REJECTED);
            for (Map.Entry<String, String> e : Map.of(StoredHold.pickedOther(1), "AAPL", StoredHold.pickedOther(0),
                    "MSFT", StoredHold.pickedOther(2), "none", "declined by the person", "none").entrySet()) {
                given(order("TSLA", "BUY", "10").build().withEarlier(List.of(earlier("MSFT"), earlier("AAPL"))));
                StoredHold closed = new StoredHold(base.id(), base.kind(), base.card(), base.status(), base.taskId(),
                        base.callMac(), base.publicName(), base.tenant(), base.expiresAt(), base.envelope(),
                        e.getKey());
                when(holds.verify(base.id())).thenReturn(new HoldCheck(HoldCheck.Result.VALID, closed));
                when(holds.forTask(taskId)).thenReturn(List.of(closed));
                Map<String, Object> row = approvals(DURING).get(0);
                assertThat(row.getOrDefault("askAgain", "none")).as(e.getKey()).isEqualTo(e.getValue());
                assertThat(row).containsEntry("label", "none".equals(e.getValue()) && !e.getKey().startsWith("picked")
                        ? "Declined" : "Not the one you meant").containsEntry("status", "declined");
            }
        }

        private com.ws.wsAgenticSecurityGateway.intent.model.EarlierValue earlier(String value) {
            return new com.ws.wsAgenticSecurityGateway.intent.model.EarlierValue(value, UUID.randomUUID().toString(),
                    IAT - 60);
        }

        @Test
        @DisplayName("M0b: an approval withdrawn because the request ran a step with checks off says why and is marked "
                + "withdrawn; one cancelled by a stop is not")
        void withdrawn() {
            StoredHold stopped = hold(HoldKind.CALL, HoldCard.SEND, HoldStatus.CANCELLED);
            StoredHold base = hold(HoldKind.CALL, HoldCard.CHANGE_NOT_CONFIRMED, HoldStatus.CANCELLED);
            StoredHold off = new StoredHold(base.id(), base.kind(), base.card(), base.status(), base.taskId(),
                    base.callMac(), base.publicName(), base.tenant(), base.expiresAt(), base.envelope(),
                    StoredHold.WITHDRAWN_INTENT_OFF);
            when(holds.verify(off.id())).thenReturn(new HoldCheck(HoldCheck.Result.VALID, off));
            when(holds.forTask(taskId)).thenReturn(List.of(off, stopped));

            List<Map<String, Object>> a = approvals(DURING);

            Map<String, Object> w = a.stream().filter(m -> off.id().toString().equals(m.get("id"))).findFirst()
                    .orElseThrow();
            assertThat(w).containsEntry("withdrawn", true).containsEntry("status", "cancelled");
            assertThat((String) w.get("message")).contains("task checks were switched off");
            Map<String, Object> s = a.stream().filter(m -> stopped.id().toString().equals(m.get("id"))).findFirst()
                    .orElseThrow();
            assertThat(s).doesNotContainKey("withdrawn")
                    .containsEntry("message", "The request was stopped. It won't run.");
        }

        @ParameterizedTest
        @org.junit.jupiter.params.provider.ValueSource(strings = {StoredHold.WITHDRAWN_INTENT_OFF, "repeat-limit:5", "refusal-limit:50", "person", "repeat-limit",
            "the person stopped this request", "the request was stopped: a step repeated too often",
            "the request was stopped: too many steps were refused", "loop", "stopped", "", "repeat-limit:x",
            "repeat-limit:0", "person:3", "checks-off", "admin", StoredHold.WITHDRAWN_BY_ADMIN, "admin:2"})
        @DisplayName("M0b + step 23: a cancelled approval's text is picked by its reason: only intent-off reads "
                + "withdrawn, a limit is named with its number; step 13: an administrator's are marked as theirs")
        void cancelledTextByCode(String reason) {
            StoredHold base = hold(HoldKind.CALL, HoldCard.SEND, HoldStatus.CANCELLED);
            StoredHold h = new StoredHold(base.id(), base.kind(), base.card(), base.status(), base.taskId(),
                    base.callMac(), base.publicName(), base.tenant(), base.expiresAt(), base.envelope(), reason);
            when(holds.verify(h.id())).thenReturn(new HoldCheck(HoldCheck.Result.VALID, h));
            when(holds.forTask(taskId)).thenReturn(List.of(h));

            Map<String, Object> a = approvals(DURING).get(0);

            if (StoredHold.WITHDRAWN_INTENT_OFF.equals(reason)) {
                assertThat(a).containsEntry("withdrawn", true).containsEntry("message", ApprovalService.WITHDRAWN_OFF);
            } else if ("admin".equals(reason) || StoredHold.WITHDRAWN_BY_ADMIN.equals(reason)) {
                assertThat(a).doesNotContainKey("withdrawn").containsEntry("withdrawnBy", "admin")
                        .containsEntry("message", ApprovalServiceTest.stoppedCard(reason));
            } else {
                assertThat(a).doesNotContainKey("withdrawn")
                        .containsEntry("message", ApprovalServiceTest.stoppedCard(reason));
            }
        }

        @Test
        @DisplayName("a waiting approval past its time reads 'expired'")
        void pendingExpired() {
            hold(HoldKind.CALL, HoldCard.SEND, HoldStatus.PENDING);
            Map<String, Object> a = approvals(Instant.ofEpochSecond(IAT + 600)).get(0);
            assertThat(a.get("status")).isEqualTo("expired");
            assertThat(a.get("message")).isEqualTo("Nobody answered in time. It won't run.");
        }

        @Test
        @DisplayName("a 'continue?' question: its own words when done or failed")
        void continueWords() {
            hold(HoldKind.BUDGET, HoldCard.BUDGET, HoldStatus.DONE, false, SUB, TENANT, taskId, IAT + 600);
            hold(HoldKind.BUDGET, HoldCard.BUDGET, HoldStatus.DONE, true, SUB, TENANT, taskId, IAT + 600);
            hold(HoldKind.BUDGET, HoldCard.BUDGET, HoldStatus.FAILED, true, SUB, TENANT, taskId, IAT + 600);
            assertThat(approvals(DURING)).extracting(m -> m.get("message")).containsExactly(
                    "You continued this request.",
                    "It ran once.",
                    "You continued this request, but its waiting lookup didn't go through.");
        }

        @Test
        @DisplayName("someone else's, another tenant's, another request's or an edited approval is left out")
        void onlyOwnIntact() {
            StoredHold own = hold(HoldKind.CALL, HoldCard.SEND, HoldStatus.PENDING);
            hold(HoldKind.CALL, HoldCard.SEND, HoldStatus.PENDING, true, "someone-else", TENANT, taskId, IAT + 600);
            hold(HoldKind.CALL, HoldCard.SEND, HoldStatus.PENDING, true, SUB, "other-tenant", taskId, IAT + 600);
            hold(HoldKind.CALL, HoldCard.SEND, HoldStatus.PENDING, true, SUB, TENANT, UUID.randomUUID(), IAT + 600);
            StoredHold edited = hold(HoldKind.CALL, HoldCard.SEND, HoldStatus.PENDING);
            when(holds.verify(edited.id())).thenReturn(HoldCheck.of(HoldCheck.Result.EDITED));
            StoredHold gone = hold(HoldKind.CALL, HoldCard.SEND, HoldStatus.PENDING);
            when(holds.verify(gone.id())).thenReturn(HoldCheck.of(HoldCheck.Result.NONE));
            assertThat(approvals(DURING)).extracting(m -> m.get("id")).containsExactly(own.id().toString());
        }

        @Test
        @DisplayName("the approvals store failing: no approvals, still a 200 with the rest of the request")
        void storeFails() {
            when(holds.forTask(taskId)).thenThrow(new IllegalStateException("db down"));
            ApprovalService.Reply r = reply(DURING);
            assertThat(r.status()).isEqualTo(200);
            assertThat(r.body().get("approvals")).isEqualTo(List.of());
            assertThat(map(r.body().get("task")).get("kind")).isEqualTo("change");
        }

        @Test
        @DisplayName("failing midway keeps what was read, oldest first")
        void failsMidway() {
            StoredHold older = hold(HoldKind.CALL, HoldCard.SEND, HoldStatus.PENDING);
            StoredHold newer = hold(HoldKind.CALL, HoldCard.SEND, HoldStatus.DONE);
            when(holds.verify(older.id())).thenThrow(new IllegalStateException("db down"));
            assertThat(approvals(DURING)).extracting(m -> m.get("id")).containsExactly(newer.id().toString());
        }
    }

    // ── Why, in plain names (build order step 19) ────────────────────────────────────────────────────

    private static final Map<String, Object> PLAIN_404 = Map.of("error", "This request wasn't found.", "intent", "off");

    @Test
    @DisplayName("step 19: a request that fell back says why in the person's plain name; the recorded cause never "
            + "leaves the gateway")
    void readCause() throws Exception {
        Map<String, String> expected = new java.util.LinkedHashMap<>();
        expected.put("model-down", "reader-unavailable");
        expected.put("model-mismatch", "reader-unavailable");
        expected.put("model-error", "reader-unavailable");
        expected.put("not-configured", "reader-unavailable");
        expected.put("timeout", "reader-slow");
        expected.put("unsure", "unsure");
        expected.put("invalid-output", "unsure");
        expected.put("something-new", "unsure");
        known();
        for (Map.Entry<String, String> e : expected.entrySet()) {
            given(fallback(e.getKey()));
            ApprovalService.Reply r = reply(DURING);
            Map<String, Object> task = map(r.body().get("task"));
            assertThat(task.get("fallback")).as(e.getKey()).isEqualTo(true);
            assertThat(task.get("readCause")).as(e.getKey()).isEqualTo(e.getValue());
            // build order step 54: what the safe defaults let it do, in the door's words, for the box's note
            assertThat(task.get("safeDefaults")).as(e.getKey())
                    .isEqualTo("safe defaults apply: reads only, up to 10 companies you add; no orders or sends.");
            if (!e.getKey().equals(e.getValue())) {
                String json = new ObjectMapper().writeValueAsString(r.body());
                assertThat(json).as(e.getKey()).doesNotContain("\"" + e.getKey() + "\"");
            }
        }
        given(research("TSLA").build());
        assertThat(task(DURING)).containsEntry("readCause", null).containsEntry("fallback", false)
                .containsEntry("safeDefaults", null);
        view.setWording(WordingRenderer.NEUTRAL);
        given(fallback("timeout"));
        assertThat(task(DURING)).as("a door with no words of its own reads the neutral ones")
                .containsEntry("safeDefaults", "safe defaults apply: reads only, up to 10 values you add; no changes or "
                        + "sends.");
    }

    @Test
    @DisplayName("step 23: every stopped request says what stopped it (a limit with the number it runs with), an "
            + "ended one that its time ran out, and each what the person can do next; an open one says neither")
    void stopCause() {
        TaskEnvelope env = envelope(taskId, research("TSLA").build()).times(IAT, EXP).build();
        known();
        Object[][] cases = {
                {TaskStore.STOP_INTENT_OFF, "checks-off", null, "send-again"},
                {TaskStore.STOP_PERSON, "person", null, "send-again"},
                {TaskStore.STOP_LOOP, "repeat-limit", 5, "send-again"},
                {TaskStore.STOP_REFUSALS, "refusal-limit", 50, "narrow-request"},
                {"something else", null, null, "send-again"},
                {null, null, null, "send-again"},
        };
        for (Object[] c : cases) {
            when(tasks.findOwnTurn(TENANT, SUB, IDP, FRONT_DOOR, TURN)).thenReturn(Optional.of(
                    new StoredTask(taskId, env, STOPPED, "trace", (String) c[0], false)));
            assertThat(task(DURING)).as(String.valueOf(c[0])).containsEntry("status", "stopped")
                    .containsEntry("stopCause", c[1]).containsEntry("stopLimit", c[2]).containsEntry("nextStep", c[3]);
        }

        given(research("TSLA").build());
        assertThat(task(DURING)).containsEntry("status", "active").containsEntry("stopCause", null)
                .containsEntry("stopLimit", null).containsEntry("nextStep", null);
        assertThat(task(Instant.ofEpochSecond(EXP))).containsEntry("status", "ended").containsEntry("stopCause", "time")
                .containsEntry("stopLimit", null).containsEntry("nextStep", "send-again");

        // Build order step 72: ended by the person's newer message, during its time or after it; the newer message
        // is already the next step.
        when(tasks.findOwnTurn(TENANT, SUB, IDP, FRONT_DOOR, TURN)).thenReturn(Optional.of(
                new StoredTask(taskId, env, "SUPERSEDED", "trace", TaskStore.END_NEWER_MESSAGE, false)));
        for (Instant at : List.of(DURING, Instant.ofEpochSecond(EXP + 10))) {
            assertThat(task(at)).containsEntry("status", "ended").containsEntry("stopCause", "newer-message")
                    .containsEntry("stopLimit", null).containsEntry("nextStep", null);
        }
    }

    @Test
    @DisplayName("step 23: the next step is to answer what still waits, unless the request was stopped (its cards were "
            + "withdrawn); a request the refusal limit stopped is best sent again narrower")
    void nextStep() {
        List<Map<String, Object>> waiting = List.of(Map.of("status", "done"), Map.of("status", "waiting"));
        List<Map<String, Object>> none = List.of(Map.of("status", "expired"));
        assertThat(TaskViewService.nextStep("active", null, waiting)).isEqualTo("answer-waiting");
        assertThat(TaskViewService.nextStep("ended", null, waiting)).isEqualTo("answer-waiting");
        assertThat(TaskViewService.nextStep("stopped", StopCause.PERSON, waiting)).isEqualTo("send-again");
        assertThat(TaskViewService.nextStep("active", null, none)).isNull();
        assertThat(TaskViewService.nextStep("active", null, null)).isNull();
        assertThat(TaskViewService.nextStep("ended", null, none)).isEqualTo("send-again");
        assertThat(TaskViewService.nextStep("stopped", StopCause.REFUSAL_LIMIT, none)).isEqualTo("narrow-request");
        assertThat(TaskViewService.nextStep("stopped", StopCause.REPEAT_LIMIT, none)).isEqualTo("send-again");
        assertThat(TaskViewService.nextStep("stopped", null, none)).isEqualTo("send-again");
        // step 13: a request an administrator ended: ask them before sending it again
        assertThat(TaskViewService.nextStep("stopped", StopCause.ADMIN, none)).isEqualTo("ask-admin");
        assertThat(TaskViewService.nextStep("stopped", StopCause.ADMIN, waiting))
                .as("its cards were withdrawn").isEqualTo("ask-admin");
        // step 72: ended by the person's newer message: an exact action still waiting comes first, else nothing
        assertThat(TaskViewService.nextStep("ended", StopCause.NEWER_MESSAGE, waiting)).isEqualTo("answer-waiting");
        assertThat(TaskViewService.nextStep("ended", StopCause.NEWER_MESSAGE, none)).isNull();
        assertThat(TaskViewService.nextStep("ended", StopCause.NEWER_MESSAGE, none, true))
                .as("no finishing an answer the person moved on from").isNull();
    }

    @Test
    @DisplayName("step 71: after an approved action ran, the next step is to finish the answer, while its result is "
            + "kept and unused; anything still waiting comes first, and a stopped request has none")
    void finishTheAnswer() {
        com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore results =
                mock(com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore.class);
        Instant until = Instant.ofEpochSecond(EXP + 420);
        when(results.window(org.mockito.ArgumentMatchers.eq(taskId), org.mockito.ArgumentMatchers.eq(TENANT), any()))
                .thenReturn(Optional.of(new com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore.Window(
                        until, 1, 0, Map.of())));
        given(research("TSLA").build());
        Map<String, Object> noStore = map(reply(Instant.ofEpochSecond(EXP + 120)).body().get("finish"));
        assertThat(noStore).containsEntry("available", false).containsEntry("until", null).containsEntry("note", null);

        view.setResultStore(results);
        ApprovalService.Reply r = reply(Instant.ofEpochSecond(EXP + 120)); // minute 7 of a 5-minute request
        assertThat(map(r.body().get("finish"))).containsEntry("available", true)
                .containsEntry("until", until.toString()).containsEntry("note", TaskViewService.FINISH_NOTE)
                .containsEntry("released", null);
        assertThat(map(r.body().get("task"))).containsEntry("status", "ended")
                .containsEntry("nextStep", "finish-answer");

        when(results.window(any(), any(), any())).thenReturn(Optional.of(
                new com.ws.wsAgenticSecurityGateway.intent.result.RequestResultStore.Window(until, 1, 1,
                        Map.of())));
        assertThat(map(reply(Instant.ofEpochSecond(EXP + 130)).body().get("finish"))).as("already used")
                .containsEntry("available", false);

        when(results.window(any(), any(), any())).thenThrow(new IllegalStateException("db down"));
        assertThat(map(reply(Instant.ofEpochSecond(EXP + 140)).body().get("finish"))).as("never throws")
                .containsEntry("available", false);

        given(research("TSLA").build(), STOPPED);
        org.mockito.Mockito.reset(results);
        assertThat(map(reply(Instant.ofEpochSecond(EXP + 150)).body().get("finish"))).containsEntry("available", false);
        verifyNoInteractions(results);

        List<Map<String, Object>> waiting = List.of(Map.of("status", "waiting"));
        assertThat(TaskViewService.nextStep("ended", null, waiting, true)).isEqualTo("answer-waiting");
        assertThat(TaskViewService.nextStep("active", null, List.of(), true)).isEqualTo("finish-answer");
        assertThat(TaskViewService.nextStep("stopped", StopCause.PERSON, List.of(), true)).isEqualTo("send-again");
        assertThat(TaskViewService.nextStep("ended", null, List.of(), false)).isEqualTo("send-again");
    }

    @Test
    @DisplayName("Build order step 98: an answer finished only with answers the person released says so, as nothing "
            + "they approved ran; one with an approved action that ran, or with no card that went through, doesn't")
    void releasedOnly() {
        Map<String, Object> released = new java.util.HashMap<>(Map.of("status", "done", "answerHeld", true));
        Map<String, Object> ran = Map.of("status", "done");
        Map<String, Object> waiting = Map.of("status", "waiting");
        Map<String, Object> declined = new java.util.HashMap<>(Map.of("status", "declined", "answerHeld", true));
        assertThat(TaskViewService.releasedOnly(List.of(released))).isTrue();
        assertThat(TaskViewService.releasedOnly(List.of(waiting, released, declined))).isTrue();
        assertThat(TaskViewService.releasedOnly(List.of(released, ran))).as("an action ran too").isFalse();
        assertThat(TaskViewService.releasedOnly(List.of(ran))).isFalse();
        assertThat(TaskViewService.releasedOnly(List.of(waiting, declined))).as("nothing went through").isFalse();
        assertThat(TaskViewService.releasedOnly(List.of())).isFalse();
        assertThat(TaskViewService.RELEASED_NOTE).doesNotContain("action").contains("Finish the answer");
    }

    @Test
    @DisplayName("step 19: a message that got no request says why, as an On step noted it on the message's own run")
    void noRequestCause() {
        RunStore runs = mock(RunStore.class);
        view.setRunStore(runs);
        when(runs.noTaskCause(new RunKey(TENANT, SUB, FRONT_DOOR, TURN))).thenReturn(Optional.of("too-many-messages"));

        ApprovalService.Reply r = reply(DURING);

        assertThat(r.status()).isEqualTo(404);
        assertThat(r.body()).isEqualTo(Map.of("error", "This request wasn't found.", "intent", "off",
                "noRequest", "too-many-messages"));
    }

    @Test
    @DisplayName("step 19: nothing noted, a note that can't be read, or no runs kept: the same plain 404")
    void noRequestCauseMissing() {
        assertThat(reply(DURING).body()).isEqualTo(PLAIN_404);

        RunStore runs = mock(RunStore.class);
        view.setRunStore(runs);
        when(runs.noTaskCause(any())).thenReturn(Optional.empty());
        assertThat(reply(DURING).body()).isEqualTo(PLAIN_404);

        when(runs.noTaskCause(any())).thenThrow(new IllegalStateException("db down"));
        assertThat(reply(DURING).body()).isEqualTo(PLAIN_404);
    }

    @Test
    @DisplayName("step 19: only the asking person's own message is looked up, a turn id that isn't one isn't, and a "
            + "Watch only request stays the plain 404 without reading its run")
    void ownMessageOnly() {
        RunStore runs = mock(RunStore.class);
        view.setRunStore(runs);
        when(runs.noTaskCause(new RunKey(TENANT, "someone-else", FRONT_DOOR, TURN)))
                .thenReturn(Optional.of("too-many-messages"));
        when(runs.noTaskCause(new RunKey(TENANT, SUB, FRONT_DOOR, TURN))).thenReturn(Optional.empty());
        assertThat(reply(DURING).body()).isEqualTo(PLAIN_404);

        assertThat(view.forTurn(person, "not a turn", DURING).body()).isEqualTo(PLAIN_404);
        verify(runs, never()).noTaskCause(new RunKey(TENANT, SUB, FRONT_DOOR, "not a turn"));

        TaskEnvelope env = envelope(taskId, research("TSLA").build()).times(IAT, EXP).build();
        when(tasks.findOwnTurn(TENANT, SUB, IDP, FRONT_DOOR, TURN)).thenReturn(Optional.of(
                new StoredTask(taskId, env, "ACTIVE", "trace", null, true)));
        org.mockito.Mockito.clearInvocations(runs);
        assertThat(reply(DURING).body()).isEqualTo(PLAIN_404);
        verifyNoInteractions(runs);
    }
}
