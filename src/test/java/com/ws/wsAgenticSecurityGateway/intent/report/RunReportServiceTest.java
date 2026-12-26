package com.ws.wsAgenticSecurityGateway.intent.report;

import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditModule;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.entity.PdpAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.service.AuditGapTracker;
import com.ws.wsAgenticSecurityGateway.intent.door.DoorRegistry;
import com.ws.wsAgenticSecurityGateway.intent.door.DoorSetting;
import com.ws.wsAgenticSecurityGateway.intent.repository.IntentTaskRepository;
import com.ws.wsAgenticSecurityGateway.intent.run.IntentRunEntity;
import com.ws.wsAgenticSecurityGateway.intent.run.IntentRunRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyCollection;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.mockito.Mockito.when;

/**
 * Intent engine M0b step 10: a run's report from its records, with every read scoped to the tenant. Steps come out as
 * the shared contract says (decision records only in the ledger, and hold records found by the step's correlation id
 * though written without the run); Off runs are headed as such; Watch only shows what intent on would have done and
 * the time it added (the Watch capture plus the summed checks); gaps warn; a run too large is cut short; the request
 * is the gateway's reading, never the person's words; key values hide secrets and addresses; the run list pages.
 */
class RunReportServiceTest {

    private static final String TENANT = "tenant-a";
    private static final UUID RUN = UUID.fromString("5f0c2a64-9d1e-4b7a-8c3f-2e6d1a9b7c40");
    private static final UUID TASK = UUID.fromString("11111111-2222-4333-8444-555555555555");
    private static final ZoneId GATEWAY_ZONE = ZoneId.of("Asia/Kolkata");
    private static final ObjectMapper JSON = new ObjectMapper().registerModule(new JavaTimeModule())
            .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

    private IntentRunRepository runs;
    private GatewayAuditLogRepository gateway;
    private PdpAuditLogRepository pdp;
    private IntentTaskRepository tasks;
    private AuditGapTracker gaps;
    private RunReportService service;

    @BeforeEach
    void setUp() {
        runs = mock(IntentRunRepository.class);
        gateway = mock(GatewayAuditLogRepository.class);
        pdp = mock(PdpAuditLogRepository.class);
        tasks = mock(IntentTaskRepository.class);
        gaps = mock(AuditGapTracker.class);
        service = new RunReportService(runs, gateway, pdp, tasks, gaps, GATEWAY_ZONE);
        when(gaps.gapsBetween(any(), any(), any())).thenReturn(List.of());
    }

    private static IntentRunEntity run(String mode) {
        return IntentRunEntity.builder().id(RUN).wsTenantName(TENANT).origin("CONSOLE").ownerSub("person-sub")
                .ownerUsername("person").frontDoorAzp("agent-console").turnId("turn-1")
                .startedAt(LocalDateTime.parse("2026-12-12T23:50:00")) // UTC: 05:20 on the gateway's clock
                .lastActivityAt(LocalDateTime.parse("2026-12-12T23:51:00")).modeAtStart(mode)
                .taskId("OFF".equals(mode) ? null : TASK).build();
    }

    private static JsonNode fixture() throws IOException {
        return JSON.readTree(RunStepsContractTest.fixtureBytes());
    }

    private static JsonNode scenario(String name) throws IOException {
        for (JsonNode s : fixture().get("scenarios")) {
            if (s.get("name").asText().equals(name)) {
                return s;
            }
        }
        throw new IllegalArgumentException(name);
    }

    private static GatewayAuditLog row(JsonNode node) throws IOException {
        GatewayAuditLog r = JSON.treeToValue(node, GatewayAuditLog.class);
        r.setId(UUID.randomUUID());
        r.setWsTenantName(TENANT);
        return r;
    }

    /** A scenario's records as stored: the gateway's (run-stamped, except holds and expiries, as before the fix) and
     *  the decision ledger's. Every decision is in the ledger; the gateway's own decision record, when there is one,
     *  has no Watch only time (that column is the ledger's alone), so the report must take it from the ledger. */
    private record Stored(List<GatewayAuditLog> byRun, List<GatewayAuditLog> byCorrelation, List<PdpAuditLog> ledger) {
    }

    private static Stored stored(String... names) throws IOException {
        List<GatewayAuditLog> byRun = new ArrayList<>();
        List<GatewayAuditLog> byCorrelation = new ArrayList<>();
        List<PdpAuditLog> ledger = new ArrayList<>();
        for (String name : names) {
            JsonNode s = scenario(name);
            for (JsonNode node : s.get("chain")) {
                GatewayAuditLog r = row(node);
                boolean fromLedger = r.getModule() == AuditModule.PDP && r.getEventSequence() == null;
                if (r.getEventType() == AuditEventType.PDP_DECISION_RENDERED) {
                    ledger.add(PdpAuditLog.builder().id(UUID.randomUUID()).wsTenantName(TENANT)
                            .eventType(r.getEventType()).status(r.getStatus()).correlationId(r.getCorrelationId())
                            .pdpSubject(r.getAgentName()).pdpResource(r.getCapabilityName())
                            .pdpAction(r.getProtocolMethod()).pdpDecision(r.getPdpDecision())
                            .pdpPolicyId(r.getPdpPolicyId()).intentMode(r.getIntentMode())
                            .modeVersion(r.getModeVersion()).runId(r.getRunId()).wouldDecision(r.getWouldDecision())
                            .wouldPolicyId(r.getWouldPolicyId()).wouldReason(r.getWouldReason())
                            .wouldDurationUs(r.getWouldDurationUs()).timestamp(r.getTimestamp()).build());
                    if (fromLedger) {
                        continue;
                    }
                    r.setWouldDurationUs(null);
                }
                boolean holdLike = r.getModule() == AuditModule.INTENT;
                if (!holdLike) {
                    r.setRunId(RUN);
                    byRun.add(r);
                }
                byCorrelation.add(r);
            }
        }
        return new Stored(byRun, byCorrelation, ledger);
    }

    private void given(IntentRunEntity run, Stored s, GatewayAuditLog... more) {
        List<GatewayAuditLog> byRun = new ArrayList<>(s.byRun());
        byRun.addAll(List.of(more));
        when(runs.findByIdAndWsTenantName(RUN, TENANT)).thenReturn(Optional.of(run));
        when(gateway.findTop5001ByWsTenantNameAndRunIdOrderByTimestampAsc(TENANT, RUN)).thenReturn(byRun);
        when(gateway.findTop5001ByWsTenantNameAndCorrelationIdInOrderByTimestampAsc(eq(TENANT), anyCollection()))
                .thenReturn(s.byCorrelation());
        when(pdp.findTop5001ByWsTenantNameAndRunIdOrderByTimestampAsc(TENANT, RUN)).thenReturn(s.ledger());
        when(pdp.findTop5001ByWsTenantNameAndCorrelationIdInOrderByTimestampAsc(eq(TENANT), anyCollection()))
                .thenReturn(s.ledger());
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> steps(Map<String, Object> report) {
        return (List<Map<String, Object>>) report.get("steps");
    }

    private static Map<String, Object> step(Map<String, Object> report, String correlation) {
        return steps(report).stream()
                .filter(s -> correlation.equals(((Map<?, ?>) s.get("records")).get("correlation"))).findFirst()
                .orElseThrow();
    }

    private static JsonNode records(Map<String, Object> step) throws IOException {
        return JSON.readTree(JSON.writeValueAsString(step.get("records")));
    }

    private static GatewayAuditLog taskCreated(String json) throws IOException {
        GatewayAuditLog r = GatewayAuditLog.builder().id(UUID.randomUUID()).wsTenantName(TENANT)
                .eventType(AuditEventType.INTENT_TASK_CREATED).module(AuditModule.INTENT).runId(RUN)
                .requestPayload(JSON.readTree(json)).timestamp(LocalDateTime.parse("2026-12-13T05:20:40")).build();
        return r;
    }

    @Test
    @DisplayName("build order step 71: a run that finished an earlier run's answer says so and links it; the earlier run "
            + "lists the turns that finished it; a step answered with the approved result says so")
    void linkedTurns() throws IOException {
        UUID earlier = UUID.randomUUID();
        IntentRunEntity finishing = run("ON");
        finishing.setTaskId(null);
        finishing.setFinishTaskId(TASK);
        finishing.setFinishesRunId(earlier);
        given(finishing, stored("finish-order-answered-from-approved-result"));
        when(runs.findFinishing(TENANT, RUN)).thenReturn(List.of());
        Map<String, Object> report = service.report(finishing);
        Map<?, ?> header = (Map<?, ?>) report.get("run");
        assertThat(header.get("finishes")).isEqualTo(Map.of("runId", earlier.toString(), "kind", "answer",
                "text", "This turn finished the answer of an earlier run, with the result of an action the person "
                        + "approved there."));
        assertThat(header.get("finishedIn")).isEqualTo(List.of());
        Map<String, Object> served = step(report, "corr-24-finish-served");
        assertThat(served.get("outcomeLabel")).isEqualTo("Answered with the approved result; not sent again");
        assertThat(served.get("hold")).isEqualTo("Answered with the kept result of the call the person approved; "
                + "nothing was sent again (reference 243de31d)");

        finishing.setFinishesRunId(null);
        assertThat(((Map<?, ?>) ((Map<?, ?>) service.report(finishing).get("run")).get("finishes")).get("text"))
                .isEqualTo("This turn finished the answer of an earlier request, with the result of an action the "
                        + "person approved there.");

        IntentRunEntity asked = run("ON");
        IntentRunEntity later = run("ON");
        later.setId(UUID.randomUUID());
        later.setStartedAt(LocalDateTime.parse("2026-12-12T23:57:00"));
        given(asked, stored("on-order-held"));
        when(runs.findFinishing(TENANT, RUN)).thenReturn(List.of(later));
        Map<?, ?> askedHeader = (Map<?, ?>) service.report(asked).get("run");
        assertThat(askedHeader.get("finishes")).isNull();
        assertThat(askedHeader.get("finishedIn")).isEqualTo(List.of(Map.of("runId", later.getId().toString(),
                "kind", "answer", "startedAt", "2026-12-12T23:57:00Z")));
        when(runs.findFinishing(TENANT, RUN)).thenThrow(new IllegalStateException("db down"));
        assertThat(((Map<?, ?>) service.report(asked).get("run")).get("finishedIn")).as("still readable")
                .isEqualTo(List.of());
    }

    @Test
    @DisplayName("steps come out as the contract says, through the tenant's records: a decision only in the ledger, and "
            + "holds written without the run, found by the step's correlation id")
    void stepsAsTheContractSays() throws IOException {
        String[] names = {"on-lookup-sent", "on-order-held", "watch-would-stop-sent", "support-refund-same-hold"};
        given(run("WATCH"), stored(names));
        Map<String, Object> report = service.report(run("WATCH"));
        assertThat(steps(report)).hasSize(names.length);
        for (String name : names) {
            JsonNode s = scenario(name);
            assertThat(records(step(report, s.get("expect").get("correlation").asText())))
                    .as(name).isEqualTo(s.get("expect"));
        }
        // the held order expired without an answer, and says so
        Map<String, Object> held = step(report, "corr-02-order");
        assertThat(held.get("outcomeLabel")).isEqualTo("Not sent: nobody answered in time");
        assertThat(held.get("hold")).isEqualTo("Held for the person's answer (reference 243de31d)");
        assertThat(held.get("decidedBy")).isEqualTo("Intent rule: A change in a request for information");
        assertThat(held.get("reason")).isEqualTo("Your request was research-only");
    }

    @Test
    @DisplayName("a held step says how the person answered its card (build order step 68): every step held on that card "
            + "shows the last answer, a card that expired keeps its end, and an answered card isn't counted as waiting")
    @SuppressWarnings("unchecked")
    void heldStepsShowTheAnswer() throws IOException {
        String card = "7f3e9a10-2b4c-4d5e-8f60-718293a4b5c6";
        Object[][] cases = {
                {"APPROVE", "Approved by the person", 0L},
                {"REJECT", "Not sent: the person declined", 0L},
                {"STOP", "Not sent: the person stopped the request", 0L},
                {"CONTINUE", "The person let the request go on", 0L},
                {"SOMETHING", "Waiting for the person", 1L}};
        for (Object[] c : cases) {
            given(run("ON"), stored("support-refund-same-hold"), answer(card, (String) c[0], "2026-12-13T05:21:30"));
            Map<String, Object> report = service.report(run("ON"));
            Map<String, Object> held = step(report, "corr-07-refund");
            assertThat(held.get("outcomeLabel")).as((String) c[0]).isEqualTo(c[1]);
            assertThat((Map<String, Object>) report.get("counts")).as((String) c[0]).containsEntry("held", c[2]);
            // the shared contract keeps the step's own outcome
            assertThat(records(held).get("outcome").asText()).isEqualTo("held");
        }
        // the last answer counts; an answer for another card, or naming no card, changes nothing
        given(run("ON"), stored("support-refund-same-hold"), answer(card, "REJECT", "2026-12-13T05:21:30"),
                answer(card, "APPROVE", "2026-12-13T05:21:40"),
                answer("00000000-2b4c-4d5e-8f60-718293a4b5c6", "REJECT", "2026-12-13T05:21:50"),
                answer(null, "REJECT", "2026-12-13T05:21:55"));
        assertThat(step(service.report(run("ON")), "corr-07-refund").get("outcomeLabel"))
                .isEqualTo("Approved by the person");
        given(run("ON"), stored("support-refund-same-hold"), answer(card, "APPROVE", "2026-12-13T05:21:40"),
                answer(card, "REJECT", "2026-12-13T05:21:30"));
        assertThat(step(service.report(run("ON")), "corr-07-refund").get("outcomeLabel"))
                .isEqualTo("Approved by the person");
        // a card that expired keeps its end
        given(run("ON"), stored("on-order-held"),
                answer("243de31d-7c1a-4c55-9a0e-0d4f2a1b9c01", "APPROVE", "2026-12-13T05:30:00"));
        assertThat(step(service.report(run("ON")), "corr-02-order").get("outcomeLabel"))
                .isEqualTo("Not sent: nobody answered in time");
    }

    @Test
    @DisplayName("build order step 113: a card that asked which one the person meant says how they answered: the one its "
            + "step used, approved; or another, which closed it; a plain no stays a no, and other words change nothing")
    @SuppressWarnings("unchecked")
    void heldStepsShowThePick() throws IOException {
        String card = "7f3e9a10-2b4c-4d5e-8f60-718293a4b5c6";
        String[][] cases = {
                {"REJECT", "OTHER", "Not sent: the person meant a different one than it used",
                        "The person meant a different one than a held step used, so it was closed"},
                {"APPROVE", "HELD", "Approved by the person",
                        "The person picked the one they meant and approved a held step"},
                {"REJECT", null, "Not sent: the person declined", "The person declined a held step"},
                {"REJECT", "HELD", "Not sent: the person declined", "The person declined a held step"},
                {"APPROVE", "OTHER", "Approved by the person", "The person approved a held step"}};
        for (String[] c : cases) {
            GatewayAuditLog answered = answer(card, c[0], "2026-12-13T05:21:30");
            if (c[1] != null) {
                ((ObjectNode) answered.getRequestPayload()).put("pick", c[1]);
            }
            given(run("ON"), stored("support-refund-same-hold"), answered);
            Map<String, Object> report = service.report(run("ON"));
            Map<String, Object> held = step(report, "corr-07-refund");
            assertThat(held.get("outcomeLabel")).as(c[0] + " " + c[1]).isEqualTo(c[2]);
            assertThat((Map<String, Object>) report.get("counts")).as(c[0] + " " + c[1]).containsEntry("held", 0L);
            assertThat(records(held).get("outcome").asText()).as("the shared contract keeps the step's own outcome")
                    .isEqualTo("held");
            assertThat((List<Map<String, Object>>) report.get("events")).extracting(e -> e.get("text"))
                    .contains(c[3]);
        }
    }

    @Test
    @DisplayName("step 69: a step held until the person added the values it reads ends when every value is answered: "
            + "added once all were added, not added as soon as one wasn't; the grants list each answer, the value "
            + "hidden with its match, and the events say so")
    @SuppressWarnings("unchecked")
    void addedValues() throws IOException {
        String first = "7f3e9a10-2b4c-4d5e-8f60-718293a4b5c6";
        String second = "8a4f0b21-3c5d-4e6f-9071-8293a4b5c6d7";
        Object[][] cases = {
                {new String[]{"APPROVE", "APPROVE"}, "Added to the request by the person", 0L},
                {new String[]{"APPROVE", "REJECT"}, "Not sent: the person didn't add a value it reads", 0L},
                {new String[]{"REJECT", null}, "Not sent: the person didn't add a value it reads", 0L},
                {new String[]{"APPROVE", null}, "Waiting for the person", 1L}};
        for (Object[] c : cases) {
            String[] answers = (String[]) c[0];
            Stored s = asAdd(stored("support-refund-same-hold"), "corr-07-refund", "ADD_ASKED", first, second);
            List<GatewayAuditLog> more = new ArrayList<>();
            more.add(addAnswer(first, answers[0], "2026-12-13T05:21:30", 2));
            if (answers[1] != null) {
                more.add(addAnswer(second, answers[1], "2026-12-13T05:21:40", 3));
            }
            given(run("ON"), s, more.toArray(GatewayAuditLog[]::new));
            Map<String, Object> report = service.report(run("ON"));
            String as = String.join(",", java.util.Arrays.stream(answers).map(String::valueOf).toList());
            Map<String, Object> held = step(report, "corr-07-refund");
            assertThat(held.get("outcomeLabel")).as(as).isEqualTo(c[1]);
            assertThat((Map<String, Object>) report.get("counts")).as(as).containsEntry("held", c[2]);
            assertThat(records(held).get("outcome").asText()).as("the contract keeps the step's own outcome")
                    .isEqualTo("held");
            List<Map<String, Object>> grants = (List<Map<String, Object>>) report.get("grants");
            assertThat(grants).as(as).hasSize(more.size());
            Map<String, Object> g = grants.get(0);
            assertThat(g.get("ref")).isEqualTo("7f3e9a10");
            assertThat(g.get("added")).isEqualTo("APPROVE".equals(answers[0]));
            assertThat(g.get("label")).isEqualTo("APPROVE".equals(answers[0]) ? "Added to the request by the person"
                    : "Not added: the person chose not to add it");
            assertThat(g.get("value")).as("never the value itself").isEqualTo("hidden (2 characters)");
            assertThat(g.get("match")).isEqualTo("k1:AAAAAAAAAAAAAAAAAAAAA2");
            assertThat(g.get("at")).isNotNull();
            List<String> texts = ((List<Map<String, Object>>) report.get("events")).stream()
                    .map(e -> (String) e.get("text")).toList();
            assertThat(texts).as(as).contains("APPROVE".equals(answers[0]) ? "The person added a value to the request"
                    : "The person chose not to add a value to the request");
        }
        // an answer about something else isn't a grant
        given(run("ON"), stored("support-refund-same-hold"), answer(first, "APPROVE", "2026-12-13T05:21:30"));
        assertThat((List<?>) service.report(run("ON")).get("grants")).isEmpty();

        // A step that only waited on values another step had asked about isn't kept: once they are added it still
        // wasn't sent, and Runs says the assistant has to ask again; declined, it reads as any other.
        String notKept = "Not sent: the person added the value it waited on; the assistant has to ask again";
        Stored waited = asAdd(stored("support-refund-same-hold"), "corr-07-refund", "ADD_WAITING", first, second);
        given(run("ON"), waited, addAnswer(first, "APPROVE", "2026-12-13T05:21:30", 2),
                addAnswer(second, "APPROVE", "2026-12-13T05:21:40", 3));
        Map<String, Object> report = service.report(run("ON"));
        assertThat(step(report, "corr-07-refund").get("outcomeLabel")).isEqualTo(notKept);
        assertThat((Map<String, Object>) report.get("counts")).containsEntry("held", 0L);
        given(run("ON"), asAdd(stored("support-refund-same-hold"), "corr-07-refund", "ADD_WAITING", first, second),
                addAnswer(first, "APPROVE", "2026-12-13T05:21:30", 2), addAnswer(second, "REJECT", "2026-12-13T05:21:40", 3));
        assertThat(step(service.report(run("ON")), "corr-07-refund").get("outcomeLabel"))
                .isEqualTo("Not sent: the person didn't add a value it reads");
        given(run("ON"), asAdd(stored("support-refund-same-hold"), "corr-07-refund", "ADD_WAITING", first, second),
                addAnswer(first, "APPROVE", "2026-12-13T05:21:30", 2));
        assertThat(step(service.report(run("ON")), "corr-07-refund").get("outcomeLabel"))
                .as("still waiting while a value isn't answered").isEqualTo("Waiting for the person");
    }

    @Test
    @DisplayName("step 69: only a tool call that asked about a new value has its call kept to run once it is added")
    void keptCallOnlyForAToolThatAsked() {
        RunSteps.Hold asked = new RunSteps.Hold("created", -33020, "7f3e9a10", "ADD_ASKED", "ADD");
        assertThat(RunSteps.keptCall(null, "tool")).as("no hold record").isFalse();
        assertThat(RunSteps.keptCall(asked, "tool")).isTrue();
        assertThat(RunSteps.keptCall(asked, "skill")).as("a handover to another agent isn't kept").isFalse();
        assertThat(RunSteps.keptCall(asked, "step")).as("a step of unknown kind isn't kept").isFalse();
        assertThat(RunSteps.keptCall(new RunSteps.Hold("same", -33020, "7f3e9a10", "ADD_WAITING", "ADD"), "tool"))
                .as("it only waited on a value already asked about").isFalse();
    }

    /** The scenario's hold records of one step, as a step held until the person added two values (step 69). */
    private static Stored asAdd(Stored s, String correlation, String outcome, String... cards) {
        for (GatewayAuditLog r : s.byCorrelation()) {
            if (correlation.equals(r.getCorrelationId()) && (r.getEventType() == AuditEventType.INTENT_HOLD_CREATED
                    || r.getEventType() == AuditEventType.INTENT_HOLD_REUSED)) {
                ObjectNode p = JSON.createObjectNode();
                p.put("holdId", cards[0]);
                p.put("outcome", outcome);
                p.put("kind", "ADD");
                var adds = p.putArray("adds");
                for (String card : cards) {
                    ObjectNode item = adds.addObject();
                    item.put("holdId", card);
                    item.put("asked", "ADD_ASKED".equals(outcome));
                    item.set("value", hidden());
                }
                r.setRequestPayload(p);
            }
        }
        return s;
    }

    // ── The request's record of answers about values to add (build order step 70) ─────────────────────────

    private static GatewayAuditLog chainedAnswer(UUID task, UUID hold, String answer) {
        ObjectNode p = JSON.createObjectNode();
        p.put("holdId", hold.toString());
        p.put("taskId", task.toString());
        p.put("kind", "ADD");
        p.put("card", "ADD");
        p.put("answer", answer);
        p.set("value", hidden());
        return GatewayAuditLog.builder().id(UUID.randomUUID()).wsTenantName(TENANT)
                .eventType(AuditEventType.INTENT_HOLD_ANSWERED).module(AuditModule.INTENT).runId(RUN)
                .correlationId("corr-answer").requestPayload(p).timestamp(LocalDateTime.parse("2026-12-13T05:21:30"))
                .build();
    }

    private static com.ws.wsAgenticSecurityGateway.intent.service.GrantChain.Check chain(
            com.ws.wsAgenticSecurityGateway.intent.service.GrantChain.State state,
            Map<UUID, com.ws.wsAgenticSecurityGateway.intent.service.GrantChain.Answer> answers) {
        return new com.ws.wsAgenticSecurityGateway.intent.service.GrantChain.Check(state,
                state == com.ws.wsAgenticSecurityGateway.intent.service.GrantChain.State.CHANGED
                        ? com.ws.wsAgenticSecurityGateway.intent.service.GrantChain.Problem.MISSING : null,
                answers, answers.size(), null);
    }

    @Test
    @DisplayName("step 70: Runs says whether the request's record of answers about values to add checks out, with how "
            + "many were added and not added; changed, or missing one of this run's recorded answers, it says so; "
            + "unreadable, it says it can't be checked; with no such answer, nothing is shown")
    void grantRecord() {
        var chains = mock(com.ws.wsAgenticSecurityGateway.intent.service.GrantChainStore.class);
        var intact = com.ws.wsAgenticSecurityGateway.intent.service.GrantChain.State.INTACT;
        var added = com.ws.wsAgenticSecurityGateway.intent.service.GrantChain.Answer.ADDED;
        var notAdded = com.ws.wsAgenticSecurityGateway.intent.service.GrantChain.Answer.NOT_ADDED;
        UUID gm = UUID.randomUUID();
        UUID f = UUID.randomUUID();
        List<GatewayAuditLog> byRun = List.of(chainedAnswer(TASK, gm, "APPROVE"), chainedAnswer(TASK, f, "REJECT"));
        List<Map<String, Object>> grants = List.of(Map.of("value", "x"));

        assertThat(service.grantRecord(TASK, byRun, grants)).as("no record kept on this gateway").isNull();
        service.setGrantChains(chains);
        assertThat(service.grantRecord(null, byRun, grants)).as("a run with no request").isNull();

        Map<UUID, com.ws.wsAgenticSecurityGateway.intent.service.GrantChain.Answer> both = new java.util.LinkedHashMap<>();
        both.put(gm, added);
        both.put(f, notAdded);
        when(chains.check(TASK)).thenReturn(chain(intact, both));
        assertThat(service.grantRecord(TASK, byRun, grants)).containsEntry("state", "intact")
                .containsEntry("added", 1).containsEntry("notAdded", 1)
                .containsEntry("text", "The request's record of the values the person added or chose not to add "
                        + "checks out: 1 added, 1 not added.");

        when(chains.check(TASK)).thenReturn(chain(intact, Map.of(gm, added)));
        assertThat(service.grantRecord(TASK, byRun, grants)).as("this run's decline isn't in it")
                .containsEntry("state", "changed").containsEntry("added", 0)
                .containsEntry("text", RunTexts.GRANT_RECORD_CHANGED);
        when(chains.check(TASK)).thenReturn(chain(intact, Map.of(gm, notAdded, f, notAdded)));
        assertThat(service.grantRecord(TASK, byRun, grants)).as("an answer turned around")
                .containsEntry("state", "changed");
        assertThat(service.grantRecord(TASK, List.of(chainedAnswer(UUID.randomUUID(), gm, "REJECT")), grants))
                .as("another request's answer isn't this one's").containsEntry("state", "intact");

        when(chains.check(TASK)).thenReturn(chain(
                com.ws.wsAgenticSecurityGateway.intent.service.GrantChain.State.CHANGED, Map.of()));
        assertThat(service.grantRecord(TASK, List.of(), List.of())).containsEntry("state", "changed")
                .containsEntry("text", RunTexts.GRANT_RECORD_CHANGED);

        when(chains.check(TASK)).thenReturn(chain(
                com.ws.wsAgenticSecurityGateway.intent.service.GrantChain.State.KEY_UNAVAILABLE, Map.of()));
        assertThat(service.grantRecord(TASK, byRun, grants)).containsEntry("state", "unchecked")
                .containsEntry("text", RunTexts.GRANT_RECORD_UNCHECKED);
        when(chains.check(TASK)).thenThrow(new IllegalStateException("database down"));
        assertThat(service.grantRecord(TASK, byRun, grants)).containsEntry("state", "unchecked");

        org.mockito.Mockito.reset(chains);
        when(chains.check(TASK)).thenReturn(chain(intact, Map.of()));
        assertThat(service.grantRecord(TASK, List.of(), List.of())).as("no answer about a value to add").isNull();
        assertThat(service.report(run("ON"))).containsEntry("grantRecord", null);
        when(chains.check(TASK)).thenReturn(chain(
                com.ws.wsAgenticSecurityGateway.intent.service.GrantChain.State.CHANGED, Map.of()));
        assertThat(service.report(run("ON")).get("grantRecord")).isEqualTo(Map.of("state", "changed", "added", 0,
                "notAdded", 0, "text", RunTexts.GRANT_RECORD_CHANGED));
    }

    /** The scenario's hold records of one step, as a step held until the person confirmed the plan (step 114). */
    private static Stored asPlan(Stored s, String correlation, String outcome, String card) {
        for (GatewayAuditLog r : s.byCorrelation()) {
            if (correlation.equals(r.getCorrelationId()) && (r.getEventType() == AuditEventType.INTENT_HOLD_CREATED
                    || r.getEventType() == AuditEventType.INTENT_HOLD_REUSED)) {
                ObjectNode p = JSON.createObjectNode();
                p.put("holdId", card);
                p.put("outcome", outcome);
                p.put("kind", "PLAN");
                p.put("card", "PLAN");
                r.setRequestPayload(p);
            }
        }
        return s;
    }

    private static GatewayAuditLog planAnswer(String card, String answer) {
        ObjectNode p = JSON.createObjectNode();
        p.put("holdId", card);
        p.put("taskId", TASK.toString());
        p.put("kind", "PLAN");
        p.put("card", "PLAN");
        p.put("answer", answer);
        p.put("stepsKept", 2);
        p.put("stepsLeftOut", 1);
        p.put("valuesFilledIn", 3);
        return GatewayAuditLog.builder().id(UUID.randomUUID()).wsTenantName(TENANT)
                .eventType(AuditEventType.INTENT_HOLD_ANSWERED).module(AuditModule.INTENT).runId(RUN)
                .correlationId("corr-answer").requestPayload(p).timestamp(LocalDateTime.parse("2026-12-13T05:21:30"))
                .build();
    }

    @Test
    @DisplayName("step 114: a step held until the plan was confirmed never ran, and says how its wait ended; the events "
            + "say what the person did; their answer is no value added")
    @SuppressWarnings("unchecked")
    void planAnswered() throws IOException {
        String card = "7f3e9a10-2b4c-4d5e-8f60-718293a4b5c6";
        Object[][] cases = {
                {"APPROVE", "Not sent: it waited for the plan, which the person then confirmed",
                        "The person confirmed the request's plan", 0L},
                {"REJECT", "Not sent: the person chose not to go ahead with the plan",
                        "The person chose not to go ahead with the request's plan", 0L},
                {null, "Waiting for the person", null, 1L}};
        for (Object[] c : cases) {
            for (String outcome : List.of("PLAN_ASKED", "PLAN_WAITING")) {
                Stored s = asPlan(stored("support-refund-same-hold"), "corr-07-refund", outcome, card);
                given(run("ON"), s, c[0] == null ? new GatewayAuditLog[0]
                        : new GatewayAuditLog[]{planAnswer(card, (String) c[0])});
                Map<String, Object> report = service.report(run("ON"));
                String as = c[0] + " " + outcome;
                Map<String, Object> held = step(report, "corr-07-refund");
                assertThat(held.get("outcomeLabel")).as(as).isEqualTo(c[1]);
                assertThat((Map<String, Object>) report.get("counts")).as(as).containsEntry("held", c[3]);
                assertThat(records(held).get("outcome").asText()).as("the contract keeps the step's own outcome")
                        .isEqualTo("held");
                assertThat((List<?>) report.get("grants")).as(as).isEmpty();
                List<String> texts = ((List<Map<String, Object>>) report.get("events")).stream()
                        .map(e -> (String) e.get("text")).toList();
                if (c[2] != null) {
                    assertThat(texts).as(as).contains((String) c[2]);
                }
                assertThat(texts).as(as).doesNotContain("The person added a value to the request",
                        "The person approved it", "The person declined it");
            }
        }
    }

    @Test
    @DisplayName("step 114: the report carries the request's plan as the request's own view gives it, its own or the one "
            + "its turn goes on with; the plan's answer is checked with the request's record, and never counted as a "
            + "value added")
    void planShown() {
        assertThat(service.report(run("ON"))).as("nothing to read plans from").containsEntry("plan", null);
        var views = mock(com.ws.wsAgenticSecurityGateway.intent.service.TaskViewService.class);
        service.setTaskViews(views);
        assertThat(service.report(run("ON"))).as("no plan").containsEntry("plan", null);
        UUID card = UUID.randomUUID();
        Map<String, Object> shown = Map.of("at", "confirmed", "title", "Handle a return");
        when(views.planSeen(TENANT, TASK)).thenReturn(
                new com.ws.wsAgenticSecurityGateway.intent.service.TaskViewService.PlanSeen(card, shown));
        assertThat(service.report(run("ON"))).containsEntry("plan", shown);

        UUID original = UUID.randomUUID();
        IntentRunEntity going = run("ON");
        going.setTaskId(null);
        going.setFinishTaskId(original);
        when(views.planSeen(TENANT, original)).thenReturn(
                new com.ws.wsAgenticSecurityGateway.intent.service.TaskViewService.PlanSeen(card, shown));
        assertThat(service.report(going)).as("a turn that goes on with it").containsEntry("plan", shown);

        var chains = mock(com.ws.wsAgenticSecurityGateway.intent.service.GrantChainStore.class);
        service.setGrantChains(chains);
        var intact = com.ws.wsAgenticSecurityGateway.intent.service.GrantChain.State.INTACT;
        var added = com.ws.wsAgenticSecurityGateway.intent.service.GrantChain.Answer.ADDED;
        var notAdded = com.ws.wsAgenticSecurityGateway.intent.service.GrantChain.Answer.NOT_ADDED;
        when(chains.check(TASK)).thenReturn(chain(intact, Map.of(card, added)));
        List<GatewayAuditLog> answered = List.of(planAnswer(card.toString(), "APPROVE"));
        assertThat(service.grantRecord(TASK, answered, List.of(), card)).as("only the plan was answered").isNull();
        assertThat(service.grantRecord(TASK, answered, List.of(), null)).as("known from the run's own record too")
                .isNull();
        UUID gm = UUID.randomUUID();
        Map<UUID, com.ws.wsAgenticSecurityGateway.intent.service.GrantChain.Answer> both = new java.util.LinkedHashMap<>();
        both.put(card, added);
        both.put(gm, notAdded);
        when(chains.check(TASK)).thenReturn(chain(intact, both));
        assertThat(service.grantRecord(TASK, answered, List.of(), card)).containsEntry("state", "intact")
                .containsEntry("added", 0).containsEntry("notAdded", 1);
        when(chains.check(TASK)).thenReturn(chain(intact, Map.of(card, notAdded)));
        assertThat(service.grantRecord(TASK, answered, List.of(), card)).as("the yes this run recorded turned around")
                .containsEntry("state", "changed").containsEntry("text", RunTexts.GRANT_RECORD_CHANGED);
        when(chains.check(TASK)).thenReturn(chain(intact, Map.of()));
        assertThat(service.grantRecord(TASK, answered, List.of(), card)).as("the yes this run recorded is missing")
                .containsEntry("state", "changed");
    }

    private static ObjectNode hidden() {
        ObjectNode v = JSON.createObjectNode();
        v.put("hidden", "text");
        v.put("size", 2);
        v.put("match", "k1:AAAAAAAAAAAAAAAAAAAAA2");
        return v;
    }

    private static GatewayAuditLog addAnswer(String holdId, String answer, String at, int n) {
        ObjectNode p = JSON.createObjectNode();
        p.put("holdId", holdId);
        p.put("kind", "ADD");
        p.put("card", "ADD");
        p.put("answer", answer);
        p.set("value", hidden());
        return GatewayAuditLog.builder().id(UUID.randomUUID()).wsTenantName(TENANT)
                .eventType(AuditEventType.INTENT_HOLD_ANSWERED).module(AuditModule.INTENT).runId(RUN)
                .correlationId("corr-answer-" + n).requestPayload(p).timestamp(LocalDateTime.parse(at)).build();
    }

    private static GatewayAuditLog answer(String holdId, String answer, String at) {
        ObjectNode p = JSON.createObjectNode();
        if (holdId != null) {
            p.put("holdId", holdId);
        }
        p.put("answer", answer);
        return GatewayAuditLog.builder().id(UUID.randomUUID()).wsTenantName(TENANT)
                .eventType(AuditEventType.INTENT_HOLD_ANSWERED).module(AuditModule.INTENT).runId(RUN)
                .correlationId("corr-answer").requestPayload(p).timestamp(LocalDateTime.parse(at)).build();
    }

    @Test
    @DisplayName("Build order step 101: the request's money against what it allows: each currency's limit, spent and "
            + "waiting in plain words, and each step's money with where it stands; none without totals or a money "
            + "step; a turn that finishes the request shows its money too")
    void moneyTrail() throws IOException {
        assertThat(service.moneyTrail(TENANT, TASK)).as("no totals on this gateway").isNull();
        com.ws.wsAgenticSecurityGateway.intent.money.InMemoryMoneyTotals.Tables tables =
                new com.ws.wsAgenticSecurityGateway.intent.money.InMemoryMoneyTotals.Tables();
        com.ws.wsAgenticSecurityGateway.intent.money.MoneyTotals money =
                com.ws.wsAgenticSecurityGateway.intent.money.InMemoryMoneyTotals.over(tables);
        service.setMoneyTotals(money);
        assertThat(service.moneyTrail(TENANT, TASK)).as("no money step").isNull();
        assertThat(service.moneyTrail(TENANT, null)).isNull();

        java.time.Instant now = java.time.Instant.now();
        Map<String, Long> limits = Map.of("USD", 10_000L);
        money.spend(money.reserve(TENANT, TASK, limits,
                com.ws.wsAgenticSecurityGateway.intent.money.MoneyTotals.Ask.of(Map.of("USD", 4_000L)),
                "broker_place_amount_order", "a", now, now.plusSeconds(600), false).ids(), now);
        List<UUID> waiting = money.reserve(TENANT, TASK, limits,
                com.ws.wsAgenticSecurityGateway.intent.money.MoneyTotals.Ask.whole(), "broker_place_order", "b", now,
                now.plusSeconds(600), true).ids();
        money.keepFor(waiting, UUID.randomUUID(), now.plusSeconds(1_800));

        Map<String, Object> trail = service.moneyTrail(TENANT, TASK);
        assertThat(list(trail.get("totals"))).singleElement().satisfies(t -> assertThat(t)
                .containsEntry("currency", "USD").containsEntry("limit", "USD 100.00")
                .containsEntry("spent", "USD 40.00").containsEntry("waiting", "USD 100.00")
                .containsEntry("text", "Spent USD 40.00 of up to USD 100.00; USD 100.00 waiting.")
                .containsEntry("over", null));
        List<Map<String, Object>> rows = list(trail.get("rows"));
        assertThat(rows).extracting(r -> r.get("state")).containsExactly("spent", "waiting");
        assertThat(rows.get(0)).containsEntry("tool", "broker_place_amount_order").containsEntry("amount",
                "USD 40.00").containsEntry("wholeLimit", false).containsEntry("line", "Spent: the step was sent.");
        assertThat(rows.get(1)).containsEntry("wholeLimit", true).containsEntry("line", "Counted while the step waits "
                + "for the person's OK. The step didn't say how much it moves, so it counted as the whole limit.");
        assertThat(service.moneyTrail("another-tenant", TASK)).isNull();

        IntentRunEntity finishing = run("ON");
        finishing.setTaskId(null);
        finishing.setFinishTaskId(TASK);
        given(finishing, stored("finish-order-answered-from-approved-result"));
        when(runs.findFinishing(TENANT, RUN)).thenReturn(List.of());
        assertThat(service.report(finishing).get("money")).as("a turn that finishes the request shows its money")
                .isEqualTo(trail);
        finishing.setFinishTaskId(null);
        assertThat(service.report(finishing).get("money")).as("a run with no request").isNull();
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> list(Object o) {
        return (List<Map<String, Object>>) o;
    }

    @Test
    @DisplayName("Build order step 101: where a step's money stands, in plain words")
    void moneyLines() {
        assertThat(RunTexts.moneyTotal("USD 40.00", "USD 100.00", null)).isEqualTo("Spent USD 40.00 of up to "
                + "USD 100.00.");
        assertThat(RunTexts.moneyLine("sending", false, false)).isEqualTo("Counted while the step is being sent.");
        assertThat(RunTexts.moneyLine("released", false, true)).isEqualTo("Given back: the step wasn't sent.");
        assertThat(RunTexts.moneyLine("lapsed", false, true)).isEqualTo("No longer counted: the card's time ran out "
                + "before its step was settled.");
        assertThat(RunTexts.moneyLine("lapsed", false, false)).isEqualTo("No longer counted: the step never "
                + "reported back in time.");
        assertThat(RunTexts.moneyLine(null, false, false)).isEqualTo("Counted.");
    }

    @Test
    @DisplayName("each step's reason shows its code beside it (build order step 52): the code decides whether the reason "
            + "is the step's own; anything but a code, and records from before codes, go by the words and show none")
    void reasonCodes() throws IOException {
        String rule = RunTexts.ruleText(IntentRules.find(IntentRules.CHANGE_IN_READ_ONLY).orElseThrow());
        Object[][] cases = {
                {"READ_ONLY_REQUEST", "Your request was research-only", "READ_ONLY_REQUEST"},
                {"ON_TASK", rule, null},
                {"<b>X</b>", "Your request was research-only", null},
                {null, "Your request was research-only", null}};
        for (Object[] c : cases) {
            Stored s = stored("on-order-held");
            for (GatewayAuditLog r : s.byCorrelation()) {
                JsonNode attrs = r.getRequestPayload() == null ? null : r.getRequestPayload().get("customAttributes");
                if (attrs instanceof com.fasterxml.jackson.databind.node.ObjectNode o && o.has("intentReason")) {
                    if (c[0] == null) {
                        o.remove("intentReasonCode");
                    } else {
                        o.put("intentReasonCode", (String) c[0]);
                    }
                }
            }
            given(run("WATCH"), s);
            Map<String, Object> held = step(service.report(run("WATCH")), "corr-02-order");
            assertThat(held.get("reason")).as(String.valueOf(c[0])).isEqualTo(c[1]);
            assertThat(held).as(String.valueOf(c[0])).containsEntry("reasonCode", c[2]);
        }
        assertThat(rule).isEqualTo("Asks the person before any change in a request that only asked for information.");
    }

    @Test
    @DisplayName("Build order step 74: a step whose value to confirm wasn't typed by the person, in a message with "
            + "pasted text, is marked; its card asked for it when the step waited for the person")
    void pastedValueMarked() throws IOException {
        for (boolean pasted : new boolean[]{true, false}) {
            Stored s = stored("on-order-held");
            for (GatewayAuditLog r : s.byCorrelation()) {
                JsonNode attrs = r.getRequestPayload() == null ? null : r.getRequestPayload().get("customAttributes");
                if (attrs instanceof com.fasterxml.jackson.databind.node.ObjectNode o && o.has("intentReason")) {
                    o.put("intentPastedValue", pasted);
                }
            }
            given(run("WATCH"), s);
            Map<String, Object> held = step(service.report(run("WATCH")), "corr-02-order");
            assertThat(held).containsEntry("pastedValue", pasted);
            assertThat(held.get("pastedText")).isEqualTo(pasted ? "The quantity wasn't one the person typed, and "
                    + "their message had pasted text in it, so its card asked them to type it." : null);
        }
        assertThat(RunTexts.pastedValue(true, "SEND", "DENY", "MARKED"))
                .isEqualTo("The recipient wasn't one the person typed, and their message had pasted text in it.");
        assertThat(RunTexts.pastedValue(true, "SEND", "DENY", null)).as("a request that kept nothing about it")
                .isEqualTo("The recipient wasn't one the person typed, and their message had pasted text in it.");
        assertThat(RunTexts.pastedValue(false, "SEND", "DENY", "MARKED")).isNull();
        // An app that didn't mark what was typed: the message wasn't pasted, it only counted as pasted.
        assertThat(RunTexts.pastedValue(true, "WRITE", "DENY", "NOT_MARKED")).isEqualTo("The quantity wasn't one "
                + "the person typed: the app didn't say what the person typed, so the whole message counted as pasted "
                + "text.");
        assertThat(RunTexts.pastedValue(true, "SEND", "REQUIRE_APPROVAL", "UNREADABLE")).isEqualTo("The recipient "
                + "wasn't one the person typed: the app's marks of what the person typed couldn't be read, so the whole "
                + "message counted as pasted text. Its card asked them to type it.");
        assertThat(RunTexts.pastedValue(false, "WRITE", "DENY", "NOT_MARKED")).isNull();
    }

    @Test
    @DisplayName("Build order step 74: a step's line says why its value counts as not typed, by the request's marks: "
            + "pasted text in a marked message, or an app that didn't say what was typed")
    void pastedLineFollowsTheMarks() throws IOException {
        String[][] cases = {
                {"{\"marks\":\"MARKED\",\"pasted\":40,\"pastedParts\":1,\"typed\":20}",
                        "The quantity wasn't one the person typed, and their message had pasted text in it, so its "
                                + "card asked them to type it."},
                {"{\"marks\":\"NOT_MARKED\",\"pasted\":30,\"pastedParts\":1,\"typed\":0}",
                        "The quantity wasn't one the person typed: the app didn't say what the person typed, so the "
                                + "whole message counted as pasted text. Its card asked them to type it."}};
        for (String[] c : cases) {
            Stored s = stored("on-order-held");
            for (GatewayAuditLog r : s.byCorrelation()) {
                JsonNode attrs = r.getRequestPayload() == null ? null : r.getRequestPayload().get("customAttributes");
                if (attrs instanceof com.fasterxml.jackson.databind.node.ObjectNode o && o.has("intentReason")) {
                    o.put("intentPastedValue", true);
                }
            }
            given(run("WATCH"), s);
            String json = typedJson(c[0]);
            IntentTaskRepository.SealView view = mock(IntentTaskRepository.SealView.class);
            when(view.getTaskJson()).thenReturn(json);
            when(view.getTaskS256()).thenReturn(com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson.s256(json));
            when(view.getKeyId()).thenReturn(SEAL_KEY);
            when(tasks.findSeal(TASK, TENANT)).thenReturn(Optional.of(view));
            Map<String, Object> held = step(service.report(run("WATCH")), "corr-02-order");
            assertThat(held.get("pastedText")).as(c[0]).isEqualTo(c[1]);
        }
    }

    private static String typedJson(String typed) {
        return sealedJson(null).replace("\"task\":{\"clauses\"", "\"task\":{\"capture\":{\"typed\":" + typed
                + "},\"clauses\"");
    }

    private static Map<String, Object> typedOf(String json) {
        return RunReportService.typed(json, com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson.s256(json));
    }

    @Test
    @DisplayName("Build order step 74: the run's request says what of the person's message was typed, in counts and a "
            + "line, never words; nothing when all of it was typed or the request kept nothing about it")
    void typedShown() {
        assertThat(typedOf(typedJson("{\"marks\":\"MARKED\",\"pasted\":40,\"pastedParts\":2,\"typed\":20}")))
                .containsEntry("marks", "MARKED").containsEntry("typed", 20).containsEntry("pasted", 40)
                .containsEntry("pastedParts", 2).containsEntry("text", "Only the typed part of the message (20 "
                        + "characters) was read for the request. 2 pasted parts (40 characters) informed the "
                        + "assistant but decided nothing.");
        assertThat(typedOf(typedJson("{\"marks\":\"MARKED\",\"pasted\":1,\"pastedParts\":1,\"typed\":1}")))
                .containsEntry("text", "Only the typed part of the message (1 character) was read for the request. "
                        + "1 pasted part (1 character) informed the assistant but decided nothing.");
        assertThat(typedOf(typedJson("{\"marks\":\"MARKED\",\"pasted\":30,\"pastedParts\":1,\"typed\":0}")))
                .containsEntry("text", "Nothing in the message was typed: all 30 characters were pasted, so they "
                        + "informed the assistant but decided nothing.");
        assertThat(typedOf(typedJson("{\"marks\":\"NOT_MARKED\",\"pasted\":30,\"pastedParts\":1,\"typed\":0}")))
                .containsEntry("text", "The app didn't say what the person typed, so the whole message counted as "
                        + "pasted text: it informed the assistant but decided nothing.");
        assertThat(typedOf(typedJson("{\"marks\":\"UNREADABLE\",\"pasted\":30,\"pastedParts\":1,\"typed\":0}")))
                .extractingByKey("text").asString().startsWith("The app's marks of what the person typed couldn't be read");
        assertThat(typedOf(typedJson("{\"marks\":\"MARKED\",\"pasted\":0,\"pastedParts\":0,\"typed\":20}")))
                .as("all typed").containsEntry("text", null);
        assertThat(typedOf(sealedJson(null))).as("a request read before marks were kept").isNull();
        assertThat(typedOf(typedJson("null"))).isNull();
        for (String odd : List.of("{\"marks\":\"<b>X</b>\",\"pasted\":1,\"pastedParts\":1,\"typed\":1}",
                "{\"marks\":\"MARKED\",\"pasted\":\"1\",\"pastedParts\":1,\"typed\":1}",
                "{\"marks\":\"MARKED\",\"pasted\":-1,\"pastedParts\":1,\"typed\":1}",
                "{\"marks\":\"MARKED\",\"pasted\":1.5,\"pastedParts\":1,\"typed\":1}",
                "{\"marks\":\"MARKED\",\"pastedParts\":1,\"typed\":1}")) {
            assertThat(typedOf(typedJson(odd))).as(odd).isNull();
        }
        String json = typedJson("{\"marks\":\"MARKED\",\"pasted\":40,\"pastedParts\":2,\"typed\":20}");
        assertThat(RunReportService.typed(json, com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson.s256(json
                + " "))).as("bytes that no longer match their fingerprint").isNull();
    }

    @Test
    @DisplayName("Build order step 74: the report carries what was typed under the request, from the same stored "
            + "request as its seal, read once")
    void typedInReport() throws IOException {
        given(run("ON"), stored("on-lookup-sent"));
        String json = typedJson("{\"marks\":\"MARKED\",\"pasted\":40,\"pastedParts\":2,\"typed\":20}");
        IntentTaskRepository.SealView view = mock(IntentTaskRepository.SealView.class);
        when(view.getTaskJson()).thenReturn(json);
        when(view.getTaskS256()).thenReturn(com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson.s256(json));
        when(view.getKeyId()).thenReturn(SEAL_KEY);
        when(tasks.findSeal(TASK, TENANT)).thenReturn(Optional.of(view));
        @SuppressWarnings("unchecked")
        Map<String, Object> request = (Map<String, Object>) service.report(run("ON")).get("request");
        @SuppressWarnings("unchecked")
        Map<String, Object> typed = (Map<String, Object>) request.get("typed");
        assertThat(typed).containsEntry("pastedParts", 2);
        assertThat(request.get("seal")).isNotNull();
        verify(tasks, org.mockito.Mockito.times(1)).findSeal(TASK, TENANT);
    }

    // ── Build order step 75: earlier messages, cut messages and suggestions ─────────────────────────────────

    @Test
    @DisplayName("Build order step 75: a cut message's line says how long it was and what of it was read; a suggestion's "
            + "says it counted as typed, never which one; a length that isn't longer than what was read is left out")
    void cutAndSuggestionShown() {
        assertThat(typedOf(typedJson("{\"cutFrom\":5000,\"marks\":\"MARKED\",\"pasted\":1,\"pastedParts\":1,"
                + "\"typed\":14}"))).containsEntry("cutFrom", 5000).containsEntry("suggestion", false)
                .containsEntry("text", "The message was too long to read whole (5,000 characters), so it was cut to the "
                        + "parts the person typed (14 characters), which were read for the request. 1 pasted part "
                        + "informed the assistant but decided nothing.");
        assertThat(typedOf(typedJson("{\"cutFrom\":5000,\"marks\":\"MARKED\",\"pasted\":1,\"pastedParts\":1,"
                + "\"typed\":0}"))).containsEntry("text", "The message was too long to read whole (5,000 characters), "
                + "and nothing in it was typed: it informed the assistant but decided nothing.");
        assertThat(typedOf(typedJson("{\"cutFrom\":5000,\"marks\":\"NOT_MARKED\",\"pasted\":1,\"pastedParts\":1,"
                + "\"typed\":0}"))).containsEntry("text", "The message was too long to read whole (5,000 characters), "
                + "and the app didn't say what the person typed, so it counted as pasted text throughout: it informed "
                + "the assistant but decided nothing.");
        assertThat(typedOf(typedJson("{\"cutFrom\":5000,\"marks\":\"UNREADABLE\",\"pasted\":1,\"pastedParts\":1,"
                + "\"typed\":0}"))).extractingByKey("text").asString()
                .startsWith("The message was too long to read whole (5,000 characters), and the app's marks");
        Map<String, Object> chip = typedOf(typedJson("{\"marks\":\"MARKED\",\"pasted\":0,\"pastedParts\":0,"
                + "\"suggestion\":\"research-one\",\"typed\":59}"));
        assertThat(chip).containsEntry("suggestion", true).containsEntry("cutFrom", null)
                .containsEntry("text", "The message was one of the app's suggestions from the door's config pack, sent "
                        + "word for word, so it counted as typed.");
        assertThat(chip.values()).doesNotContain("research-one");
        assertThat(typedOf(typedJson("{\"cutFrom\":60,\"marks\":\"MARKED\",\"pasted\":40,\"pastedParts\":2,"
                + "\"typed\":20}"))).as("not longer than what was read").containsEntry("cutFrom", null)
                .containsEntry("text", "Only the typed part of the message (20 characters) was read for the request. "
                        + "2 pasted parts (40 characters) informed the assistant but decided nothing.");
    }

    private static String earlierJson(String earlier) {
        return sealedJson(null).replace("\"task\":{\"clauses\"", "\"task\":{\"earlier\":" + earlier
                + ",\"clauses\"");
    }

    private static List<RunReportService.EarlierKept> kept(String json) {
        return RunReportService.earlierKept(json,
                com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson.s256(json));
    }

    private static Map<String, Object> earlierOf(String json) {
        return RunReportService.earlier(kept(json), Map.of());
    }

    @Test
    @DisplayName("Build order step 75: the run's request lists the values it kept from the person's earlier messages, "
            + "with a line saying how they may be used; nothing when it kept none or they can't be read")
    void earlierShown() {
        String from = UUID.randomUUID().toString();
        String json = earlierJson("[{\"at\":1766300000,\"request\":\"" + from + "\",\"value\":\"AAPL\"},"
                + "{\"at\":1766300000,\"request\":\"" + from + "\",\"value\":\"MSFT\"}]");
        assertThat(earlierOf(json)).containsEntry("values", List.of("AAPL", "MSFT")).containsEntry("text",
                "From the person's earlier messages in the chat: AAPL and MSFT. Kept as context: a look-up may use it, "
                        + "and a change or a send that does says so on its card before it runs.");
        assertThat(earlierOf(sealedJson(null))).as("none kept").isNull();
        assertThat(earlierOf(earlierJson("[]"))).isNull();
        assertThat(earlierOf(earlierJson("[{\"value\":5},{\"value\":\" \"}]"))).as("nothing readable").isNull();
        assertThat(earlierOf(earlierJson("[{\"value\":5},{\"value\":\"GM\"}]"))).containsEntry("values",
                List.of("GM"));
        StringBuilder many = new StringBuilder("[");
        for (int i = 0; i < 12; i++) {
            many.append(i > 0 ? "," : "").append("{\"value\":\"V").append(i).append("\"}");
        }
        Map<String, Object> listed = earlierOf(earlierJson(many.append("]").toString()));
        assertThat((List<?>) listed.get("values")).hasSize(10);
        assertThat((String) listed.get("text")).contains("V8, V9 and 2 more. Kept as context");
        assertThat(listed.get("from")).as("no earlier message named").isEqualTo(List.of());
        assertThat(RunReportService.earlierKept(json, com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson.s256(
                json + " "))).as("bytes that no longer match their fingerprint").isEmpty();
        assertThat(RunReportService.earlierKept(null, "x")).isEmpty();
        assertThat(kept("not json")).isEmpty();
    }

    @Test
    @DisplayName("Build order step 113: each earlier message a run's request goes on from is listed oldest first with its "
            + "run, when it was sent and what it gave; what came back in answers and who a send was for are counted, "
            + "never shown")
    void earlierMessagesLinked() {
        UUID first = UUID.randomUUID();
        UUID second = UUID.randomUUID();
        UUID firstRun = UUID.randomUUID();
        String json = earlierJson("[{\"at\":1766300060,\"request\":\"" + second + "\",\"value\":\"MSFT\"},"
                + "{\"at\":1766300000,\"request\":\"" + first + "\",\"value\":\"AAPL\"},"
                + "{\"at\":1766300000,\"request\":\"" + first + "\",\"through\":\"AAPL\",\"value\":\"ORD-71\"},"
                + "{\"at\":1766300000,\"request\":\"" + first + "\",\"through\":\"AAPL\",\"value\":\"ORD-72\"},"
                + "{\"at\":1766300060,\"request\":\"" + second + "\",\"role\":\"recipient\","
                + "\"value\":\"ann@example.com\"},"
                + "{\"at\":-5,\"request\":\"not an id\",\"value\":\"GM\"}]");
        Map<String, Object> shown = RunReportService.earlier(kept(json), Map.of(first, firstRun));
        assertThat(shown).containsEntry("values", List.of("MSFT", "AAPL", "GM")).containsEntry("text",
                "From the person's earlier messages in the chat: MSFT, AAPL, GM, 2 values that came back in answers and "
                        + "1 person to send to. Kept as context: a look-up may use it, and a change or a send that does "
                        + "says so on its card before it runs.");
        Map<String, Object> oldest = new java.util.LinkedHashMap<>();
        oldest.put("runId", firstRun.toString());
        oldest.put("at", "2025-12-21T06:53:20Z");
        oldest.put("text", "AAPL and 2 values that came back in answers");
        Map<String, Object> newest = new java.util.LinkedHashMap<>();
        newest.put("runId", null);
        newest.put("at", "2025-12-21T06:54:20Z");
        newest.put("text", "MSFT and 1 person to send to");
        assertThat(shown.get("from")).isEqualTo(List.of(oldest, newest));
        assertThat(shown.toString()).doesNotContain("ORD-7").doesNotContain("ann@example.com");
        assertThat(kept(json).toString()).doesNotContain("AAPL").doesNotContain("ann@example.com");
        assertThat(RunTexts.earlierKept(List.of(), 0, 1, 2))
                .isEqualTo("1 value that came back in an answer and 2 people to send to");
    }

    @Test
    @DisplayName("Build order step 75: a step that used a value from an earlier message is marked; its card restated "
            + "it when the step waited for the person")
    void earlierValueMarked() throws IOException {
        for (boolean earlier : new boolean[]{true, false}) {
            Stored s = stored("on-order-held");
            for (GatewayAuditLog r : s.byCorrelation()) {
                JsonNode attrs = r.getRequestPayload() == null ? null : r.getRequestPayload().get("customAttributes");
                if (attrs instanceof com.fasterxml.jackson.databind.node.ObjectNode o && o.has("intentReason")) {
                    o.put("intentEarlierValue", earlier);
                }
            }
            given(run("WATCH"), s);
            Map<String, Object> held = step(service.report(run("WATCH")), "corr-02-order");
            assertThat(held).containsEntry("earlierValue", earlier);
            assertThat(held.get("earlierText")).isEqualTo(earlier ? "It used something from the person's earlier "
                    + "messages in the chat that this one doesn't name, so its card said so before anything ran." : null);
            assertThat(held.get("earlierRuns")).as("a record from before its places were kept").isEqualTo(List.of());
        }
        assertThat(RunTexts.earlierValue(true, "ALLOW", false)).isEqualTo("It used something from the person's earlier "
                + "messages in the chat that this one doesn't name.");
        assertThat(RunTexts.earlierValue(true, "REQUIRE_APPROVAL", true)).isEqualTo("It used something from the "
                + "person's earlier messages in the chat that this one doesn't name, and more than one fitted, so its "
                + "card asked which one they meant before anything ran.");
        assertThat(RunTexts.earlierValue(false, "REQUIRE_APPROVAL", true)).isNull();
    }

    @Test
    @DisplayName("Build order step 90: a step after outside content says where it came from and that a change has its "
            + "values typed again; a narrowed step and work handed on say what they carried")
    void outsideAndNarrowingMarked() throws IOException {
        Stored s = stored("on-order-held");
        for (GatewayAuditLog r : s.byCorrelation()) {
            JsonNode attrs = r.getRequestPayload() == null ? null : r.getRequestPayload().get("customAttributes");
            if (attrs instanceof com.fasterxml.jackson.databind.node.ObjectNode o && o.has("intentReason")) {
                o.put("intentOutsideContentRead", true);
                o.put("intentOutsideContentSource", "alphavantage_NEWS_SENTIMENT");
                o.put("intentNarrowed", true);
                o.put("intentNarrowedValues", 2);
            }
        }
        given(run("WATCH"), s);
        Map<String, Object> held = step(service.report(run("WATCH")), "corr-02-order");
        assertThat(held).containsEntry("outsideRead", true).containsEntry("narrowed", true)
                .containsEntry("outsideText", "It came after the request read outside content, first from "
                        + "alphavantage_NEWS_SENTIMENT. Every value it passes on that the request doesn't have is typed "
                        + "again on its card.")
                .containsEntry("handedText", "Its agent's work was handed to it with 2 values of the request; its "
                        + "changes and sends may use only those.");

        assertThat(RunTexts.outside(false, "x", true, "WRITE")).isNull();
        assertThat(RunTexts.outside(true, null, true, "READ")).isEqualTo("Planted instructions were found in an "
                + "answer in this request, so it counts as having read outside content (the gateway can't tell from "
                + "which step (its state of the request was lost, so the request counts as having read it)).");
        assertThat(RunTexts.handed(false, "ALLOW", 0, false, 0)).isNull();
        assertThat(RunTexts.handed(true, "ALLOW", 0, false, 0)).isEqualTo("It hands work on naming none of the "
                + "request's values, so the other agent may only read.");
        assertThat(RunTexts.handed(true, "ALLOW", 1, true, 0)).isEqualTo("Its agent's work was handed to it naming "
                + "none of the request's values, so it may only read. It hands on 1 value of the request; the other "
                + "agent's changes and sends may use only those.");
        assertThat(RunTexts.handed(true, "DENY", 1, false, 0)).as("work refused hands nothing on").isNull();
    }

    @Test
    @DisplayName("Build order step 75: the report carries the earlier values under the request, from the same stored "
            + "request as its seal")
    void earlierInReport() throws IOException {
        // Build order step 113: a held step links the earlier runs what its card restated came from, by the places its
        // record keeps; a place the request's list doesn't have, or that isn't a whole number, links nothing.
        UUID first = UUID.randomUUID();
        UUID second = UUID.randomUUID();
        UUID third = UUID.randomUUID();
        UUID firstRun = UUID.randomUUID();
        UUID thirdRun = UUID.randomUUID();
        when(runs.findIdByTask(TENANT, first)).thenReturn(Optional.of(firstRun));
        when(runs.findIdByTask(TENANT, third)).thenReturn(Optional.of(thirdRun));
        Stored s = stored("on-order-held");
        for (GatewayAuditLog r : s.byCorrelation()) {
            if (r.getEventType() == AuditEventType.INTENT_HOLD_CREATED) {
                ((ObjectNode) r.getRequestPayload()).set("earlier",
                        JSON.readTree("{\"places\":[3,1,0,0,9,-1,\"2\",2.5],\"asks\":true}"));
            }
            JsonNode attrs = r.getRequestPayload() == null ? null : r.getRequestPayload().get("customAttributes");
            if (attrs instanceof ObjectNode o && o.has("intentReason")) {
                o.put("intentEarlierValue", true);
            }
        }
        given(run("ON"), s);
        String json = earlierJson("[{\"at\":1766300000,\"request\":\"" + first + "\",\"value\":"
                + "\"AAPL\"},{\"at\":1766300060,\"request\":\"" + second + "\",\"value\":\"MSFT\"},"
                + "{\"at\":1766300090,\"request\":\"" + third + "\",\"value\":\"GM\"},"
                + "{\"at\":1766300000,\"request\":\"" + first + "\",\"through\":\"AAPL\",\"value\":\"ORD-7\"}]");
        IntentTaskRepository.SealView view = mock(IntentTaskRepository.SealView.class);
        when(view.getTaskJson()).thenReturn(json);
        when(view.getTaskS256()).thenReturn(com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson.s256(json));
        when(view.getKeyId()).thenReturn(SEAL_KEY);
        when(tasks.findSeal(TASK, TENANT)).thenReturn(Optional.of(view));
        Map<String, Object> report = service.report(run("ON"));
        @SuppressWarnings("unchecked")
        Map<String, Object> request = (Map<String, Object>) report.get("request");
        @SuppressWarnings("unchecked")
        Map<String, Object> earlier = (Map<String, Object>) request.get("earlier");
        assertThat(earlier).containsEntry("values", List.of("AAPL", "MSFT", "GM"));
        List<Object> linked = new ArrayList<>();
        ((List<?>) earlier.get("from")).forEach(f -> linked.add(((Map<?, ?>) f).get("runId")));
        assertThat(linked).containsExactly(firstRun.toString(), null, thirdRun.toString());
        verify(tasks, org.mockito.Mockito.times(1)).findSeal(TASK, TENANT);
        verify(runs, org.mockito.Mockito.times(1)).findIdByTask(TENANT, first);

        Map<String, Object> held = step(report, "corr-02-order");
        assertThat(held).containsEntry("earlierRuns", List.of(firstRun.toString()));
        assertThat((String) held.get("earlierText")).contains("so its card asked which one they meant");
        assertThat(records(held).has("earlier")).as("the shared contract keeps its shape").isFalse();

        when(runs.findIdByTask(TENANT, first)).thenThrow(new IllegalStateException("database down"));
        Map<String, Object> unlinked = service.report(run("ON"));
        assertThat(step(unlinked, "corr-02-order")).as("still readable, without the links")
                .containsEntry("earlierRuns", List.of());
        assertThat(((Map<?, ?>) ((Map<?, ?>) unlinked.get("request")).get("earlier")).get("values"))
                .isEqualTo(List.of("AAPL", "MSFT", "GM"));
    }

    @Test
    @DisplayName("a refused step no intent rule decided gets the code the person's step list and the Audit page use "
            + "(build order step 52): an administrator's policy, no policy, a check that couldn't finish; an allowed "
            + "step and an earlier answer get none")
    void decisionCodes() throws IOException {
        Object[][] cases = {
                {"DENY", "fin-block-news", "Policy fin-block-news", "RULE_BLOCKED"},
                {"DENY", "fin-block-news,other-rule", "Policy fin-block-news; Policy other-rule", "RULE_BLOCKED"},
                {"DENY", "DEFAULT_DENY", "No policy allows this step", "NO_RULE_ALLOWS"},
                {"DENY", "EVAL_ERROR", "The policy check couldn't finish", "CHECK_FAILED"},
                {"ALLOW", "fin-advisor-to-av", "Policy fin-advisor-to-av", null}};
        for (Object[] c : cases) {
            Stored s = stored("on-lookup-sent");
            for (GatewayAuditLog r : s.byCorrelation()) {
                if (r.getEventType() == AuditEventType.PDP_DECISION_RENDERED
                        && "corr-01-lookup".equals(r.getCorrelationId())) {
                    r.setPdpDecision((String) c[0]);
                    r.setPdpPolicyId((String) c[1]);
                }
            }
            for (PdpAuditLog l : s.ledger()) {
                if ("corr-01-lookup".equals(l.getCorrelationId())) {
                    l.setPdpDecision((String) c[0]);
                    l.setPdpPolicyId((String) c[1]);
                }
            }
            given(run("ON"), s);
            Map<String, Object> lookup = step(service.report(run("ON")), "corr-01-lookup");
            assertThat(lookup).as((String) c[1]).containsEntry("decision", c[0]).containsEntry("decidedBy", c[2])
                    .containsEntry("reason", null).containsEntry("reasonCode", c[3]);
        }
        assertThat(RunTexts.decisionCode("DENY", null, null, null)).isEqualTo("NO_RULE_ALLOWS");
        assertThat(RunTexts.decisionCode("DENY", List.of("NO_POLICIES"), null, null)).isEqualTo("NO_RULE_ALLOWS");
        assertThat(RunTexts.decisionCode("DENY", List.of(RunSteps.ONCE_ONLY), null, null)).isNull();
        assertThat(RunTexts.decisionCode("REQUIRE_APPROVAL", List.of("fin-orders"), null, null)).isNull();
        assertThat(RunTexts.decisionCode("DENY", List.of(IntentRules.OFF_TASK, "fin-block-news"),
                "the assistant tried to look up F", "LOOKUP_NOT_NAMED"))
                .as("an intent rule decided too: the code of the reason shown").isEqualTo("LOOKUP_NOT_NAMED");
    }

    @Test
    @DisplayName("the run's last activity is its last recorded step when that is later than the stored time (which "
            + "moves forward at most every 30 seconds), and the stored time when that is later")
    void lastActivity() throws IOException {
        IntentRunEntity shortRun = run("ON");
        shortRun.setLastActivityAt(shortRun.getStartedAt());
        given(shortRun, stored("on-order-held"));
        assertThat(((Map<?, ?>) service.report(shortRun).get("run")).get("lastActivityAt"))
                .as("the step at 05:20:50.1 on the gateway's clock").isEqualTo("2026-12-12T23:50:50.100Z");

        given(run("ON"), stored("on-order-held"));
        assertThat(((Map<?, ?>) service.report(run("ON")).get("run")).get("lastActivityAt"))
                .isEqualTo("2026-12-12T23:51:00Z");
    }

    @Test
    @DisplayName("only the tenant-scoped reads are used")
    void onlyTenantScopedReads() throws IOException {
        given(run("ON"), stored("on-lookup-sent"));
        service.report(run("ON"));
        verify(gateway).findTop5001ByWsTenantNameAndRunIdOrderByTimestampAsc(TENANT, RUN);
        verify(gateway).findTop5001ByWsTenantNameAndCorrelationIdInOrderByTimestampAsc(eq(TENANT), anyCollection());
        verify(pdp).findTop5001ByWsTenantNameAndRunIdOrderByTimestampAsc(TENANT, RUN);
        verify(pdp).findTop5001ByWsTenantNameAndCorrelationIdInOrderByTimestampAsc(eq(TENANT), anyCollection());
        verify(tasks).findCapture(TASK, TENANT);
        verify(tasks).findSeal(TASK, TENANT);
        verifyNoMoreInteractions(gateway, pdp, tasks);
    }

    // ── Step 65: the request's seal ──────────────────────────────────────────────────────────────────

    private static final String SEAL_KEY = "dk-20261221-ABCDEFGH";
    private static final String SEAL_DOOR = "6f1c2c0e-4b8e-4a8f-9a57-2f3a9c1d0b11";

    private static String sealedJson(String seal) {
        return "{\"exp\":2,\"iat\":1,\"id\":\"x\",\"owner\":{\"sub\":\"s\"},"
                + (seal == null ? "" : "\"seal\":" + seal + ",")
                + "\"task\":{\"clauses\":[{\"targets\":[{\"value\":\"AI 202\"}]}]},\"tenant\":\"t\",\"v\":3,"
                + "\"wordsS256\":\"w\"}";
    }

    private static String personSeal(String key) {
        return "{\"conversation\":null,\"door\":\"" + SEAL_DOOR + "\",\"form\":\"" + "a".repeat(43)
                + "\",\"key\":\"" + key + "\",\"source\":\"PERSON\"}";
    }

    @Test
    @DisplayName("step 65: the run shows its request's seal: who made it, the door, the conversation, the form, the "
            + "fingerprint and the key; never the request's values")
    void sealShown() {
        String json = sealedJson(personSeal(SEAL_KEY));
        String s256 = com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson.s256(json);
        Map<String, Object> seal = RunReportService.seal(json, s256, SEAL_KEY,
                id -> id.toString().equals(SEAL_DOOR) ? "Travel desk" : null);
        assertThat(seal).containsEntry("sealed", true).containsEntry("intact", true)
                .containsEntry("source", "PERSON").containsEntry("sourceText", "A signed-in person")
                .containsEntry("door", SEAL_DOOR).containsEntry("doorName", "Travel desk")
                .containsEntry("conversation", null).containsEntry("conversationText", "Not given by the app")
                .containsEntry("messageAt", null)
                .containsEntry("form", "a".repeat(43)).containsEntry("fingerprint", s256)
                .containsEntry("key", SEAL_KEY)
                .containsEntry("text", "Made by a signed-in person through Travel desk, and sealed with its key.");
        assertThat(seal.toString()).doesNotContain("AI 202");
    }

    @Test
    @DisplayName("step 65: a seal whose key isn't the one kept beside it, or bytes that no longer match their "
            + "fingerprint, read as not matching; a request from before seals says so")
    void sealNotIntact() {
        String json = sealedJson(personSeal(SEAL_KEY));
        String s256 = com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson.s256(json);
        assertThat(RunReportService.seal(json, s256, "dk-20261221-OTHERKEY", id -> "Travel desk"))
                .containsEntry("intact", false).containsEntry("sealed", true)
                .containsEntry("text", "This request's stored record no longer matches its seal.");
        assertThat(RunReportService.seal(json + " ", s256, SEAL_KEY, id -> "Travel desk"))
                .containsEntry("intact", false).containsEntry("sealed", false).doesNotContainKeys("key", "door");
        assertThat(RunReportService.seal(null, null, null, id -> null)).containsEntry("intact", false);

        String earlier = sealedJson(null).replace("\"v\":3", "\"v\":2");
        assertThat(RunReportService.seal(earlier,
                com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson.s256(earlier), SEAL_KEY, id -> null))
                .containsEntry("sealed", false).containsEntry("intact", true).doesNotContainKey("key")
                .containsEntry("text", "Stored before requests were sealed with who made them, the door they came "
                        + "through and the key that sealed them.");
    }

    @Test
    @DisplayName("step 65: only short ids and codes leave a seal: anything else in it stays out")
    void sealValuesAreTokens() {
        String odd = "{\"conversation\":\"<b>hi</b>\",\"door\":\"not an id\",\"form\":\"x y\",\"key\":\""
                + SEAL_KEY + "\",\"source\":\"SOMEONE ELSE\"}";
        String json = sealedJson(odd);
        Map<String, Object> seal = RunReportService.seal(json,
                com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson.s256(json), SEAL_KEY, id -> "never");
        assertThat(seal).containsEntry("conversation", null).containsEntry("door", null)
                .containsEntry("doorName", null).containsEntry("form", null).containsEntry("source", null)
                .containsEntry("sourceText", null).containsEntry("intact", true)
                .containsEntry("text", "Made by an unknown source, and sealed with its key.");
    }

    @Test
    @DisplayName("step 65: the report carries the seal under the request, read for the run's tenant only")
    void sealInReport() throws IOException {
        given(run("ON"), stored("on-lookup-sent"));
        String json = sealedJson(personSeal(SEAL_KEY));
        IntentTaskRepository.SealView view = mock(IntentTaskRepository.SealView.class);
        when(view.getTaskJson()).thenReturn(json);
        when(view.getTaskS256()).thenReturn(com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson.s256(json));
        when(view.getKeyId()).thenReturn(SEAL_KEY);
        when(tasks.findSeal(TASK, TENANT)).thenReturn(Optional.of(view));
        @SuppressWarnings("unchecked")
        Map<String, Object> seal = (Map<String, Object>) ((Map<?, ?>) service.report(run("ON")).get("request"))
                .get("seal");
        assertThat(seal).containsEntry("intact", true).containsEntry("key", SEAL_KEY).containsEntry("doorName", null);

        // The door is named by its record's id, removed or not, for the run's tenant.
        DoorRegistry doors = mock(DoorRegistry.class);
        when(doors.byId(TENANT, UUID.fromString(SEAL_DOOR))).thenReturn(Optional.of(new DoorRegistry.Door(
                UUID.fromString(SEAL_DOOR), TENANT, "travel-desk", "Travel desk", true, null, null, false, 3L, null,
                null, null, null, true)));
        service.setDoorRegistry(doors);
        @SuppressWarnings("unchecked")
        Map<String, Object> named = (Map<String, Object>) ((Map<?, ?>) service.report(run("ON")).get("request"))
                .get("seal");
        assertThat(named).containsEntry("doorName", "Travel desk")
                .containsEntry("text", "Made by a signed-in person through Travel desk, and sealed with its key.");

        when(tasks.findSeal(TASK, TENANT)).thenThrow(new IllegalStateException("database down"));
        assertThat(((Map<?, ?>) service.report(run("ON")).get("request")).get("seal")).isNull();
    }

    @Test
    @DisplayName("step 13: an admin can end the run's request only while it runs and its time isn't up; unsure means "
            + "no; the report itself (and so its export) never says")
    void canEnd() throws IOException {
        given(run("ON"), stored("on-lookup-sent"));
        assertThat(service.report(run("ON"))).doesNotContainKey("canEnd");
        IntentTaskRepository.OpenView open = mock(IntentTaskRepository.OpenView.class);
        when(tasks.findOpen(TASK, TENANT)).thenReturn(Optional.of(open));

        when(open.getStatus()).thenReturn("ACTIVE");
        when(open.getExpiresAt()).thenReturn(LocalDateTime.now(java.time.ZoneOffset.UTC).plusMinutes(10));
        assertThat(service.canEnd(run("ON"))).isTrue();

        when(open.getExpiresAt()).thenReturn(LocalDateTime.now(java.time.ZoneOffset.UTC).minusSeconds(1));
        assertThat(service.canEnd(run("ON"))).as("its time is up").isFalse();

        when(open.getExpiresAt()).thenReturn(LocalDateTime.now(java.time.ZoneOffset.UTC).plusMinutes(10));
        when(open.getStatus()).thenReturn("STOPPED");
        assertThat(service.canEnd(run("ON"))).as("already stopped").isFalse();

        when(tasks.findOpen(TASK, TENANT)).thenReturn(Optional.empty());
        assertThat(service.canEnd(run("ON"))).as("not this tenant's").isFalse();

        when(tasks.findOpen(TASK, TENANT)).thenThrow(new IllegalStateException("db down"));
        assertThat(service.canEnd(run("ON"))).as("unsure").isFalse();

        IntentRunEntity noRequest = run("OFF");
        noRequest.setTaskId(null);
        given(noRequest, stored("off-skill-sent"));
        assertThat(service.canEnd(noRequest)).as("nothing to end").isFalse();
    }

    @Test
    @DisplayName("an Off run is headed \"Intent off: request not read\" and still lists its steps and decisions")
    void offRun() throws IOException {
        given(run("OFF"), stored("off-skill-sent"));
        Map<String, Object> report = service.report(run("OFF"));
        assertThat(report.get("heading")).isEqualTo("Intent off: request not read");
        assertThat(((Map<?, ?>) report.get("request")).get("text")).isEqualTo("Not read: intent checks were off");
        assertThat(((Map<?, ?>) report.get("request")).get("read")).isEqualTo(false);
        assertThat(report.get("watch")).isNull();
        Map<String, Object> s = steps(report).get(0);
        assertThat(s.get("decisionLabel")).isEqualTo("Allowed");
        assertThat(s.get("decidedBy")).isEqualTo("Policy fin-console-to-advisor");
        assertThat(s.get("stateLabel")).isEqualTo("Off");
    }

    @Test
    @DisplayName("Watch only: what intent on would have done, marked not enforced; the time added is the Watch capture "
            + "plus the summed checks")
    void watchRun() throws IOException {
        given(run("WATCH"), stored("watch-would-stop-sent", "watch-once-only"),
                taskCreated("{\"kind\":\"research\",\"companies\":[\"MSFT\"],\"moreCompanies\":0,\"open\":false,"
                        + "\"fallback\":false,\"allowance\":30}"));
        IntentTaskRepository.CaptureView capture = mock(IntentTaskRepository.CaptureView.class);
        when(capture.getCaptureMs()).thenReturn(1604);
        when(capture.getCaptureMode()).thenReturn("WATCH");
        when(tasks.findCapture(TASK, TENANT)).thenReturn(Optional.of(capture));
        Map<String, Object> report = service.report(run("WATCH"));
        Map<?, ?> watch = (Map<?, ?>) report.get("watch");
        assertThat(watch.get("captureMs")).isEqualTo(1604);
        assertThat(watch.get("checksUs")).isEqualTo(812L + 1450L);
        assertThat(watch.get("text"))
                .isEqualTo("Watch only added 1.6 s to read the request and 2.3 ms checking its steps.");
        Map<?, ?> would = (Map<?, ?>) step(report, "corr-04-watch").get("would");
        assertThat(would.get("label")).isEqualTo("Would have stopped");
        assertThat(would.get("note")).isEqualTo("Not enforced");
        assertThat(would.get("decidedBy")).isEqualTo("Intent rule: Outside the request");
        assertThat((String) would.get("reason")).startsWith("Blocks a step outside what the person asked for");
        assertThat(((Map<?, ?>) step(report, "corr-05-onceonly").get("would")).get("decidedBy"))
                .isEqualTo("An earlier answer about the same call");
        Map<?, ?> request = (Map<?, ?>) report.get("request");
        assertThat(request.get("read")).isEqualTo(true);
        assertThat(request.get("text")).isNull();
        assertThat(JSON.valueToTree(request.get("summary")).toString())
                .isEqualTo("{\"kind\":\"research\",\"companies\":[\"MSFT\"],\"moreCompanies\":0,\"open\":false,"
                        + "\"fallback\":false,\"allowance\":30}");
        assertThat(request.get("allowance")).isEqualTo(30);
        assertThat((Map<String, Object>) report.get("counts")).containsEntry("wouldStop", 1L)
                .containsEntry("wouldAsk", 1L).containsEntry("sent", 2L);
    }

    @Test
    @DisplayName("an approved run checked again as an ask isn't counted as asked twice: its ask was counted when the "
            + "step was held")
    void approvedRunAskIsNotCountedTwice() throws IOException {
        given(run("ON"), stored("on-order-held", "approved-run-asked-again-sent"));
        Map<String, Object> report = service.report(run("ON"));
        assertThat((Map<String, Object>) report.get("counts")).containsEntry("steps", 2)
                .containsEntry("asked", 1L).containsEntry("sent", 1L).containsEntry("held", 1L);
        Map<String, Object> approved = step(report, "corr-18-approved-send");
        assertThat(approved.get("approvedRun")).isEqualTo(true);
        assertThat(approved.get("decision")).isEqualTo("REQUIRE_APPROVAL");
        assertThat(approved.get("effect")).isEqualTo("Sends something");
    }

    @Test
    @DisplayName("each step says what it does in every state: its own record in Off and Watch only, On's fact on "
            + "older records, nothing when neither says")
    void effectInEveryState() throws IOException {
        given(run("OFF"), stored("off-send-effect-recorded", "off-skill-sent", "watch-would-stop-sent",
                "watch-once-only", "effect-column-of-another-shape"));
        Map<String, Object> report = service.report(run("OFF"));
        assertThat(step(report, "corr-16-off-send").get("effect")).isEqualTo("Sends something");
        assertThat(step(report, "corr-06-skill").get("effect"))
                .isEqualTo("Not reviewed: treated as a change and a send");
        assertThat(step(report, "corr-04-watch").get("effect")).isEqualTo("Reads information");
        assertThat(step(report, "corr-05-onceonly").get("effect")).isNull();
        assertThat(step(report, "corr-17-odd-effect").get("effect")).isEqualTo("Changes something");
    }

    @Test
    @DisplayName("build order step 22: a step says whether it has a token receipt (a token was issued on it) and "
            + "processed data, read in the tenant; when processed data can't be read, the report still shows")
    void receiptAndProcessed() throws IOException {
        com.ws.wsAgenticSecurityGateway.postprocessor.repository.GatewayResponseClassificationRepository processed =
                mock(com.ws.wsAgenticSecurityGateway.postprocessor.repository.GatewayResponseClassificationRepository.class);
        service.setProcessedData(processed);
        when(processed.findProcessedCorrelationIds(eq(TENANT), anyCollection())).thenReturn(List.of("corr-01-lookup"));
        given(run("ON"), stored("on-lookup-sent", "on-order-held"));
        Map<String, Object> report = service.report(run("ON"));
        assertThat(step(report, "corr-01-lookup")).containsEntry("receipt", true).containsEntry("processed", true);
        assertThat(step(report, "corr-02-order")).containsEntry("receipt", false).containsEntry("processed", false);
        org.mockito.Mockito.verify(processed).findProcessedCorrelationIds(eq(TENANT),
                org.mockito.ArgumentMatchers.argThat(ids -> ids.containsAll(List.of("corr-01-lookup", "corr-02-order"))));

        when(processed.findProcessedCorrelationIds(any(), anyCollection())).thenThrow(new IllegalStateException("down"));
        Map<String, Object> again = service.report(run("ON"));
        assertThat(step(again, "corr-01-lookup")).containsEntry("receipt", true).containsEntry("processed", false);
    }

    @Test
    @DisplayName("build order step 35: each step shows the label version that decided it when its records carry one; "
            + "a version below 1 or a half pair shows none")
    void labelVersionPerStep() throws IOException {
        Stored s = stored("off-send-effect-recorded", "off-skill-sent", "watch-would-stop-sent", "watch-once-only",
                "effect-column-of-another-shape");
        UUID label = UUID.randomUUID();
        for (GatewayAuditLog r : s.byCorrelation()) {
            if ("corr-16-off-send".equals(r.getCorrelationId())) {
                r.setLabelId(label);
                r.setLabelVersion(3);
            } else if ("corr-04-watch".equals(r.getCorrelationId())) {
                r.setLabelId(label);
                r.setLabelVersion(0);
            } else if ("corr-06-skill".equals(r.getCorrelationId())) {
                r.setLabelVersion(2);
            }
        }
        given(run("OFF"), s);
        Map<String, Object> report = service.report(run("OFF"));
        assertThat(step(report, "corr-16-off-send")).containsEntry("labelId", label.toString())
                .containsEntry("labelVersion", 3);
        assertThat(step(report, "corr-04-watch")).containsEntry("labelId", null).containsEntry("labelVersion", null);
        assertThat(step(report, "corr-06-skill")).containsEntry("labelId", null).containsEntry("labelVersion", null);
        assertThat(step(report, "corr-05-onceonly")).containsEntry("labelVersion", null);
    }

    @Test
    @DisplayName("a capture made while intent was on doesn't count as time Watch only added")
    void captureInOnIsNotWatchTime() throws IOException {
        given(run("WATCH"), stored("watch-would-stop-sent"));
        IntentTaskRepository.CaptureView capture = mock(IntentTaskRepository.CaptureView.class);
        when(capture.getCaptureMs()).thenReturn(1700);
        when(capture.getCaptureMode()).thenReturn("ON");
        when(tasks.findCapture(TASK, TENANT)).thenReturn(Optional.of(capture));
        Map<?, ?> watch = (Map<?, ?>) service.report(run("WATCH")).get("watch");
        assertThat(watch.get("captureMs")).isNull();
        assertThat(watch.get("text")).isEqualTo("Watch only added 812 microseconds checking its steps.");
    }

    @Test
    @DisplayName("a run overlapping lost records warns that the report may be incomplete")
    void gapsWarn() throws IOException {
        given(run("ON"), stored("on-lookup-sent"));
        when(gaps.gapsBetween(eq(TENANT), any(), any())).thenReturn(List.of(new AuditGapTracker.Gap(
                AuditGapTracker.Reason.QUEUE_FULL, TENANT, Instant.parse("2026-12-12T23:50:30Z"),
                Instant.parse("2026-12-12T23:50:31Z"), 3)));
        assertThat(service.report(run("ON")).get("warning"))
                .isEqualTo("Some records from this time may be missing, so this report may be incomplete.");
    }

    @Test
    @DisplayName("past 5,000 records the report says it was cut short")
    void cutShort() throws IOException {
        Stored s = stored("on-lookup-sent");
        List<GatewayAuditLog> many = new ArrayList<>(s.byRun());
        while (many.size() <= RunReportService.MAX_ROWS) {
            many.add(GatewayAuditLog.builder().id(UUID.randomUUID()).eventType(AuditEventType.STS_TOKEN_MINTED)
                    .module(AuditModule.STS).runId(RUN).timestamp(LocalDateTime.parse("2026-12-13T05:21:00")).build());
        }
        given(run("ON"), new Stored(many, s.byCorrelation(), s.ledger()));
        @SuppressWarnings("unchecked")
        List<String> notes = (List<String>) service.report(run("ON")).get("notes");
        assertThat(notes).containsExactly(RunTexts.CUT_SHORT);
    }

    @Test
    @DisplayName("the request in one line, in the words of the door it came through (build order step 54); a summary "
            + "kept before then has none, and the Runs page words it as before")
    void requestLine() throws IOException {
        given(run("ON"), stored("on-order-held"), taskCreated("{\"taskId\":\"" + TASK + "\",\"kind\":\"change\","
                + "\"named\":[\"TSLA\"],\"moreNamed\":0,\"direction\":\"BUY\",\"quantity\":\"10\","
                + "\"allowance\":30}"));
        assertThat(((Map<?, ?>) service.report(run("ON")).get("request")).get("line"))
                .isEqualTo("A change: buy 10 TSLA");
        service.setWording(com.ws.wsAgenticSecurityGateway.intent.wording.WordingRenderer.always(
                com.ws.wsAgenticSecurityGateway.intent.wording.FinanceWording.get()));
        assertThat(((Map<?, ?>) service.report(run("ON")).get("request")).get("line"))
                .isEqualTo("An order: buy 10 TSLA");

        given(run("ON"), stored("on-order-held"), taskCreated("{\"taskId\":\"" + TASK + "\",\"kind\":\"order\","
                + "\"companies\":[\"TSLA\"],\"moreCompanies\":0,\"side\":\"BUY\",\"allowance\":30}"));
        Map<?, ?> old = (Map<?, ?>) service.report(run("ON")).get("request");
        assertThat(old.get("read")).isEqualTo(true);
        assertThat(old.get("line")).isNull();
    }

    @Test
    @DisplayName("the request is the summary the gateway recorded when it read it, with short single-token values only: "
            + "words, the task's id, nested lists and long values stay out")
    void requestAsRead() throws IOException {
        given(run("ON"), stored("on-order-held"), taskCreated("{\"taskId\":\"" + TASK + "\",\"kind\":\"order\","
                + "\"companies\":[\"TSLA\",\"not a code\"],\"moreCompanies\":0,\"side\":\"BUY\","
                + "\"quantity\":\"1000\",\"send\":{\"to\":\"you\",\"deep\":{\"x\":\"y\"},\"list\":[\"a\"]},"
                + "\"words\":\"please buy me 1000 tesla\",\"long\":\"" + "x".repeat(41) + "\",\"ratio\":0.5,"
                + "\"createdAt\":\"2026-12-12T23:50:40Z\",\"allowance\":30}"));
        Map<String, Object> report = service.report(run("ON"));
        assertThat(JSON.valueToTree(((Map<?, ?>) report.get("request")).get("summary")).toString())
                .isEqualTo("{\"kind\":\"order\",\"companies\":[\"TSLA\"],\"moreCompanies\":0,\"side\":\"BUY\","
                        + "\"quantity\":\"1000\",\"send\":{\"to\":\"you\"},\"createdAt\":\"2026-12-12T23:50:40Z\","
                        + "\"allowance\":30}");
        assertThat(JSON.writeValueAsString(report)).doesNotContain("please buy me").doesNotContain(TASK.toString());
    }

    @Test
    @DisplayName("a request that wasn't read says why; an unreadable summary counts as not read")
    void requestNotRead() throws IOException {
        given(run("OFF"), stored("off-skill-sent"), taskCreated("[\"not\", \"an object\"]"));
        Map<?, ?> request = (Map<?, ?>) service.report(run("OFF")).get("request");
        assertThat(request.get("read")).isEqualTo(false);
        assertThat(request.get("summary")).isNull();
        assertThat(request.get("text")).isEqualTo("Not read: intent checks were off");
    }

    @Test
    @DisplayName("key values (build order step 58): input names with every value hidden, as what it was; a record "
            + "written hidden keeps its match; a skill's message is one hidden input, with no excerpt")
    void keyValues() throws IOException {
        ObjectNode args = JSON.createObjectNode();
        args.put("symbol", "TSLA");
        args.put("api_key", "abc123");
        args.put("note", "to someone@example.org, eyJhbGciOi.eyJzdWIi.sig");
        args.put("quantity", 1000);
        args.putArray("tickers").add("A").add("B");
        args.putNull("memo");
        args.putObject("params").put("full", true);
        args.put("flag", false);
        StepKeyValues.View tool = StepKeyValues.of("tool", args);
        assertThat(tool.values()).extracting(StepKeyValues.KeyValue::name)
                .containsExactly("symbol", "api_key", "note", "quantity", "tickers", "memo", "params", "flag");
        assertThat(tool.values()).extracting(StepKeyValues.KeyValue::value)
                .containsExactly("hidden (4 characters)", "hidden (6 characters)", "hidden (47 characters)",
                        "hidden (a number)", "hidden (a list of 2)", "(empty)", "hidden (1 detail)",
                        "hidden (true or false)");
        assertThat(tool.values()).extracting(StepKeyValues.KeyValue::match).containsOnlyNulls();
        assertThat(tool.values().toString()).doesNotContain("TSLA", "abc123", "someone", "1000");

        // A record written since step 58 keeps its inputs hidden, each with its match: read as it is.
        ObjectNode written = (ObjectNode) com.ws.wsAgenticSecurityGateway.audit.service.RecordInputs.maskInputs(args,
                "acme", (tenant, value) -> "dk-1:" + "A".repeat(22));
        StepKeyValues.View again = StepKeyValues.of("tool", written);
        assertThat(again.values()).extracting(StepKeyValues.KeyValue::value)
                .isEqualTo(tool.values().stream().map(StepKeyValues.KeyValue::value).toList());
        assertThat(again.values().get(0).match()).isEqualTo("dk-1:" + "A".repeat(22));
        assertThat(again.values().get(5).match()).isNull(); // an empty value has nothing to match

        ObjectNode skill = JSON.createObjectNode();
        skill.put("input", "reach me at someone@example.org about " + "TSLA news ".repeat(30));
        StepKeyValues.View view = StepKeyValues.of("skill", skill);
        assertThat(view.excerpt()).isNull();
        assertThat(view.values()).extracting(StepKeyValues.KeyValue::name).containsExactly("input");
        assertThat(view.values().get(0).value()).isEqualTo("hidden (338 characters)");
        ObjectNode longCode = JSON.createObjectNode();
        longCode.put("ref", "x".repeat(300));
        assertThat(StepKeyValues.of("tool", longCode).values().get(0).value()).isEqualTo("hidden (300 characters)");
        ObjectNode oneChar = JSON.createObjectNode();
        oneChar.put("side", "b");
        oneChar.putArray("one").add(1);
        assertThat(StepKeyValues.of("tool", oneChar).values()).extracting(StepKeyValues.KeyValue::value)
                .containsExactly("hidden (1 character)", "hidden (a list of 1)");
    }

    @Test
    @DisplayName("who opened or saved the report is listed with the run's events")
    void reportAccessListed() throws IOException {
        GatewayAuditLog viewed = GatewayAuditLog.builder().id(UUID.randomUUID()).wsTenantName(TENANT)
                .eventType(AuditEventType.INTENT_RUN_REPORT_VIEWED).module(AuditModule.INTENT).runId(RUN)
                .userIdentity("gw-admin").timestamp(LocalDateTime.parse("2026-12-13T06:00:00")).build();
        given(run("ON"), stored("on-lookup-sent"), viewed);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> events = (List<Map<String, Object>>) service.report(run("ON")).get("events");
        assertThat(events).extracting(e -> e.get("text")).containsExactly("gw-admin viewed this report");
        assertThat(events.get(0).get("at")).isEqualTo("2026-12-13T00:30:00Z"); // the gateway's 06:00, as an instant
    }

    @Test
    @DisplayName("build order step 57: a check of a saved file of the report is listed, with whether it checked out")
    void reportFileChecksListed() throws IOException {
        com.fasterxml.jackson.databind.ObjectMapper json = new com.fasterxml.jackson.databind.ObjectMapper();
        GatewayAuditLog good = GatewayAuditLog.builder().id(UUID.randomUUID()).wsTenantName(TENANT)
                .eventType(AuditEventType.INTENT_RUN_REPORT_CHECKED).module(AuditModule.INTENT).runId(RUN)
                .userIdentity("gw-admin").requestPayload(json.readTree("{\"ok\":true,\"file\":\"AS_SAVED\"}"))
                .timestamp(LocalDateTime.parse("2026-12-13T06:00:00")).build();
        GatewayAuditLog bad = GatewayAuditLog.builder().id(UUID.randomUUID()).wsTenantName(TENANT)
                .eventType(AuditEventType.INTENT_RUN_REPORT_CHECKED).module(AuditModule.INTENT).runId(RUN)
                .userIdentity("auditor").requestPayload(json.readTree("{\"ok\":false,\"file\":\"CHANGED\"}"))
                .timestamp(LocalDateTime.parse("2026-12-13T06:01:00")).build();
        given(run("ON"), stored("on-lookup-sent"), good, bad);
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> events = (List<Map<String, Object>>) service.report(run("ON")).get("events");
        assertThat(events).extracting(e -> e.get("text")).containsExactly(
                "gw-admin checked a saved file of this report: it is as the gateway saved it",
                "auditor checked a saved file of this report: it doesn't check out");
    }

    @Test
    @DisplayName("build order step 48: a step refused at a door for who was asking is listed in plain words, by its "
            + "code: the person blocked or waiting for approval, a revoked pass, a pass shown by another agent")
    void doorRefusalsListed() throws IOException {
        given(run("ON"), stored("on-lookup-sent"),
                refusal(AuditEventType.HUMAN_CONNECTION_REJECTED, GatewayErrorCode.HUMAN_BLOCKED, "05:21:00"),
                refusal(AuditEventType.HUMAN_CONNECTION_REJECTED, GatewayErrorCode.HUMAN_PENDING_APPROVAL, "05:21:01"),
                refusal(AuditEventType.AGENT_CONNECTION_REJECTED, GatewayErrorCode.TOKEN_REVOKED, "05:21:02"),
                refusal(AuditEventType.AGENT_CONNECTION_REJECTED, GatewayErrorCode.SENDER_CONSTRAINT_VIOLATION,
                        "05:21:03"),
                refusal(AuditEventType.AGENT_CONNECTION_REJECTED, GatewayErrorCode.AGENT_BLOCKED, "05:21:04"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> events = (List<Map<String, Object>>) service.report(run("ON")).get("events");
        assertThat(events).extracting(e -> e.get("text")).containsExactly(
                "A step was refused at the door: the person is blocked by an administrator",
                "A step was refused at the door: the person is waiting for an administrator's approval",
                "A step was refused at the door: an administrator revoked its pass",
                "A step was refused at the door: its pass was shown by an agent it wasn't issued to",
                "A step was refused at the door: the agent is blocked by an administrator");
        assertThat(events).extracting(e -> String.valueOf(e.get("text")))
                .allSatisfy(t -> assertThat(t).doesNotContain("-330").doesNotContain("HUMAN_")
                        .doesNotContain("token").doesNotContain("\u2014"));
    }

    @Test
    @DisplayName("build order step 48: a refused call that runs something, or a tool session's opening refused for the "
            + "person, the service identity or the pass, is a step, counted as refused at the door; an agent's refused "
            + "list, or a blocked agent's flagged opening, is its connection, listed but not counted")
    void doorRefusalsByMethod() throws IOException {
        given(run("ON"), stored("on-lookup-sent"),
                refusal(AuditEventType.AGENT_CONNECTION_REJECTED, GatewayErrorCode.TOKEN_REVOKED, "05:21:00",
                        "initialize"),
                refusal(AuditEventType.AGENT_CONNECTION_REJECTED, GatewayErrorCode.TOKEN_REVOKED, "05:21:01",
                        "message/send"),
                refusal(AuditEventType.HUMAN_CONNECTION_REJECTED, GatewayErrorCode.HUMAN_BLOCKED, "05:21:02",
                        "tools/list"),
                refusal(AuditEventType.NHI_CONNECTION_REJECTED, GatewayErrorCode.NHI_BLOCKED, "05:21:03",
                        "tools/call"),
                refusal(AuditEventType.AGENT_CONNECTION_REJECTED, GatewayErrorCode.AGENT_DEPROVISIONED, "05:21:04",
                        "resources/read"),
                refusal(AuditEventType.AGENT_CONNECTION_REJECTED, GatewayErrorCode.SENDER_CONSTRAINT_VIOLATION,
                        "05:21:05", "message/send"),
                refusal(AuditEventType.NHI_CONNECTION_REJECTED, GatewayErrorCode.NHI_PENDING_APPROVAL, "05:21:06",
                        "prompts/get"),
                refusal(AuditEventType.AGENT_CONNECTION_REJECTED, GatewayErrorCode.AGENT_BLOCKED, "05:21:07",
                        "initialize"));
        Map<String, Object> report = service.report(run("ON"));
        @SuppressWarnings("unchecked")
        List<Map<String, Object>> events = (List<Map<String, Object>>) report.get("events");
        assertThat(events).extracting(e -> e.get("text")).containsExactly(
                "A step was refused at the door: an administrator revoked its pass",
                "A step was refused at the door: an administrator revoked its pass",
                "An agent's connection was refused at the door: the person is blocked by an administrator",
                "A step was refused at the door: the agent's service identity is blocked by an administrator",
                "A step was refused at the door: the agent was removed by an administrator",
                "A step was refused at the door: its pass was shown by an agent it wasn't issued to",
                "A step was refused at the door: the agent's service identity is waiting for an administrator's "
                        + "approval",
                "An agent's connection was refused at the door: the agent is blocked by an administrator");
        // The revoked opening and handover, the blocked service identity's call, the removed agent's read and the waiting
        // service identity's prompt; a pass shown by another agent isn't about who is asking, a list isn't a step, and
        // a blocked agent's opening goes through flagged, so the call on it is what's counted.
        assertThat((Map<String, Object>) report.get("counts")).containsEntry("refusedAtDoor", 5L);
    }

    private static GatewayAuditLog refusal(AuditEventType type, GatewayErrorCode code, String time) {
        return refusal(type, code, time, null);
    }

    private static GatewayAuditLog refusal(AuditEventType type, GatewayErrorCode code, String time, String method) {
        return GatewayAuditLog.builder().id(UUID.randomUUID()).wsTenantName(TENANT).eventType(type)
                .module(AuditModule.AGENT_REGISTRY).runId(RUN).errorCode(code.getCode()).protocolMethod(method)
                .timestamp(LocalDateTime.parse("2026-12-13T" + time)).build();
    }

    @Test
    @DisplayName("the run list: newest first, a cursor to the next page when there is one, counts and the request per "
            + "run")
    @SuppressWarnings("unchecked")
    void runList() throws IOException {
        IntentRunEntity a = run("ON");
        IntentRunEntity b = run("OFF");
        b.setId(UUID.fromString("00000000-0000-4000-8000-000000000002"));
        b.setStartedAt(LocalDateTime.parse("2026-12-12T23:40:00"));
        IntentRunEntity c = run("ON");
        c.setId(UUID.fromString("00000000-0000-4000-8000-000000000003"));
        c.setStartedAt(LocalDateTime.parse("2026-12-12T23:30:00"));
        when(runs.findPage(eq(TENANT), any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), eq(3))).thenReturn(List.of(a, b, c));
        when(gateway.countRunSteps(eq(TENANT), any())).thenReturn(List.<Object[]>of(
                new Object[]{RUN.toString(), 5L, 1L, 2L, 0L, 0L, 3L}));
        when(gateway.findByWsTenantNameAndEventTypeAndRunIdIn(eq(TENANT), eq(AuditEventType.INTENT_TASK_CREATED),
                any())).thenReturn(List.of(taskCreated("{\"kind\":\"research\",\"companies\":[\"TSLA\",\"MSFT\"],"
                + "\"moreCompanies\":2,\"open\":false}")));
        Map<String, Object> page = service.page(TENANT, LocalDateTime.parse("2026-12-06T00:00:00"),
                LocalDateTime.parse("2026-12-13T00:00:00"), null, 2, null);
        List<Map<String, Object>> rows = (List<Map<String, Object>>) page.get("runs");
        assertThat(rows).hasSize(2);
        assertThat(JSON.valueToTree(((Map<?, ?>) rows.get(0).get("request")).get("summary")).toString())
                .isEqualTo("{\"kind\":\"research\",\"companies\":[\"TSLA\",\"MSFT\"],\"moreCompanies\":2,"
                        + "\"open\":false}");
        assertThat((Map<String, Object>) rows.get(0).get("counts")).containsEntry("steps", 5L)
                .containsEntry("stopped", 1L).containsEntry("asked", 2L).containsEntry("refusedAtDoor", 3L);
        assertThat(((Map<?, ?>) rows.get(1).get("request")).get("text")).isEqualTo("Not read: intent checks were off");
        assertThat(rows.get(1).get("stateAtStartLabel")).isEqualTo("Off");
        RunCursor.Position next = RunCursor.decode((String) page.get("next")).orElseThrow();
        assertThat(next.id()).isEqualTo(b.getId());
        assertThat(next.startedAt()).isEqualTo(b.getStartedAt());
    }

    @Test
    @DisplayName("step 115: each listed run and each report says how many cards its request asked; a turn that goes on "
            + "with an earlier request has none of its own, so it says nothing, and so does a gateway that can't count")
    @SuppressWarnings("unchecked")
    void cardsAsked() {
        IntentRunEntity asked = run("ON");
        IntentRunEntity quiet = run("ON");
        quiet.setId(UUID.fromString("00000000-0000-4000-8000-000000000002"));
        quiet.setTaskId(UUID.fromString("00000000-0000-4000-8000-0000000000a2"));
        quiet.setStartedAt(LocalDateTime.parse("2026-12-12T23:40:00"));
        IntentRunEntity later = goingOn(UUID.fromString("00000000-0000-4000-8000-000000000003"), TASK, RUN);
        later.setStartedAt(LocalDateTime.parse("2026-12-12T23:30:00"));
        when(runs.findPage(eq(TENANT), any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any(),
                any(), eq(4))).thenReturn(List.of(asked, quiet, later));
        LocalDateTime from = LocalDateTime.parse("2026-12-06T00:00:00");
        LocalDateTime to = LocalDateTime.parse("2026-12-13T00:00:00");
        List<Map<String, Object>> before = (List<Map<String, Object>>) service.page(TENANT, from, to, null, 3, null)
                .get("runs");
        assertThat(before).extracting(r -> ((Map<String, Object>) r.get("counts")).get("cards")).containsOnlyNulls();

        CardCounts counts = mock(CardCounts.class);
        List<CardCounts.Card> two = List.of(new CardCounts.Card(UUID.randomUUID(), null, CardCounts.Answer.APPROVED),
                new CardCounts.Card(UUID.randomUUID(), null, CardCounts.Answer.WAITING));
        when(counts.of(eq(TENANT), anyCollection())).thenReturn(Map.of(TASK, two));
        service.setCardCounts(counts);
        List<Map<String, Object>> rows = (List<Map<String, Object>>) service.page(TENANT, from, to, null, 3, null)
                .get("runs");
        assertThat(rows).extracting(r -> ((Map<String, Object>) r.get("counts")).get("cards"))
                .containsExactly(2L, 0L, null);
        verify(counts).of(TENANT, List.of(TASK, quiet.getTaskId()));
        assertThat((Map<String, Object>) service.report(asked).get("counts")).containsEntry("cards", 2L);
        assertThat((Map<String, Object>) service.report(later).get("counts")).containsEntry("cards", null);

        when(runs.findFinishing(TENANT, RUN)).thenReturn(List.of(later));
        assertThat(service.goneOnWith(asked)).containsExactly(later);
        assertThat(service.goneOnWith(null)).isEmpty();
    }

    @Test
    @DisplayName("build order step 44: each run shows its door's name, also for a door removed since; an app that was "
            + "never a door shows none, and a registry that fails shows none")
    @SuppressWarnings("unchecked")
    void doorNames() {
        IntentRunEntity a = run("ON");
        IntentRunEntity b = run("ON");
        b.setId(UUID.fromString("00000000-0000-4000-8000-000000000002"));
        b.setFrontDoorAzp("mcp-client-stateful");
        b.setStartedAt(LocalDateTime.parse("2026-12-12T23:40:00"));
        IntentRunEntity c = run("ON");
        c.setId(UUID.fromString("00000000-0000-4000-8000-000000000003"));
        c.setFrontDoorAzp("never-a-door");
        c.setStartedAt(LocalDateTime.parse("2026-12-12T23:30:00"));
        when(runs.findPage(eq(TENANT), any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any(),
                any(), eq(4))).thenReturn(List.of(a, b, c));
        DoorRegistry doors = mock(DoorRegistry.class);
        when(doors.door(TENANT, "agent-console")).thenReturn(Optional.of(new DoorRegistry.Door(UUID.randomUUID(),
                TENANT, "agent-console", "Agent console", true, "agent-console", DoorSetting.FOLLOW, true, 0L, null,
                null, null, null, false)));
        when(doors.door(TENANT, "mcp-client-stateful")).thenReturn(Optional.empty());
        when(doors.removed(TENANT)).thenReturn(List.of(new DoorRegistry.Door(UUID.randomUUID(), TENANT,
                "mcp-client-stateful", "Direct tool calls", false, "agent-console", DoorSetting.ON, false, 2L, null,
                null, null, null, true)));
        service.setDoorRegistry(doors);
        Map<String, Object> page = service.page(TENANT, LocalDateTime.parse("2026-12-06T00:00:00"),
                LocalDateTime.parse("2026-12-13T00:00:00"), null, 3, null);
        List<Map<String, Object>> rows = (List<Map<String, Object>>) page.get("runs");
        assertThat(rows).extracting(r -> r.get("door")).containsExactly("agent-console", "mcp-client-stateful",
                "never-a-door");
        assertThat(rows).extracting(r -> r.get("doorName")).containsExactly("Agent console", "Direct tool calls",
                null);

        when(doors.door(any(), any())).thenThrow(new IllegalStateException("broken"));
        List<Map<String, Object>> failing = (List<Map<String, Object>>) service.page(TENANT,
                LocalDateTime.parse("2026-12-06T00:00:00"), LocalDateTime.parse("2026-12-13T00:00:00"), null, 3, null)
                .get("runs");
        assertThat(failing).extracting(r -> r.get("doorName")).containsOnlyNulls();
    }

    private static GatewayAuditLog taskStopped(UUID run, String json, String at) throws IOException {
        return GatewayAuditLog.builder().id(UUID.randomUUID()).wsTenantName(TENANT)
                .eventType(AuditEventType.INTENT_TASK_STOPPED).module(AuditModule.INTENT).runId(run)
                .requestPayload(JSON.readTree(json)).timestamp(LocalDateTime.parse(at)).build();
    }

    @Test
    @DisplayName("step 23: the report says what stopped the run's request, with the limit the record kept; the stop is "
            + "listed with the run's events in the same words")
    @SuppressWarnings("unchecked")
    void reportStop() throws IOException {
        GatewayAuditLog stop = taskStopped(RUN, "{\"taskId\":\"t\",\"why\":\"loop\",\"limit\":5}",
                "2026-12-13T05:21:00");
        given(run("ON"), stored("on-lookup-sent"), stop);
        Map<String, Object> report = service.report(run("ON"));
        assertThat((Map<String, Object>) report.get("stop")).containsEntry("cause", "repeat-limit")
                .containsEntry("limit", 5).containsEntry("text", "Stopped: the same call was tried more than 5 times");
        List<Map<String, Object>> events = (List<Map<String, Object>>) report.get("events");
        assertThat(events).extracting(e -> e.get("text"))
                .contains("The request was stopped: the same call was tried more than 5 times");
        assertThat(new ArrayList<>(report.keySet()).indexOf("stop"))
                .isEqualTo(new ArrayList<>(report.keySet()).indexOf("request") + 1);
    }

    @Test
    @DisplayName("step 13: a request an admin ended says which admin and why, on the report and in its events; a card "
            + "an admin withdrew is listed as theirs, not as a step with the checks off")
    @SuppressWarnings("unchecked")
    void reportAdminEnd() throws IOException {
        GatewayAuditLog stop = taskStopped(RUN, "{\"taskId\":\"t\",\"why\":\"ended by an administrator\","
                + "\"by\":\"admin.one\",\"reason\":\"Wrong account\"}", "2026-12-13T05:21:00");
        GatewayAuditLog withdrawn = GatewayAuditLog.builder().id(UUID.randomUUID()).wsTenantName(TENANT)
                .eventType(AuditEventType.INTENT_HOLD_WITHDRAWN).module(AuditModule.INTENT).runId(RUN)
                .requestPayload(JSON.readTree("{\"holdId\":\"h\",\"outcome\":\"WITHDRAWN\",\"by\":\"admin.two\","
                        + "\"reason\":\"Not this one\"}"))
                .timestamp(LocalDateTime.parse("2026-12-13T05:20:30")).build();
        GatewayAuditLog offWithdrawn = GatewayAuditLog.builder().id(UUID.randomUUID()).wsTenantName(TENANT)
                .eventType(AuditEventType.INTENT_HOLD_WITHDRAWN).module(AuditModule.INTENT).runId(RUN)
                .requestPayload(JSON.readTree("{\"holdId\":\"h2\",\"outcome\":\"WITHDRAWN\"}"))
                .timestamp(LocalDateTime.parse("2026-12-13T05:20:40")).build();
        given(run("ON"), stored("on-lookup-sent"), withdrawn, offWithdrawn, stop);

        Map<String, Object> report = service.report(run("ON"));

        assertThat((Map<String, Object>) report.get("stop")).containsEntry("cause", "admin")
                .containsEntry("text", "Ended by an administrator (admin.one)").containsEntry("by", "admin.one")
                .containsEntry("reason", "Wrong account");
        List<Map<String, Object>> events = (List<Map<String, Object>>) report.get("events");
        assertThat(events).extracting(e -> e.get("text")).contains(
                "The request was ended by an administrator (admin.one). Reason: Wrong account",
                "A waiting card was withdrawn by an administrator (admin.two). Reason: Not this one",
                "A waiting question was withdrawn: the request ran a step while the checks were off");
    }

    @Test
    @DisplayName("step 13: other stops name no admin, and a record's names are read as text only")
    @SuppressWarnings("unchecked")
    void otherStopsNameNoAdmin() throws IOException {
        given(run("ON"), stored("on-lookup-sent"), taskStopped(RUN,
                "{\"taskId\":\"t\",\"why\":\"stopped by the person\",\"by\":\"someone\"}", "2026-12-13T05:21:00"));
        Map<String, Object> stop = (Map<String, Object>) service.report(run("ON")).get("stop");
        assertThat(stop).containsEntry("cause", "person").containsEntry("text", "Stopped by the person")
                .doesNotContainKey("by").doesNotContainKey("reason");

        given(run("ON"), stored("on-lookup-sent"), taskStopped(RUN,
                "{\"taskId\":\"t\",\"why\":\"ended by an administrator\",\"by\":{\"x\":1},\"reason\":7}",
                "2026-12-13T05:21:00"));
        stop = (Map<String, Object>) service.report(run("ON")).get("stop");
        assertThat(stop).containsEntry("text", "Ended by an administrator").containsEntry("by", null)
                .containsEntry("reason", null);
    }

    @Test
    @DisplayName("step 23: a run nothing stopped has no stop; an older stop record without a limit still says what "
            + "stopped it; one with a bad limit or cause doesn't make up a number or a cause")
    @SuppressWarnings("unchecked")
    void reportStopOlderAndNone() throws IOException {
        given(run("ON"), stored("on-lookup-sent"));
        assertThat(service.report(run("ON"))).containsEntry("stop", null);

        given(run("ON"), stored("on-lookup-sent"), taskStopped(RUN, "{\"why\":\"too many steps were refused\"}",
                "2026-12-13T05:21:00"));
        assertThat((Map<String, Object>) service.report(run("ON")).get("stop")).containsEntry("cause", "refusal-limit")
                .containsEntry("limit", null).containsEntry("text", "Stopped: too many of its steps were refused");

        for (String bad : new String[]{"{\"why\":\"loop\",\"limit\":\"5\"}", "{\"why\":\"loop\",\"limit\":0}",
                "{\"why\":\"loop\",\"limit\":-3}", "{\"why\":\"loop\",\"limit\":2.5}"}) {
            given(run("ON"), stored("on-lookup-sent"), taskStopped(RUN, bad, "2026-12-13T05:21:00"));
            assertThat((Map<String, Object>) service.report(run("ON")).get("stop")).as(bad)
                    .containsEntry("cause", "repeat-limit").containsEntry("limit", null)
                    .containsEntry("text", "Stopped: the same call was tried too many times");
        }
        given(run("ON"), stored("on-lookup-sent"), taskStopped(RUN, "{\"why\":\"<b>x</b>\",\"limit\":9}",
                "2026-12-13T05:21:00"));
        assertThat((Map<String, Object>) service.report(run("ON")).get("stop")).containsEntry("cause", null)
                .containsEntry("text", "Stopped");
    }

    @Test
    @DisplayName("step 23: the run list says what stopped each run, from the earliest stop record of that run only; a "
            + "run nothing stopped has none")
    @SuppressWarnings("unchecked")
    void runListStop() throws IOException {
        IntentRunEntity a = run("ON");
        IntentRunEntity b = run("ON");
        b.setId(UUID.fromString("00000000-0000-4000-8000-000000000002"));
        b.setStartedAt(LocalDateTime.parse("2026-12-12T23:40:00"));
        when(runs.findPage(eq(TENANT), any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), eq(3))).thenReturn(List.of(a, b));
        when(gateway.countRunSteps(eq(TENANT), any())).thenReturn(List.of());
        when(gateway.findByWsTenantNameAndEventTypeAndRunIdIn(eq(TENANT), eq(AuditEventType.INTENT_TASK_CREATED),
                any())).thenReturn(List.of());
        GatewayAuditLog first = taskStopped(RUN, "{\"why\":\"loop\",\"limit\":5}", "2026-12-13T05:21:00");
        GatewayAuditLog later = taskStopped(RUN, "{\"why\":\"stopped by the person\"}", "2026-12-13T05:22:00");
        for (List<GatewayAuditLog> stored : List.of(List.of(first, later), List.of(later, first))) {
            when(gateway.findByWsTenantNameAndEventTypeAndRunIdIn(eq(TENANT), eq(AuditEventType.INTENT_TASK_STOPPED),
                    any())).thenReturn(stored);
            Map<String, Object> page = service.page(TENANT, LocalDateTime.parse("2026-12-06T00:00:00"),
                    LocalDateTime.parse("2026-12-13T00:00:00"), null, 2, null);
            List<Map<String, Object>> rows = (List<Map<String, Object>>) page.get("runs");
            assertThat(rows).hasSize(2);
            assertThat((Map<String, Object>) rows.get(0).get("stop")).as("in either order")
                    .containsEntry("text", "Stopped: the same call was tried more than 5 times");
            assertThat(rows.get(1)).containsEntry("stop", null);
        }
    }

    @Test
    @DisplayName("the cursor: what it encodes comes back; anything else is refused")
    void cursor() {
        UUID id = UUID.randomUUID();
        LocalDateTime at = LocalDateTime.parse("2026-12-13T05:20:49.123456");
        assertThat(RunCursor.decode(RunCursor.encode(at, id))).contains(new RunCursor.Position(at, id));
        for (String bad : new String[]{"", "not-a-cursor", "%%%", "a".repeat(300),
                java.util.Base64.getUrlEncoder().encodeToString("2026-12-13T05:20|x|y".getBytes())}) {
            assertThat(RunCursor.decode(bad)).as(bad).isEmpty();
        }
    }

    @Test
    @DisplayName("an empty list has no next page and reads nothing more")
    void emptyList() {
        when(runs.findPage(eq(TENANT), any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), anyInt())).thenReturn(List.of());
        Map<String, Object> page = service.page(TENANT, LocalDateTime.parse("2026-12-06T00:00:00"),
                LocalDateTime.parse("2026-12-13T00:00:00"), RunFilter.door("agent-console"), 25, null);
        assertThat((Collection<?>) page.get("runs")).isEmpty();
        assertThat(page.get("next")).isNull();
        verifyNoMoreInteractions(gateway);
    }

    @Test
    @DisplayName("build order step 42: each step carries what a label in preview would have done with it, found by its "
            + "correlation id; none when no label in preview applied, and none when they can't be read")
    void stepsCarryWhatALabelInPreviewWouldHaveDone() throws IOException {
        com.ws.wsAgenticSecurityGateway.intent.setup.LabelPreviews previews =
                mock(com.ws.wsAgenticSecurityGateway.intent.setup.LabelPreviews.class);
        Map<String, Object> row = Map.of("preview", "p-1", "tool", "broker_place_order", "decided", "asked",
                "would", "allowed", "differs", true);
        org.mockito.Mockito.when(previews.byCorrelation(any(), any()))
                .thenReturn(Map.of("corr-02-order", List.of(row)));
        service.setPreviews(previews);
        String[] names = {"on-lookup-sent", "on-order-held"};
        given(run("ON"), stored(names));

        Map<String, Object> report = service.report(run("ON"));

        assertThat(step(report, "corr-02-order").get("previews")).isEqualTo(List.of(row));
        assertThat(step(report, scenario("on-lookup-sent").get("expect").get("correlation").asText())
                .get("previews")).isEqualTo(List.of());
        org.mockito.Mockito.when(previews.byCorrelation(any(), any())).thenThrow(new IllegalStateException("down"));
        assertThat(step(service.report(run("ON")), "corr-02-order").get("previews")).isEqualTo(List.of());
    }

    @Test
    @DisplayName("build order step 64: each part of the request and its amounts are kept as rows of short codes; words, "
            + "deeper objects and anything that isn't a row stay out")
    void partsAsRows() throws IOException {
        com.fasterxml.jackson.databind.JsonNode recorded = JSON.readTree("{\"kind\":\"change\",\"parts\":["
                + "{\"action\":\"rebook\",\"effect\":\"change\",\"asked\":true,\"mood\":\"plain\","
                + "\"named\":[\"AI202\",\"not a code\"],\"moreNamed\":1,\"amount\":{\"op\":\"le\","
                + "\"currency\":\"EUR\",\"value\":\"300.00\",\"deep\":{\"x\":\"y\"}},\"words\":\"rebook my flight\"},"
                + "\"not a row\",{\"effect\":\"send\",\"to\":\"you\",\"moreTo\":0}],"
                + "\"ceilings\":[{\"op\":\"le\",\"currency\":\"EUR\",\"value\":\"300.00\"},[\"nested\"]],"
                + "\"offer\":[\"unnamed\",\"comparison words\"]}");
        assertThat(RunReportService.safeSummary(recorded).toString()).isEqualTo("{\"kind\":\"change\",\"parts\":["
                + "{\"action\":\"rebook\",\"effect\":\"change\",\"asked\":true,\"mood\":\"plain\","
                + "\"named\":[\"AI202\"],\"moreNamed\":1,\"amount\":{\"op\":\"le\",\"currency\":\"EUR\","
                + "\"value\":\"300.00\"}},{\"effect\":\"send\",\"to\":\"you\",\"moreTo\":0}],"
                + "\"ceilings\":[{\"op\":\"le\",\"currency\":\"EUR\",\"value\":\"300.00\"}],"
                + "\"offer\":[\"unnamed\"]}");
        StringBuilder many = new StringBuilder("{\"parts\":[");
        for (int i = 0; i < 21; i++) {
            many.append(i == 0 ? "" : ",").append("{\"effect\":\"read\"}");
        }
        assertThat(RunReportService.safeSummary(JSON.readTree(many + "]}"))).as("too many rows: none kept").isNull();
    }

    /** A recorded request: what was read of it, for one run. */
    private static GatewayAuditLog read(UUID run, String json) throws IOException {
        GatewayAuditLog r = taskCreated(json);
        r.setRunId(run);
        return r;
    }

    /** A run whose turn goes on with an earlier run's request. */
    private static IntentRunEntity goingOn(UUID id, UUID request, UUID earlier) {
        IntentRunEntity r = run("ON");
        r.setId(id);
        r.setTaskId(null);
        r.setFinishTaskId(request);
        r.setFinishesRunId(earlier);
        return r;
    }

    @Test
    @DisplayName("build order step 114: a run that went on with a request once its plan was confirmed says so, by the "
            + "request as confirmed; a later turn of that request finished its answer; the first run lists both")
    void goesOnWithThePlan() throws IOException {
        UUID request = UUID.randomUUID();
        UUID first = UUID.randomUUID();
        IntentRunEntity going = goingOn(UUID.randomUUID(), request, first);
        IntentRunEntity answered = goingOn(UUID.randomUUID(), request, first);
        when(runs.findFinishing(TENANT, first)).thenReturn(List.of(going, answered));
        var views = mock(com.ws.wsAgenticSecurityGateway.intent.service.TaskViewService.class);
        service.setTaskViews(views);
        Map<String, Object> plan = Map.of("at", "confirmed", "title", "Handle a return", "line", "A refund on PAY-90314");
        when(views.planSeen(TENANT, request)).thenReturn(
                new com.ws.wsAgenticSecurityGateway.intent.service.TaskViewService.PlanSeen(UUID.randomUUID(), plan));

        Map<String, Object> report = service.report(going);
        assertThat(((Map<?, ?>) report.get("run")).get("finishes")).isEqualTo(Map.of("runId", first.toString(), "kind",
                "plan", "text", "This turn went on with the request of an earlier run, once the person confirmed its "
                        + "plan."));
        assertThat((Map<?, ?>) report.get("request")).extracting("read", "line", "text")
                .containsExactly(false, null, "Goes on with: A refund on PAY-90314");
        assertThat(((Map<?, ?>) ((Map<?, ?>) service.report(answered).get("run")).get("finishes")).get("kind"))
                .as("the result of what they approved came later").isEqualTo("answer");

        IntentRunEntity asked = run("ON");
        asked.setId(first);
        asked.setTaskId(request);
        assertThat((List<?>) ((Map<?, ?>) service.report(asked).get("run")).get("finishedIn")).extracting("kind")
                .containsExactly("plan", "answer");

        going.setFinishesRunId(null);
        assertThat(((Map<?, ?>) service.report(going).get("run")).get("finishes").toString())
                .contains("kind=plan").contains("went on with an earlier request, once the person confirmed its plan");
        when(runs.findFinishing(TENANT, first)).thenThrow(new IllegalStateException("db down"));
        assertThat(((Map<?, ?>) ((Map<?, ?>) service.report(answered).get("run")).get("finishes")).get("kind"))
                .as("true of every turn of a request whose plan was confirmed").isEqualTo("plan");
    }

    @Test
    @DisplayName("build order step 114: the run list shows a turn that goes on with an earlier request by that request's "
            + "line: as its plan was confirmed, else as it was read; an earlier request nothing is known of says so")
    @SuppressWarnings("unchecked")
    void goesOnInTheList() throws IOException {
        UUID planned = UUID.randomUUID();
        UUID bought = UUID.randomUUID();
        IntentRunEntity withPlan = goingOn(UUID.randomUUID(), planned, UUID.randomUUID());
        IntentRunEntity withAnswer = goingOn(UUID.randomUUID(), bought, UUID.randomUUID());
        IntentRunEntity unknown = goingOn(UUID.randomUUID(), UUID.randomUUID(), null);
        IntentRunEntity none = run("ON");
        none.setTaskId(null);
        when(runs.findPage(eq(TENANT), any(), any(), any(), any(), any(), any(), any(), any(), any(), any(), any(),
                any(), eq(5))).thenReturn(List.of(withPlan, withAnswer, unknown, none));
        when(gateway.countRunSteps(eq(TENANT), any())).thenReturn(List.of());
        String readAs = "{\"kind\":\"read\",\"open\":false,\"named\":[\"TSLA\"]}";
        when(gateway.findByWsTenantNameAndEventTypeAndRunIdIn(eq(TENANT), eq(AuditEventType.INTENT_TASK_CREATED),
                any())).thenAnswer(inv -> {
                    List<UUID> asked = List.copyOf(inv.getArgument(2, java.util.Collection.class));
                    return asked.contains(withAnswer.getFinishesRunId())
                            ? List.of(read(withAnswer.getFinishesRunId(), readAs)) : List.of();
                });
        var views = mock(com.ws.wsAgenticSecurityGateway.intent.service.TaskViewService.class);
        service.setTaskViews(views);
        when(views.planSeen(TENANT, planned)).thenReturn(
                new com.ws.wsAgenticSecurityGateway.intent.service.TaskViewService.PlanSeen(UUID.randomUUID(),
                        Map.of("at", "confirmed", "line", "A refund on PAY-90314")));
        List<Map<String, Object>> rows = (List<Map<String, Object>>) service.page(TENANT,
                LocalDateTime.parse("2026-12-06T00:00:00"), LocalDateTime.parse("2026-12-13T00:00:00"), null, 4, null)
                .get("runs");
        String line = com.ws.wsAgenticSecurityGateway.intent.service.RequestLines.of(RunReportService.safeSummary(JSON.readTree(readAs)),
                com.ws.wsAgenticSecurityGateway.intent.wording.Wording.NEUTRAL);
        assertThat(line).contains("TSLA");
        assertThat(rows).extracting(r -> ((Map<String, Object>) r.get("request")).get("text")).containsExactly(
                "Goes on with: A refund on PAY-90314", "Goes on with: " + line, "Goes on with an earlier request",
                "Not read");
        org.mockito.Mockito.verify(views, org.mockito.Mockito.never()).planSeen(TENANT, TASK);
    }

    @Test
    @DisplayName("build order step 114: the name of the plan a request waits on reaches the report; no other words do")
    void planName() throws IOException {
        assertThat(RunReportService.safeSummary(JSON.readTree("{\"kind\":\"read\",\"plan\":\"Handle a return\","
                + "\"note\":\"two words\"}")).toString()).isEqualTo("{\"kind\":\"read\",\"plan\":\"Handle a return\"}");
        assertThat(RunReportService.safeSummary(JSON.readTree("{\"kind\":\"read\",\"plan\":{\"title\":\"x\"}}"))
                .toString()).isEqualTo("{\"kind\":\"read\"}");
    }

    @Test
    @DisplayName("build order step 67: the values a request leaves out keep their short codes; any other object still "
            + "drops its lists, and words or deeper objects stay out")
    void leftOutValues() throws IOException {
        com.fasterxml.jackson.databind.JsonNode recorded = JSON.readTree("{\"kind\":\"change\",\"excluded\":{"
                + "\"named\":[\"MSFT\",\"not a code\"],\"moreNamed\":1,\"deep\":{\"x\":\"y\"}},"
                + "\"checks\":{\"excluded\":\"checked\",\"list\":[\"a\"]}}");
        assertThat(RunReportService.safeSummary(recorded).toString()).isEqualTo("{\"kind\":\"change\",\"excluded\":"
                + "{\"named\":[\"MSFT\"],\"moreNamed\":1},\"checks\":{\"excluded\":\"checked\"}}");
        assertThat(RunReportService.safeSummary(JSON.readTree("{\"kind\":\"read\",\"excluded\":null}")).toString())
                .isEqualTo("{\"kind\":\"read\",\"excluded\":null}");
    }

    @Test
    @DisplayName("build order step 67: every summary in the shared request-parts fixture reaches the Runs report whole, "
            + "so what the console and the dashboard are tested on is what the report carries")
    void fixtureSummariesPassWhole() throws IOException {
        com.fasterxml.jackson.databind.JsonNode fixture;
        try (java.io.InputStream in = getClass().getClassLoader()
                .getResourceAsStream("intent/report/request-parts-v1.json")) {
            assertThat(in).as("the shared fixture is on the class path").isNotNull();
            fixture = JSON.readTree(in);
        }
        assertThat(fixture.path("cases").size()).isGreaterThan(0);
        for (com.fasterxml.jackson.databind.JsonNode c : fixture.path("cases")) {
            assertThat(RunReportService.safeSummary(c.path("summary"))).as(c.path("name").asText())
                    .isEqualTo(c.path("summary"));
        }
    }

    // ── A newer message (build order step 72) ──────────────────────────────────────────────────────────────

    @Test
    @DisplayName("step 72: the run of a newer message lists the earlier runs of the conversation it ended and links "
            + "them; an ended run says the person's newer message ended it, linking that run; a run in no "
            + "conversation lists none and is never looked up")
    @SuppressWarnings("unchecked")
    void newerMessageLinks() throws IOException {
        UUID older = UUID.randomUUID();
        UUID other = UUID.randomUUID();
        UUID oldest = UUID.randomUUID();
        IntentRunEntity newer = run("ON");
        newer.setConversationId("chat-7");
        IntentRunEntity olderRun = run("ON");
        olderRun.setId(older);
        olderRun.setConversationId("chat-7");
        olderRun.setStartedAt(LocalDateTime.parse("2026-12-12T23:49:00"));
        IntentRunEntity otherRun = run("ON");
        otherRun.setId(other);
        otherRun.setConversationId("chat-7");
        otherRun.setStartedAt(LocalDateTime.parse("2026-12-12T23:48:00"));
        IntentRunEntity oldestRun = run("ON");
        oldestRun.setId(oldest);
        oldestRun.setConversationId("chat-7");
        oldestRun.setStartedAt(LocalDateTime.parse("2026-12-12T23:40:00"));
        given(newer, stored("on-lookup-sent"));
        when(runs.findByWsTenantNameAndConversationIdOrderByStartedAtDescIdDesc(eq(TENANT), eq("chat-7"), any()))
                .thenReturn(List.of(newer, olderRun, otherRun, oldestRun));
        when(gateway.findByWsTenantNameAndEventTypeAndRunIdIn(eq(TENANT), eq(AuditEventType.INTENT_TASK_STOPPED),
                any())).thenReturn(List.of(
                taskStopped(older, "{\"taskId\":\"t\",\"why\":\"ended by a newer message\",\"newerRunId\":\""
                        + RUN + "\"}", "2026-12-12T23:50:01"),
                // ended by another run's message, and stopped by the person: not this run's
                taskStopped(other, "{\"taskId\":\"t\",\"why\":\"ended by a newer message\",\"newerRunId\":\""
                        + oldest + "\"}", "2026-12-12T23:49:01"),
                taskStopped(oldest, "{\"taskId\":\"t\",\"why\":\"stopped by the person\"}",
                        "2026-12-12T23:41:00")));

        Map<String, Object> report = service.report(newer);
        Map<?, ?> header = (Map<?, ?>) report.get("run");
        assertThat(header.get("conversation")).isEqualTo("chat-7");
        assertThat(header.get("endedEarlier")).isEqualTo(List.of(Map.of("runId", older.toString(),
                "startedAt", "2026-12-12T23:49:00Z",
                "text", "This run's message ended the person's earlier request in the same conversation.")));
        org.mockito.ArgumentCaptor<java.util.Collection<UUID>> asked =
                org.mockito.ArgumentCaptor.forClass(java.util.Collection.class);
        verify(gateway).findByWsTenantNameAndEventTypeAndRunIdIn(eq(TENANT), eq(AuditEventType.INTENT_TASK_STOPPED),
                asked.capture());
        assertThat(asked.getValue()).as("never its own run").containsExactlyInAnyOrder(older, other, oldest);

        // The ended run's own report.
        GatewayAuditLog ended = taskStopped(RUN, "{\"taskId\":\"t\",\"why\":\"ended by a newer message\","
                + "\"newerTaskId\":\"" + TASK + "\",\"newerRunId\":\"" + older + "\"}", "2026-12-13T05:21:00");
        given(run("ON"), stored("on-lookup-sent"), ended);
        Map<String, Object> stop = (Map<String, Object>) service.report(run("ON")).get("stop");
        assertThat(stop).containsEntry("cause", "newer-message").containsEntry("newerRunId", older.toString())
                .containsEntry("text", "Ended by the person's newer message");

        // A run in no conversation.
        org.mockito.Mockito.clearInvocations(runs);
        given(run("ON"), stored("on-lookup-sent"));
        assertThat(((Map<?, ?>) service.report(run("ON")).get("run")).get("endedEarlier")).isEqualTo(List.of());
        verify(runs, org.mockito.Mockito.never())
                .findByWsTenantNameAndConversationIdOrderByStartedAtDescIdDesc(any(), any(), any());

        // The look-up fails: the report still reads, listing none.
        when(runs.findByWsTenantNameAndConversationIdOrderByStartedAtDescIdDesc(any(), any(), any()))
                .thenThrow(new IllegalStateException("db down"));
        given(newer, stored("on-lookup-sent"));
        assertThat(((Map<?, ?>) service.report(newer).get("run")).get("endedEarlier")).isEqualTo(List.of());
    }

    @Test
    @DisplayName("step 72: a seal in a conversation shows it and when the message came; a message time without a "
            + "conversation, or one that isn't a time, isn't shown")
    void sealConversation() {
        String json = sealedJson("{\"conversation\":\"chat-7\",\"door\":\"" + SEAL_DOOR + "\",\"form\":\""
                + "a".repeat(43) + "\",\"key\":\"" + SEAL_KEY + "\",\"sentAt\":1766300000000,\"source\":\"PERSON\"}");
        String s256 = com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson.s256(json);
        assertThat(RunReportService.seal(json, s256, SEAL_KEY, id -> null)).containsEntry("intact", true)
                .containsEntry("conversation", "chat-7").containsEntry("conversationText", null)
                .containsEntry("messageAt", "2025-12-21T06:53:20Z");
        for (String sentAt : List.of("\"1766300000000\"", "-5", "1.5", "0")) {
            String odd = sealedJson("{\"conversation\":\"chat-7\",\"door\":\"" + SEAL_DOOR + "\",\"form\":\""
                    + "a".repeat(43) + "\",\"key\":\"" + SEAL_KEY + "\",\"sentAt\":" + sentAt
                    + ",\"source\":\"PERSON\"}");
            assertThat(RunReportService.seal(odd, com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson.s256(odd),
                    SEAL_KEY, id -> null)).as(sentAt).containsEntry("messageAt", null);
        }
        String noChat = sealedJson("{\"conversation\":null,\"door\":\"" + SEAL_DOOR + "\",\"form\":\""
                + "a".repeat(43) + "\",\"key\":\"" + SEAL_KEY + "\",\"sentAt\":1766300000000,\"source\":\"PERSON\"}");
        assertThat(RunReportService.seal(noChat,
                com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson.s256(noChat), SEAL_KEY, id -> null))
                .containsEntry("messageAt", null).containsEntry("conversationText", "Not given by the app");
    }
}
