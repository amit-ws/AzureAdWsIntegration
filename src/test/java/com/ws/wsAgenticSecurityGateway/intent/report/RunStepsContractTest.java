package com.ws.wsAgenticSecurityGateway.intent.report;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestFactory;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * Intent engine M0b step 10: the run report builds each step exactly as the demo read-out does. The fixture
 * {@code intent/report/run-steps-v1.json} gives, per scenario, a step's policy-request row and its correlation chain
 * as the chain read returns them, and the step both sides must build; the read-out's own test reads the same file.
 * Scenarios cover On, Watch only and Off, holds new, same and refused, an approved run, a non-finance case (support
 * refunds), a prompt, values of unusual shapes, a missing decision and an unreadable correlation id.
 */
class RunStepsContractTest {

    static final String FIXTURE = "/intent/report/run-steps-v1.json";

    private static final ObjectMapper JSON = new ObjectMapper().registerModule(new JavaTimeModule())
            .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);

    static byte[] fixtureBytes() throws IOException {
        try (InputStream in = RunStepsContractTest.class.getResourceAsStream(FIXTURE)) {
            assertThat(in).as("the fixture is on the test class path").isNotNull();
            return in.readAllBytes();
        }
    }

    private static JsonNode fixture() throws IOException {
        return JSON.readTree(fixtureBytes());
    }

    /** The step the gateway builds from a scenario's step row and chain. */
    static RunSteps.Step builtStep(JsonNode scenario) throws IOException {
        RunSteps.Step step = RunSteps.step(JSON.treeToValue(scenario.get("step"), GatewayAuditLog.class));
        if (step.correlation() != null) {
            List<GatewayAuditLog> chain = new ArrayList<>();
            for (JsonNode r : scenario.get("chain")) {
                chain.add(JSON.treeToValue(r, GatewayAuditLog.class));
            }
            RunSteps.settle(step, chain);
        }
        return step;
    }

    /** The step the gateway builds from a scenario, as the contract compares it, through JSON (as a saved report). */
    static JsonNode built(JsonNode scenario) throws IOException {
        return JSON.readTree(JSON.writeValueAsString(RunSteps.contract(builtStep(scenario))));
    }

    @TestFactory
    @DisplayName("each scenario builds the expected step")
    Stream<DynamicTest> scenarios() throws IOException {
        List<DynamicTest> tests = new ArrayList<>();
        for (JsonNode scenario : fixture().get("scenarios")) {
            tests.add(DynamicTest.dynamicTest(scenario.get("name").asText(),
                    () -> assertThat(built(scenario)).isEqualTo(scenario.get("expect"))));
        }
        return tests.stream();
    }

    @TestFactory
    @DisplayName("each scenario shows the expected words for what its records hold")
    Stream<DynamicTest> eachScenarioShowsItsWords() throws IOException {
        List<DynamicTest> tests = new ArrayList<>();
        for (JsonNode scenario : fixture().get("scenarios")) {
            tests.add(DynamicTest.dynamicTest(scenario.get("name").asText(), () -> assertThat(
                    JSON.readTree(JSON.writeValueAsString(RunReportService.shownWords(builtStep(scenario)))))
                    .isEqualTo(scenario.get("shown"))));
        }
        return tests.stream();
    }

    @Test
    @DisplayName("the fixture is v1, has at least 11 scenarios with distinct names, and covers every state, every "
            + "hold event, a non-finance case, every outcome the read-out names and every effect, recorded in its own "
            + "column, taken from On's fact on older records, and not known")
    void coverage() throws IOException {
        JsonNode doc = fixture();
        assertThat(doc.get("format").asText()).isEqualTo("run-steps-v1");
        Set<String> names = new HashSet<>();
        Set<String> states = new HashSet<>();
        Set<String> holds = new HashSet<>();
        Set<String> outcomes = new HashSet<>();
        Set<String> servers = new HashSet<>();
        Set<String> effects = new HashSet<>();
        Set<String> columnStates = new HashSet<>();
        for (JsonNode s : doc.get("scenarios")) {
            assertThat(names.add(s.get("name").asText())).as("distinct name " + s.get("name")).isTrue();
            JsonNode want = s.get("expect");
            states.add(want.get("state").asText());
            holds.add(want.get("holdEvent").asText());
            outcomes.add(want.get("outcome").asText());
            servers.add(want.get("server").asText());
            effects.add(want.get("effect").isNull() ? "none" : want.get("effect").asText());
            if (s.get("step").has("stepEffect")) {
                columnStates.add(want.get("state").asText());
            }
        }
        assertThat(names).hasSizeGreaterThanOrEqualTo(11);
        assertThat(states).contains("on", "watch", "off");
        assertThat(holds).contains("new", "same", "refused");
        assertThat(servers).as("a non-finance case").contains("helpdesk-desk");
        assertThat(effects).contains("READ", "WRITE", "SEND", "UNKNOWN", "none");
        assertThat(columnStates).as("the effect recorded in Off, Watch only and On").contains("off", "watch", "on");
        assertThat(outcomes).contains("sent", "sent, the tool reported a failure",
                "sent, no clear answer came back", "sent (its tool-call record is missing)", "held", "refused",
                "no decision recorded", "not sent", "unknown");
        assertThat(names)
                .as("a call that timed out and one the gateway knows never left (build order step 69's live check)")
                .contains("on-lookup-no-clear-answer", "on-lookup-not-sent");
        assertThat(names)
                .as("a step refused without a new card because the person chose not to add a value it uses (build "
                        + "order step 70's live check)")
                .contains("support-lookup-add-declined");
    }

    @Test
    @DisplayName("policy ids: trimmed, empty pieces dropped, other shapes described, the once-only check kept")
    void policyIds() {
        assertThat(RunSteps.policyIds(null)).isNull();
        assertThat(RunSteps.policyIds(" , ")).isNull();
        assertThat(RunSteps.policyIds("a-1, b.2 ,,c:3")).containsExactly("a-1", "b.2", "c:3");
        assertThat(RunSteps.policyIds("has space,ok")).containsExactly(RunSteps.OTHER_POLICY, "ok");
        assertThat(RunSteps.policyIds(RunSteps.ONCE_ONLY)).containsExactly(RunSteps.ONCE_ONLY);
    }

    @Test
    @DisplayName("the fixture's labels are the report's own words: every state, decision, outcome and hold word, who "
            + "decided (each of the twelve intent rules by its title, the special checks, any other policy by name), "
            + "the hold reference and what a step does, so the read-out can check what a saved report shows")
    void labels() throws IOException {
        JsonNode l = fixture().get("labels");
        assertThat(JSON.convertValue(l.get("state"), Map.class)).isEqualTo(RunTexts.STATES);
        assertThat(l.get("stateOther").asText()).isEqualTo(RunTexts.state("anything else"));
        assertThat(JSON.convertValue(l.get("decision"), Map.class)).isEqualTo(RunTexts.DECISIONS);
        assertThat(l.get("decisionNone").asText()).isEqualTo(RunTexts.decision(null));
        assertThat(l.get("decisionOther").asText()).isEqualTo(RunTexts.decision("ANOTHER"));
        assertThat(JSON.convertValue(l.get("would"), Map.class)).isEqualTo(RunTexts.WOULD);
        assertThat(l.get("wouldOther").asText()).isEqualTo(RunTexts.would("ANOTHER"));
        assertThat(l.get("notEnforced").asText()).isEqualTo(RunTexts.NOT_ENFORCED);
        assertThat(JSON.convertValue(l.get("outcome"), Map.class)).isEqualTo(RunTexts.OUTCOMES);
        assertThat(JSON.convertValue(l.get("effect"), Map.class)).isEqualTo(RunTexts.EFFECTS);
        assertThat(RunTexts.effect("ANOTHER")).isNull();
        assertThat(RunTexts.effect(null)).isNull();
        assertThat(l.get("outcomeOther").asText()).isEqualTo(RunTexts.outcome("anything else"));
        // Every way a held step ends: without an answer, or by the person's answer (build order steps 68 and 69).
        List<String> ended = new java.util.ArrayList<>();
        l.get("heldEnded").forEach(e -> ended.add(e.asText()));
        assertThat(ended).containsExactlyElementsOf(
                RunSteps.HELD_ENDS.stream().map(e -> RunTexts.outcome("held", e)).toList());

        JsonNode deciders = l.get("deciders");
        assertThat(deciders).hasSize(4);
        for (String id : List.of(RunSteps.ONCE_ONLY, "DEFAULT_DENY", "EVAL_ERROR", RunSteps.OTHER_POLICY)) {
            assertThat(deciders.get(id).asText()).as(id).isEqualTo(RunTexts.decidedBy(List.of(id)));
        }
        JsonNode rules = l.get("rules");
        Set<String> ruleIds = new HashSet<>();
        rules.fieldNames().forEachRemaining(ruleIds::add);
        assertThat(ruleIds).isEqualTo(IntentRules.ids());
        for (IntentRules.Rule rule : IntentRules.ALL) {
            assertThat(l.get("rule").asText() + rules.get(rule.id()).asText()).as(rule.id())
                    .isEqualTo(RunTexts.decidedBy(List.of(rule.id())));
        }
        assertThat(l.get("policy").asText() + "fin-console-to-advisor")
                .isEqualTo(RunTexts.decidedBy(List.of("fin-console-to-advisor")));
        assertThat(l.get("policy").asText() + "a" + l.get("deciderJoin").asText() + l.get("rule").asText()
                + rules.get(IntentRules.OFF_TASK).asText())
                .isEqualTo(RunTexts.decidedBy(List.of("a", IntentRules.OFF_TASK)));
        assertThat(RunTexts.decidedBy(List.of())).isNull();

        JsonNode hold = l.get("hold");
        assertThat(hold).hasSize(4);
        for (String event : List.of("new", "same", "refused", "served")) {
            assertThat(hold.get(event).asText()).as(event)
                    .isEqualTo(RunTexts.hold(new RunSteps.Hold(event, null, null, null, null)));
        }
        assertThat(l.get("holdOther").asText())
                .isEqualTo(RunTexts.hold(new RunSteps.Hold(null, null, null, null, null)));
        assertThat(hold.get("new").asText() + l.get("holdReference").asText() + "243de31d)")
                .isEqualTo(RunTexts.hold(new RunSteps.Hold("new", 1, "243de31d", "HELD", "ASK")));

        // Build order step 70: a refused step is worded by why where "couldn't be held" would be wrong; a step that
        // really couldn't be held, and an older record with no outcome, keep the general line.
        JsonNode refused = l.get("holdRefused");
        assertThat(refused).hasSize(RunTexts.HOLD_REFUSED.size());
        Set<String> outcomes = new HashSet<>();
        for (HoldOutcome.Result r : HoldOutcome.Result.values()) {
            outcomes.add(r.name());
        }
        refused.fieldNames().forEachRemaining(outcome -> {
            assertThat(outcomes).as("a hold outcome").contains(outcome);
            assertThat(refused.get(outcome).asText()).as(outcome)
                    .isEqualTo(RunTexts.hold(new RunSteps.Hold("refused", -33003, null, outcome, "ADD")))
                    .isNotEqualTo(hold.get("refused").asText());
        });
        for (String couldntBeHeld : List.of("CAP_REACHED", "HOLD_LIMIT", "TOO_LARGE", "NO_TASK", "NOT_HOLDABLE",
                "NOT_HELD", "ADD_LIMIT", "DENY_FACT")) {
            assertThat(refused.has(couldntBeHeld)).as(couldntBeHeld).isFalse();
            assertThat(RunTexts.hold(new RunSteps.Hold("refused", -33021, null, couldntBeHeld, "CALL")))
                    .as(couldntBeHeld).isEqualTo(hold.get("refused").asText());
        }
        assertThat(refused.get("ADD_DECLINED").asText() + l.get("holdReference").asText() + "7d2c4e19)")
                .isEqualTo(RunTexts.hold(new RunSteps.Hold("refused", -33003, "7d2c4e19", "ADD_DECLINED", "ADD")));
    }

    // ── The read-out's copy, when the demo agents are checked out beside the gateway (tag sibling-repos: left out of
    //    CI, which can't fetch the private agents repo) ──────────────────────────────────────────────────────────

    @Nested
    @Tag("sibling-repos")
    @DisplayName("the read-out's copy (local only)")
    class ReadoutCopy {

        @Test
        @DisplayName("is byte-identical to the gateway's")
        void identical() throws IOException {
            Path copy = Path.of("..", "a2a-sample-agents", "demo_tools", "fixtures", "run-steps-v1.json");
            assumeTrue(Files.isRegularFile(copy), "a2a-sample-agents isn't checked out beside the gateway");
            assertThat(Files.readAllBytes(copy)).isEqualTo(fixtureBytes());
        }
    }
}
