package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.capture.PlanReader.Problem;
import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.PlanAnswer;
import com.ws.wsAgenticSecurityGateway.intent.model.PlanState;
import com.ws.wsAgenticSecurityGateway.intent.model.PlanState.At;
import com.ws.wsAgenticSecurityGateway.intent.model.RequestPlan;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/** Build order step 114: the words and shapes a request's plan is shown in, on its card and wherever it stands. */
class PlanCardTest {

    private static final Instant NOW = Instant.parse("2026-12-27T10:00:00Z");

    /** A plan with one step that only looks something up. */
    static RequestPlan lookUpOnly() {
        return new RequestPlan(null, null, List.of(new RequestPlan.Step(RequestPlan.READ, "records", "Look it up", false,
                List.of(new RequestPlan.Field("target", "record", true, 10, "Records", null, List.of(), List.of())))));
    }

    private static PlanState at(At at, PlanAnswer answer, boolean going) {
        return new PlanState(at, UUID.randomUUID(), NOW.plusSeconds(600), answer, going);
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> steps(Map<String, Object> m) {
        return (List<Map<String, Object>>) m.get("steps");
    }

    @Test
    @DisplayName("a box to pick from lists its choices as people read them; one to type in lists none; what the message "
            + "already says is in the box")
    void boxes() {
        RequestPlan.Field way = new RequestPlan.Field("direction", null, true, 1, "How", null,
                List.of("WRITE_OFF", "CREDIT"), List.of("CREDIT"));
        assertThat(PlanCard.options(way, DoorKinds.NONE)).containsExactly(Map.entry("WRITE_OFF", "Write off"),
                Map.entry("CREDIT", "Credit"));
        RequestPlan.Field who = new RequestPlan.Field("audience", "reply-audience", true, 1, "Who", null, List.of(),
                List.of());
        assertThat(PlanCard.options(who, TestKinds.support())).containsKeys("REQUESTER", "CCS")
                .doesNotContainValue("REQUESTER");
        assertThat(PlanCard.options(who, null)).isEmpty();
        assertThat(PlanCard.options(lookUpOnly().steps().get(0).fields().get(0), TestKinds.support())).isEmpty();
        Map<String, Object> card = PlanCard.toFill(new RequestPlan(null, null, List.of(new RequestPlan.Step(
                RequestPlan.CHANGE, "fix", "Fix it", false, List.of(way)))), DoorKinds.NONE);
        assertThat(card).containsEntry("title", null);
        assertThat(steps(card)).singleElement().satisfies(s -> assertThat(s.get("fields").toString())
                .contains("value=CREDIT").contains("label=Write off"));
    }

    @Test
    @DisplayName("one problem about the whole plan is said as it is; anything about a box is told at the box, and the "
            + "line above repeats nothing they typed")
    void problems() {
        assertThat(PlanCard.problem(List.of(new Problem(null, null, "Fill in at least one step."))))
                .isEqualTo("Fill in at least one step.");
        List<Problem> two = List.of(new Problem(0, 1, "“secret words” can't be read"), new Problem(1, null, "x"));
        assertThat(PlanCard.problem(two)).isEqualTo(PlanCard.LOOK_AGAIN);
        assertThat(PlanCard.problem(two.subList(0, 1))).isEqualTo(PlanCard.LOOK_AGAIN).doesNotContain("secret");
        assertThat(PlanCard.problems(two)).extracting(m -> m.get("step") + "/" + m.get("field"))
                .containsExactly("0/1", "1/null");
    }

    @Test
    @DisplayName("where a plan stands, for the person's box and for an admin's report: nothing until a step asked for it, "
            + "and what they filled in only in their own box")
    void stands() {
        RequestPlan plan = PlanHoldTest.PLAN;
        for (PlanState none : java.util.Arrays.asList(PlanState.NONE, PlanState.NOT_ASKED, null)) {
            assertThat(PlanCard.view(plan, none, TestKinds.support())).isNull();
            assertThat(PlanCard.report(plan, none)).isNull();
        }
        assertThat(PlanCard.view(null, at(At.WAITING, null, false), TestKinds.support())).isNull();
        Map<At, String> words = Map.of(At.WAITING, "waiting", At.DECLINED, "declined", At.CHANGED, "changed", At.ENDED,
                "ended");
        words.forEach((state, word) -> {
            assertThat(PlanCard.view(plan, at(state, null, false), TestKinds.support())).containsEntry("at", word)
                    .containsEntry("steps", null);
            Map<String, Object> report = PlanCard.report(plan, at(state, null, false));
            assertThat(report).containsEntry("at", word).containsEntry("confirmedAt", null);
            assertThat(steps(report)).extracting(s -> s.get("kept")).containsOnlyNulls();
        });
        PlanState sure = at(At.CONFIRMED, PlanHoldTest.ANSWER, false);
        assertThat(PlanCard.view(plan, sure, TestKinds.support()).toString()).contains("PAY-90314");
        Map<String, Object> report = PlanCard.report(plan, sure);
        assertThat(report).containsEntry("confirmedAt", Instant.ofEpochSecond(PlanHoldTest.ANSWER.at()).toString());
        assertThat(steps(report)).extracting(s -> s.get("kept")).containsExactly(true, true, false);
        assertThat(report.toString()).doesNotContain("PAY-90314").doesNotContain("ORD-55121").doesNotContain("42.50");
        assertThat(PlanCard.counts(PlanHoldTest.ANSWER)).containsExactly(Map.entry("stepsKept", 2L),
                Map.entry("stepsLeftOut", 1L), Map.entry("valuesFilledIn", 3L));
    }
}
