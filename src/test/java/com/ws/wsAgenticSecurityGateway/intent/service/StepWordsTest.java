package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.model.HoldOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskStep;
import com.ws.wsAgenticSecurityGateway.intent.model.WordsOutcome;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/** The person's step words (intent-authZ MVP, piece 13): every outcome, in plain words, never an internal name. */
class StepWordsTest {

    private static final UUID HOLD = UUID.randomUUID();

    private static Map<String, Object> valid(String reason) {
        Map<String, Object> f = new HashMap<>();
        f.put(IntentFacts.ON, true);
        f.put(IntentFacts.TASK_VALID, true);
        f.put(IntentFacts.TASK_STATUS, "VALID");
        f.put(IntentFacts.REASON, reason);
        return f;
    }

    private static Map<String, Object> invalid(String status) {
        Map<String, Object> f = new HashMap<>();
        f.put(IntentFacts.ON, true);
        f.put(IntentFacts.TASK_VALID, false);
        f.put(IntentFacts.TASK_STATUS, status);
        return f;
    }

    private static StepWords.Outcome deny(String decidedBy, Map<String, Object> facts) {
        return StepWords.of(false, false, false, "DENY", decidedBy, null, CapabilityType.TOOL, facts);
    }

    private static StepWords.Outcome held(HoldOutcome.Result result, CapabilityType type) {
        return StepWords.of(false, false, false, "REQUIRE_APPROVAL", IntentRules.CHANGE_IN_RESEARCH,
                new HoldOutcome(result, HOLD, result == HoldOutcome.Result.HELD, "detail"), type,
                valid("your request was research-only"));
    }

    @Test
    @DisplayName("M1: another agent's error answer reads 'reported a problem', not 'no clear answer'")
    void peerErrorReadsReportedProblem() {
        assertThat(StepWords.of(true, false, true, "ALLOW", "p", null, CapabilityType.SKILL, valid("on task")))
                .isEqualTo(new StepWords.Outcome(TaskStep.Status.FAILED, StepWords.REPORTED_PROBLEM, null));
    }

    @Test
    @DisplayName("M1: the step that stopped its request says so, whatever rule refused it; other steps don't")
    void suffixFollowsTheStopNotTheRule() {
        Hop offTask = refusedStep(IntentRules.OFF_TASK, "the assistant tried to look up F; your request named TSLA");
        offTask.markStoppedTheRequest(true);
        assertThat(StepWords.step(offTask, offTask.intentFacts()).reason())
                .isEqualTo("the assistant tried to look up F; your request named TSLA; your request was stopped");

        Hop admin = refusedStep("fin-block-sells", "on task");
        admin.markStoppedTheRequest(true);
        assertThat(StepWords.step(admin, admin.intentFacts()).reason())
                .isEqualTo(StepWords.OTHER_RULE + "; your request was stopped");

        Hop loopNotStopping = refusedStep(IntentRules.LOOP, "the same call was already tried 5 times");
        assertThat(StepWords.step(loopNotStopping, loopNotStopping.intentFacts()).reason())
                .as("a loop whose request another step already stopped").isEqualTo(
                        "the same call was already tried 5 times");
    }

    private static Hop refusedStep(String by, String reason) {
        Hop h = new Hop(CapabilityType.TOOL, "alphavantage_GLOBAL_QUOTE", Map.of(), null, null);
        h.resolve("alphavantage", "GLOBAL_QUOTE");
        h.notePolicyDecision("DENY", by);
        h.setIntentFacts(valid(reason), Instant.parse("2026-12-13T10:00:00Z"));
        return h;
    }

    @Test
    @DisplayName("sent: done; sent but the other side reported a failure; sent with no clear answer")
    void sent() {
        assertThat(StepWords.of(true, true, false, "ALLOW", "p", null, CapabilityType.TOOL, valid("on task")))
                .isEqualTo(new StepWords.Outcome(TaskStep.Status.DONE, null, null));
        assertThat(StepWords.of(true, true, true, "ALLOW", "p", null, CapabilityType.SKILL, valid("on task")))
                .isEqualTo(new StepWords.Outcome(TaskStep.Status.FAILED, StepWords.REPORTED_PROBLEM, null));
        assertThat(StepWords.of(true, false, false, "ALLOW", "p", null, CapabilityType.TOOL, valid("on task")))
                .isEqualTo(new StepWords.Outcome(TaskStep.Status.FAILED, StepWords.NO_CLEAR_ANSWER, null));
    }

    @Test
    @DisplayName("blocked by an intent rule on a valid task: the facts' own plain reason (whether the step stopped "
            + "the request is the step's, not the rule's: see suffixFollowsTheStopNotTheRule)")
    void blockedByIntentRule() {
        assertThat(deny(IntentRules.OFF_TASK, valid("the assistant tried to look up F; your request named TSLA")))
                .isEqualTo(new StepWords.Outcome(TaskStep.Status.BLOCKED,
                        "the assistant tried to look up F; your request named TSLA", null));
        Map<String, Object> loop = valid("the same call was already tried 5 times");
        loop.put(IntentFacts.LOOP, true);
        assertThat(deny(IntentRules.LOOP, loop).reason()).isEqualTo("the same call was already tried 5 times");
        assertThat(deny(IntentRules.OFF_TASK, valid("on task")).reason()).isEqualTo(StepWords.OUTSIDE);
        assertThat(deny(IntentRules.OFF_TASK, valid(null)).reason()).isEqualTo(StepWords.OUTSIDE);
        Map<String, Object> wrongPlace = valid("x");
        wrongPlace.put(IntentFacts.WORDS_WRONG_PLACE, true);
        assertThat(deny(IntentRules.WORDS_WRONG_PLACE, wrongPlace).reason()).isEqualTo(StepWords.WRONG_PLACE);
    }

    @Test
    @DisplayName("no valid task: stopped, revoked, ended, or none of the person's requests")
    void noValidTask() {
        assertThat(deny(IntentRules.NO_VALID_TASK, invalid("STOPPED")).reason()).isEqualTo(StepWords.STOPPED);
        assertThat(deny(IntentRules.NO_VALID_TASK, invalid("REVOKED")).reason()).isEqualTo(StepWords.STOPPED);
        assertThat(deny(IntentRules.NO_VALID_TASK, invalid("EXPIRED")).reason()).isEqualTo(StepWords.ENDED);
        assertThat(deny(IntentRules.NO_VALID_TASK, invalid("NONE")).reason()).isEqualTo(StepWords.NO_REQUEST);
    }

    @Test
    @DisplayName("any other rule: one plain sentence; no rule or default deny; a check that didn't finish")
    void otherRules() {
        assertThat(deny("fin-block-sells", valid("on task")))
                .isEqualTo(new StepWords.Outcome(TaskStep.Status.BLOCKED, StepWords.OTHER_RULE, null));
        assertThat(deny(IntentRules.OFF_TASK + ",fin-block-sells", valid("x")).reason())
                .as("an intent id next to another rule's id").isEqualTo(StepWords.OTHER_RULE);
        assertThat(deny("DEFAULT_DENY", valid("x")).reason()).isEqualTo(StepWords.NO_RULE);
        assertThat(deny("NO_POLICIES", valid("x")).reason()).isEqualTo(StepWords.NO_RULE);
        assertThat(deny(null, valid("x")).reason()).isEqualTo(StepWords.NO_RULE);
        assertThat(deny("EVAL_ERROR", valid("x")))
                .isEqualTo(new StepWords.Outcome(TaskStep.Status.NOT_RUN, StepWords.CHECK_FAILED, null));
        assertThat(StepWords.of(false, false, false, null, null, null, CapabilityType.TOOL, valid("x")))
                .isEqualTo(new StepWords.Outcome(TaskStep.Status.NOT_RUN, StepWords.CHECK_FAILED, null));
        assertThat(StepWords.of(false, false, false, "ALLOW", "p", null, CapabilityType.TOOL, valid("x")))
                .isEqualTo(new StepWords.Outcome(TaskStep.Status.NOT_RUN, StepWords.NOT_SENT, null));
        assertThat(StepWords.of(false, false, false, "REQUIRE_APPROVAL", "x", null, CapabilityType.TOOL, valid("x")))
                .isEqualTo(new StepWords.Outcome(TaskStep.Status.NOT_RUN, StepWords.NOT_HELD, null));
    }

    @Test
    @DisplayName("holds: waiting with the approval; a 'continue?' waits only for a tool step (it carries the call)")
    void holds() {
        assertThat(held(HoldOutcome.Result.HELD, CapabilityType.TOOL))
                .isEqualTo(new StepWords.Outcome(TaskStep.Status.WAITING, null, HOLD));
        assertThat(held(HoldOutcome.Result.SAME, CapabilityType.TOOL).status()).isEqualTo(TaskStep.Status.WAITING);
        assertThat(held(HoldOutcome.Result.BUDGET_ASKED, CapabilityType.TOOL))
                .isEqualTo(new StepWords.Outcome(TaskStep.Status.WAITING, null, HOLD));
        assertThat(held(HoldOutcome.Result.BUDGET_ASKED, CapabilityType.SKILL))
                .isEqualTo(new StepWords.Outcome(TaskStep.Status.NOT_RUN, StepWords.MORE_LOOKUPS_ASKED, HOLD));
        assertThat(held(HoldOutcome.Result.BUDGET_WAITING, CapabilityType.TOOL))
                .isEqualTo(new StepWords.Outcome(TaskStep.Status.NOT_RUN, StepWords.MORE_LOOKUPS_WAITING, HOLD));
        assertThat(held(HoldOutcome.Result.DECLINED, CapabilityType.TOOL).reason())
                .isEqualTo(StepWords.DECLINED_EARLIER);
        assertThat(held(HoldOutcome.Result.NOT_HOLDABLE, CapabilityType.SKILL))
                .isEqualTo(new StepWords.Outcome(TaskStep.Status.NOT_RUN, StepWords.NOT_HOLDABLE, null));
        assertThat(StepWords.of(false, false, false, "ALLOW", "p", HoldOutcome.notChecked(), CapabilityType.TOOL,
                valid("x"))).isEqualTo(new StepWords.Outcome(TaskStep.Status.NOT_RUN, StepWords.NOT_CHECKED, null));
        assertThat(StepWords.of(false, false, false, "REQUIRE_APPROVAL", "x", HoldOutcome.notHeld(),
                CapabilityType.TOOL, valid("x")).reason()).isEqualTo(StepWords.NOT_HELD);
        assertThat(StepWords.of(false, false, false, "DENY", "fin-x", HoldOutcome.off(), CapabilityType.TOOL,
                valid("x")).reason()).as("intent off for holds: the decision speaks").isEqualTo(StepWords.OTHER_RULE);
    }

    @Test
    @DisplayName("no outcome's words name a rule, a policy reason, a fact or the engine")
    void plainWordsOnly() {
        List<String> all = new ArrayList<>();
        for (HoldOutcome.Result r : HoldOutcome.Result.values()) {
            for (CapabilityType t : CapabilityType.values()) {
                all.add(String.valueOf(held(r, t).reason()));
            }
        }
        for (String id : IntentRules.ids()) {
            all.add(deny(id, valid("on task")).reason());
            all.add(deny(id, invalid("NONE")).reason());
        }
        all.add(deny("DEFAULT_DENY", valid("x")).reason());
        all.add(deny("fin-x", valid("x")).reason());
        assertThat(all).allSatisfy(w -> assertThat(w)
                .doesNotContain("intent-").doesNotContain("Denied by policy").doesNotContain("Approval required")
                .doesNotContain("PDP").doesNotContain("intentReason").doesNotContain("DEFAULT_DENY"));
    }

    @Test
    @DisplayName("the row for a step: kind, plain names only, the console's own step, approved runs never filed")
    void rowFromHop() {
        Hop hop = new Hop(CapabilityType.SKILL, "advisor.analyze", Map.of(), null, null);
        hop.resolve("advisor", "analyze"); // as the A2A registry resolves it: agent, and the skill's own id
        hop.setWordsOutcome(new WordsOutcome(WordsOutcome.Outcome.CREATED, null, UUID.randomUUID()));
        hop.notePolicyDecision("ALLOW", "fin-console-to-advisor");
        hop.markDispatched();
        hop.markResultOk(true);
        Instant at = Instant.parse("2026-11-30T10:00:00Z");
        hop.setIntentFacts(valid("on task"), at);
        TaskStep step = StepWords.step(hop, hop.intentFacts());
        assertThat(step).isEqualTo(TaskStep.of(at, "agent", "advisor", "analyze", true,
                TaskStep.Status.DONE, null, null));

        Hop odd = new Hop(CapabilityType.TOOL, "x", Map.of(), null, null);
        odd.resolve("serv er", "<b>tool</b>");
        odd.notePolicyDecision("DENY", "fin-x");
        TaskStep oddStep = StepWords.step(odd, valid("x"));
        assertThat(oddStep.service()).as("not a plain name").isNull();
        assertThat(oddStep.action()).isNull();
        assertThat(oddStep.fromYou()).isFalse();

        Hop resource = new Hop(CapabilityType.RESOURCE, "file:///etc/x", null, "file:///etc/x", null);
        resource.resolve("files", "file:///etc/x");
        resource.notePolicyDecision("DENY", "fin-x");
        assertThat(StepWords.step(resource, valid("x")).action()).as("a resource address is never shown").isNull();
        assertThat(StepWords.step(resource, valid("x")).kind()).isEqualTo("resource");

        Hop approved = new Hop(CapabilityType.TOOL, "x", Map.of(), null, null);
        approved.markApprovedRun();
        assertThat(StepWords.step(approved, valid("x"))).isNull();
        assertThat(StepWords.step(hop, null)).isNull();
    }

    @Test
    @DisplayName("M0b: a step of a request that ran a step with checks off says so, and asks to send it again")
    void ranWithChecksOff() {
        Map<String, Object> f = invalid("NONE");
        f.put(IntentFacts.REASON, IntentFacts.Values.OFF_STEP_REASON);
        assertThat(deny(IntentRules.NO_VALID_TASK, f).reason()).isEqualTo(StepWords.RAN_WITH_CHECKS_OFF);
        Map<String, Object> stopped = invalid("STOPPED");
        stopped.put(IntentFacts.REASON, IntentFacts.Values.OFF_STEP_REASON);
        assertThat(deny(IntentRules.NO_VALID_TASK, stopped).reason()).isEqualTo(StepWords.RAN_WITH_CHECKS_OFF);
        assertThat(deny(IntentRules.NO_VALID_TASK, invalid("STOPPED")).reason()).isEqualTo(StepWords.STOPPED);
    }
}
