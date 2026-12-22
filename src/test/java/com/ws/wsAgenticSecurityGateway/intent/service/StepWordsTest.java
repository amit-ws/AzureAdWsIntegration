package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.model.HoldOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskStep;
import com.ws.wsAgenticSecurityGateway.intent.model.WordsOutcome;
import com.ws.wsAgenticSecurityGateway.intent.wording.FinanceWording;
import com.ws.wsAgenticSecurityGateway.intent.wording.Reason;
import com.ws.wsAgenticSecurityGateway.intent.wording.ReasonCode;
import com.ws.wsAgenticSecurityGateway.intent.wording.Wording;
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

    /** A valid task's facts; "on task" carries its code, any other reason none (pass one with the other form). */
    private static Map<String, Object> valid(String reason) {
        return valid(reason, "on task".equals(reason) ? ReasonCode.ON_TASK : null);
    }

    private static Map<String, Object> valid(String reason, ReasonCode code) {
        Map<String, Object> f = new HashMap<>();
        f.put(IntentFacts.ON, true);
        f.put(IntentFacts.TASK_VALID, true);
        f.put(IntentFacts.TASK_STATUS, "VALID");
        f.put(IntentFacts.REASON, reason);
        if (code != null) {
            f.put(IntentFacts.REASON_CODE, code.name());
        }
        return f;
    }

    private static StepWords.Outcome outcome(TaskStep.Status status, ReasonCode code, String text, UUID hold) {
        return new StepWords.Outcome(status, new Reason(code, text), hold);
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
        return StepWords.of(false, false, false, "REQUIRE_APPROVAL", IntentRules.CHANGE_IN_READ_ONLY,
                new HoldOutcome(result, HOLD, result == HoldOutcome.Result.HELD, "detail"), type,
                valid("your request was research-only", ReasonCode.READ_ONLY_REQUEST));
    }

    @Test
    @DisplayName("M1: another agent's error answer reads 'reported a problem', not 'no clear answer'")
    void peerErrorReadsReportedProblem() {
        assertThat(StepWords.of(true, false, true, "ALLOW", "p", null, CapabilityType.SKILL, valid("on task")))
                .isEqualTo(outcome(TaskStep.Status.FAILED, ReasonCode.REPORTED_PROBLEM, StepWords.REPORTED_PROBLEM, null));
    }

    @Test
    @DisplayName("M1: the step that stopped its request says so, whatever rule refused it; other steps don't")
    void suffixFollowsTheStopNotTheRule() {
        Hop offTask = refusedStep(IntentRules.OFF_TASK, "the assistant tried to look up F; your request named TSLA",
                ReasonCode.LOOKUP_NOT_NAMED);
        offTask.markStoppedTheRequest(true);
        TaskStep stopped = StepWords.step(offTask, offTask.intentFacts());
        assertThat(stopped.reason())
                .isEqualTo("the assistant tried to look up F; your request named TSLA; your request was stopped");
        assertThat(stopped.reasonCode()).as("the suffix keeps the reason's code").isEqualTo("LOOKUP_NOT_NAMED");

        Hop admin = refusedStep("fin-block-sells", "on task", ReasonCode.ON_TASK);
        admin.markStoppedTheRequest(true);
        assertThat(StepWords.step(admin, admin.intentFacts()).reason())
                .isEqualTo(StepWords.OTHER_RULE + "; your request was stopped");
        assertThat(StepWords.step(admin, admin.intentFacts()).reasonCode()).isEqualTo("RULE_BLOCKED");

        Hop loopNotStopping = refusedStep(IntentRules.LOOP, "the same call was already tried 5 times",
                ReasonCode.SAME_CALL_REPEATED);
        assertThat(StepWords.step(loopNotStopping, loopNotStopping.intentFacts()).reason())
                .as("a loop whose request another step already stopped").isEqualTo(
                        "the same call was already tried 5 times");
    }

    private static Hop refusedStep(String by, String reason, ReasonCode code) {
        Hop h = new Hop(CapabilityType.TOOL, "alphavantage_GLOBAL_QUOTE", Map.of(), null, null);
        h.resolve("alphavantage", "GLOBAL_QUOTE");
        h.notePolicyDecision("DENY", by);
        h.setIntentFacts(valid(reason, code), Instant.parse("2026-12-13T10:00:00Z"));
        return h;
    }

    @Test
    @DisplayName("sent: done; sent but the other side reported a failure; sent with no clear answer")
    void sent() {
        assertThat(StepWords.of(true, true, false, "ALLOW", "p", null, CapabilityType.TOOL, valid("on task")))
                .isEqualTo(new StepWords.Outcome(TaskStep.Status.DONE, null, null));
        assertThat(StepWords.of(true, true, true, "ALLOW", "p", null, CapabilityType.SKILL, valid("on task")))
                .isEqualTo(outcome(TaskStep.Status.FAILED, ReasonCode.REPORTED_PROBLEM, StepWords.REPORTED_PROBLEM, null));
        assertThat(StepWords.of(true, false, false, "ALLOW", "p", null, CapabilityType.TOOL, valid("on task")))
                .isEqualTo(outcome(TaskStep.Status.FAILED, ReasonCode.NO_CLEAR_ANSWER, StepWords.NO_CLEAR_ANSWER, null));
    }

    @Test
    @DisplayName("blocked by an intent rule on a valid task: the facts' own plain reason (whether the step stopped "
            + "the request is the step's, not the rule's: see suffixFollowsTheStopNotTheRule)")
    void blockedByIntentRule() {
        assertThat(deny(IntentRules.OFF_TASK, valid("the assistant tried to look up F; your request named TSLA",
                ReasonCode.LOOKUP_NOT_NAMED)))
                .isEqualTo(outcome(TaskStep.Status.BLOCKED, ReasonCode.LOOKUP_NOT_NAMED,
                        "the assistant tried to look up F; your request named TSLA", null));
        Map<String, Object> loop = valid("the same call was already tried 5 times", ReasonCode.SAME_CALL_REPEATED);
        loop.put(IntentFacts.LOOP, true);
        assertThat(deny(IntentRules.LOOP, loop).text()).isEqualTo("the same call was already tried 5 times");
        assertThat(deny(IntentRules.OFF_TASK, valid("on task")).reason())
                .isEqualTo(new Reason(ReasonCode.OUTSIDE_REQUEST, StepWords.OUTSIDE));
        assertThat(deny(IntentRules.OFF_TASK, valid(null)).text()).isEqualTo(StepWords.OUTSIDE);
        Map<String, Object> wrongPlace = valid("x");
        wrongPlace.put(IntentFacts.WORDS_WRONG_PLACE, true);
        assertThat(deny(IntentRules.WORDS_WRONG_PLACE, wrongPlace).reason())
                .isEqualTo(new Reason(ReasonCode.WORDS_PASSED_ON, StepWords.WRONG_PLACE));
    }

    @Test
    @DisplayName("step 52: the reason's code decides, never its words: words with no code, or the on-task code, read "
            + "as outside the request")
    void theCodeDecides() {
        assertThat(deny(IntentRules.OFF_TASK, valid("the assistant tried to look up F; your request named TSLA"))
                .reason()).as("words with no code (an older record)")
                .isEqualTo(new Reason(ReasonCode.OUTSIDE_REQUEST, StepWords.OUTSIDE));
        assertThat(deny(IntentRules.OFF_TASK, valid("anything at all", ReasonCode.ON_TASK)).reason())
                .isEqualTo(new Reason(ReasonCode.OUTSIDE_REQUEST, StepWords.OUTSIDE));
        assertThat(deny(IntentRules.OFF_TASK, valid("worded by a pack", ReasonCode.CHANGE_NOT_NAMED)).reason())
                .as("a pack's words with their code").isEqualTo(new Reason(ReasonCode.CHANGE_NOT_NAMED,
                        "worded by a pack"));
        Map<String, Object> unknown = valid("x");
        unknown.put(IntentFacts.REASON_CODE, "NOT_A_CODE");
        assertThat(deny(IntentRules.OFF_TASK, unknown).code()).isEqualTo(ReasonCode.OUTSIDE_REQUEST);
    }

    @Test
    @DisplayName("no valid task: stopped, revoked, ended, or none of the person's requests")
    void noValidTask() {
        assertThat(deny(IntentRules.NO_VALID_TASK, invalid("STOPPED")).reason())
                .isEqualTo(new Reason(ReasonCode.REQUEST_HAD_STOPPED, StepWords.STOPPED));
        assertThat(deny(IntentRules.NO_VALID_TASK, invalid("REVOKED")).text()).isEqualTo(StepWords.STOPPED);
        assertThat(deny(IntentRules.NO_VALID_TASK, invalid("EXPIRED")).reason())
                .isEqualTo(new Reason(ReasonCode.REQUEST_HAD_ENDED, StepWords.ENDED));
        assertThat(deny(IntentRules.NO_VALID_TASK, invalid("NONE")).reason())
                .isEqualTo(new Reason(ReasonCode.NO_CURRENT_REQUEST, StepWords.NO_REQUEST));
        // Build order step 73: the agent had been handed a newer request of the person's.
        assertThat(deny(IntentRules.NO_VALID_TASK, invalid("AGENT_MOVED_ON")).reason()).isEqualTo(new Reason(
                ReasonCode.ASSISTANT_MOVED_ON, "the assistant had moved on to another of your requests"));
    }

    @Test
    @DisplayName("any other rule: one plain sentence; no rule or default deny; a check that didn't finish")
    void otherRules() {
        assertThat(deny("fin-block-sells", valid("on task")))
                .isEqualTo(outcome(TaskStep.Status.BLOCKED, ReasonCode.RULE_BLOCKED, StepWords.OTHER_RULE, null));
        assertThat(deny(IntentRules.OFF_TASK + ",fin-block-sells", valid("x")).text())
                .as("an intent id next to another rule's id").isEqualTo(StepWords.OTHER_RULE);
        assertThat(deny("DEFAULT_DENY", valid("x")).reason())
                .isEqualTo(new Reason(ReasonCode.NO_RULE_ALLOWS, StepWords.NO_RULE));
        assertThat(deny("NO_POLICIES", valid("x")).text()).isEqualTo(StepWords.NO_RULE);
        assertThat(deny(null, valid("x")).text()).isEqualTo(StepWords.NO_RULE);
        assertThat(deny("EVAL_ERROR", valid("x")))
                .isEqualTo(outcome(TaskStep.Status.NOT_RUN, ReasonCode.CHECK_FAILED, StepWords.CHECK_FAILED, null));
        assertThat(StepWords.of(false, false, false, null, null, null, CapabilityType.TOOL, valid("x")))
                .isEqualTo(outcome(TaskStep.Status.NOT_RUN, ReasonCode.CHECK_FAILED, StepWords.CHECK_FAILED, null));
        assertThat(StepWords.of(false, false, false, "ALLOW", "p", null, CapabilityType.TOOL, valid("x")))
                .isEqualTo(outcome(TaskStep.Status.NOT_RUN, ReasonCode.NOT_SENT, StepWords.NOT_SENT, null));
        assertThat(StepWords.of(false, false, false, "REQUIRE_APPROVAL", "x", null, CapabilityType.TOOL, valid("x")))
                .isEqualTo(outcome(TaskStep.Status.NOT_RUN, ReasonCode.NOT_HELD, StepWords.NOT_HELD, null));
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
                .as("the gateway's neutral words").isEqualTo(outcome(TaskStep.Status.NOT_RUN,
                        ReasonCode.MORE_CALLS_ASKED, "this request needed your OK for more steps", HOLD));
        assertThat(held(HoldOutcome.Result.BUDGET_WAITING, CapabilityType.TOOL))
                .isEqualTo(outcome(TaskStep.Status.NOT_RUN, ReasonCode.MORE_CALLS_WAITING,
                        "more steps needed your OK", HOLD));
        assertThat(held(HoldOutcome.Result.DECLINED, CapabilityType.TOOL).text())
                .isEqualTo(StepWords.DECLINED_EARLIER);
        assertThat(held(HoldOutcome.Result.NOT_HOLDABLE, CapabilityType.SKILL))
                .isEqualTo(outcome(TaskStep.Status.NOT_RUN, ReasonCode.NOT_HOLDABLE, StepWords.NOT_HOLDABLE, null));
        // Build order step 88: a prompt or resource nobody reviewed waits like any other step, so none is refused as
        // one that can't wait; were one ever, it gets the plain words, never "for now".
        for (ReasonCode why : new ReasonCode[]{ReasonCode.PROMPT_NOT_REVIEWED, ReasonCode.PROMPT_CHANGED,
                ReasonCode.RESOURCE_NOT_REVIEWED, ReasonCode.RESOURCE_CHANGED}) {
            CapabilityType type = why.name().startsWith("PROMPT") ? CapabilityType.PROMPT : CapabilityType.RESOURCE;
            assertThat(StepWords.of(false, false, false, "REQUIRE_APPROVAL", IntentRules.UNLABELLED,
                    new HoldOutcome(HoldOutcome.Result.NOT_HOLDABLE, null, false, "detail"), type,
                    valid(why.text(), why))).as("%s", why).isEqualTo(outcome(TaskStep.Status.NOT_RUN,
                    ReasonCode.NOT_HOLDABLE, StepWords.NOT_HOLDABLE, null));
        }
        assertThat(held(HoldOutcome.Result.NOT_HOLDABLE, CapabilityType.PROMPT))
                .as("a prompt held for another reason gets the plain words").isEqualTo(outcome(
                        TaskStep.Status.NOT_RUN, ReasonCode.NOT_HOLDABLE, StepWords.NOT_HOLDABLE, null));
        assertThat(StepWords.of(false, false, false, "ALLOW", "p", HoldOutcome.notChecked(), CapabilityType.TOOL,
                valid("x"))).isEqualTo(outcome(TaskStep.Status.NOT_RUN, ReasonCode.ANSWERS_NOT_CHECKED,
                StepWords.NOT_CHECKED, null));
        assertThat(StepWords.of(false, false, false, "REQUIRE_APPROVAL", "x", HoldOutcome.notHeld(),
                CapabilityType.TOOL, valid("x")).text()).isEqualTo(StepWords.NOT_HELD);
        assertThat(StepWords.of(false, false, false, "DENY", "fin-x", HoldOutcome.off(), CapabilityType.TOOL,
                valid("x")).text()).as("intent off for holds: the decision speaks").isEqualTo(StepWords.OTHER_RULE);
    }

    @Test
    @DisplayName("build order step 89: a second change under one approved card, and a step beyond the approved work "
            + "that can't ask, are not run, keep the card's reference, and read the same under the finance pack")
    void approvedRunOutcomes() {
        for (Wording w : List.of(Wording.NEUTRAL, FinanceWording.get())) {
            StepWords.Outcome made = StepWords.held(new HoldOutcome(HoldOutcome.Result.APPROVED_CHANGE_MADE, HOLD,
                    false, "detail"), CapabilityType.TOOL, w);
            assertThat(made).isEqualTo(outcome(TaskStep.Status.NOT_RUN, ReasonCode.APPROVED_CHANGE_MADE,
                    "the change you approved was already made once", HOLD));
            StepWords.Outcome noAsk = StepWords.held(new HoldOutcome(HoldOutcome.Result.APPROVED_RUN_NO_ASK, HOLD,
                    false, "detail"), CapabilityType.SKILL, w);
            assertThat(noAsk).isEqualTo(outcome(TaskStep.Status.NOT_RUN, ReasonCode.APPROVED_RUN_NO_ASK,
                    "it goes beyond the work you approved, which can't ask you again", HOLD));
        }
        assertThat(new HoldOutcome(HoldOutcome.Result.APPROVED_RUN_NO_ASK, HOLD, false, "d").waiting()).isFalse();
    }

    @Test
    @DisplayName("build order step 91: a step that needed approval but uses the assistant's own sign-in is not run, "
            + "with the plain reason and no card")
    void ownCredentialsOutcome() {
        for (Wording w : List.of(Wording.NEUTRAL, FinanceWording.get())) {
            StepWords.Outcome own = StepWords.held(new HoldOutcome(HoldOutcome.Result.OWN_CREDENTIALS, null, false,
                    "detail"), CapabilityType.TOOL, w);
            assertThat(own).isEqualTo(outcome(TaskStep.Status.NOT_RUN, ReasonCode.OWN_CREDENTIALS, "it needed your "
                    + "approval, but it uses the assistant's own sign-in to the service, which an approved step can't "
                    + "use", null));
        }
    }

    @Test
    @DisplayName("step 52: a door with the finance pack reads its hold words exactly as before")
    void financeHoldWords() {
        Wording finance = FinanceWording.get();
        HoldOutcome asked = new HoldOutcome(HoldOutcome.Result.BUDGET_ASKED, HOLD, true, "detail");
        HoldOutcome waiting = new HoldOutcome(HoldOutcome.Result.BUDGET_WAITING, HOLD, true, "detail");
        assertThat(StepWords.held(asked, CapabilityType.SKILL, finance).text())
                .isEqualTo("this request needed your OK for more lookups");
        assertThat(StepWords.held(waiting, CapabilityType.TOOL, finance).text())
                .isEqualTo("more lookups needed your OK");
        assertThat(StepWords.held(waiting, CapabilityType.TOOL, finance).code())
                .isEqualTo(ReasonCode.MORE_CALLS_WAITING);
    }

    @Test
    @DisplayName("step 71: a step answered with the result of the call the person approved is done, says nothing was "
            + "sent again, and keeps its card's reference")
    void served() {
        for (Wording w : List.of(Wording.NEUTRAL, FinanceWording.get())) {
            StepWords.Outcome o = StepWords.held(HoldOutcome.served(HOLD), CapabilityType.TOOL, w);
            assertThat(o.status()).isEqualTo(TaskStep.Status.DONE);
            assertThat(o.text()).isEqualTo("it used the result of the action you approved, so nothing was sent again");
            assertThat(o.code()).isEqualTo(ReasonCode.RESULT_SERVED);
            assertThat(o.holdId()).isEqualTo(HOLD);
        }
        assertThat(HoldOutcome.served(HOLD).waiting()).isFalse();
        assertThat(HoldOutcome.served(HOLD).served()).isTrue();
        assertThat(HoldOutcome.served(HOLD).detail()).isNull();
    }

    @Test
    @DisplayName("no outcome's words name a rule, a policy reason, a fact or the engine")
    void plainWordsOnly() {
        List<String> all = new ArrayList<>();
        for (HoldOutcome.Result r : HoldOutcome.Result.values()) {
            for (CapabilityType t : CapabilityType.values()) {
                all.add(String.valueOf(held(r, t).text()));
            }
        }
        for (String id : IntentRules.ids()) {
            all.add(deny(id, valid("on task")).text());
            all.add(deny(id, invalid("NONE")).text());
        }
        all.add(deny("DEFAULT_DENY", valid("x")).text());
        all.add(deny("fin-x", valid("x")).text());
        assertThat(all).allSatisfy(w -> assertThat(w)
                .doesNotContain("intent-").doesNotContain("Denied by policy").doesNotContain("Approval required")
                .doesNotContain("PDP").doesNotContain("intentReason").doesNotContain("DEFAULT_DENY"));
    }

    @Test
    @DisplayName("build order step 96: a step whose answer On withheld ran, so it reads failed, saying it ran and why "
            + "its answer was withheld; no rule is named, since none stopped it")
    void answerWithheld() {
        Hop hop = new Hop(CapabilityType.TOOL, "broker_check_output", Map.of(), null, null);
        hop.resolve("broker", "check_output");
        hop.notePolicyDecision("ALLOW", "allow-all");
        hop.markDispatched();
        hop.markResultOk(false);
        hop.markAnswerWithheld("it ran, but its answer didn't match the shape the tool declares, so the gateway "
                + "withheld it");
        TaskStep step = StepWords.step(hop, valid("on task"));
        assertThat(step.status()).isEqualTo(TaskStep.Status.FAILED);
        assertThat(step.reason()).isEqualTo(ReasonCode.ANSWER_WITHHELD.text());
        assertThat(step.reason()).startsWith("it ran, but").contains("withheld");
        assertThat(step.reasonCode()).isEqualTo("ANSWER_WITHHELD");
        assertThat(step.ruleKind()).isNull();

        Hop watched = new Hop(CapabilityType.TOOL, "broker_check_output", Map.of(), null, null);
        watched.notePolicyDecision("ALLOW", "allow-all");
        watched.markDispatched();
        watched.markResultOk(true);
        watched.markAnswerWouldBeWithheld();
        assertThat(StepWords.step(watched, valid("on task")).status()).as("Watch only: it went ahead")
                .isEqualTo(TaskStep.Status.DONE);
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
    @DisplayName("step 53: each row says who decided it, the same way the trail and the Audit page say it")
    void whoDecided() {
        assertThat(StepWords.ruleKind(TaskStep.Status.NOT_RUN, "DENY", IntentRules.OFF_TASK))
                .isEqualTo(com.ws.wsAgenticSecurityGateway.intent.model.RuleKind.REQUEST);
        assertThat(StepWords.ruleKind(TaskStep.Status.NOT_RUN, "DENY", "p-finance-7," + IntentRules.OFF_TASK))
                .isEqualTo(com.ws.wsAgenticSecurityGateway.intent.model.RuleKind.ACCESS);
        assertThat(StepWords.ruleKind(TaskStep.Status.NOT_RUN, "DENY", "DEFAULT_DENY"))
                .isEqualTo(com.ws.wsAgenticSecurityGateway.intent.model.RuleKind.NONE);
        assertThat(StepWords.ruleKind(TaskStep.Status.NOT_RUN, "DENY", "EVAL_ERROR"))
                .isEqualTo(com.ws.wsAgenticSecurityGateway.intent.model.RuleKind.CHECK);
        assertThat(StepWords.ruleKind(TaskStep.Status.NOT_RUN, null, null)).as("its check didn't finish")
                .isEqualTo(com.ws.wsAgenticSecurityGateway.intent.model.RuleKind.CHECK);
        assertThat(StepWords.ruleKind(TaskStep.Status.WAITING, "REQUIRE_APPROVAL", IntentRules.ANY_SEND))
                .isEqualTo(com.ws.wsAgenticSecurityGateway.intent.model.RuleKind.REQUEST);
        assertThat(StepWords.ruleKind(TaskStep.Status.WAITING, "REQUIRE_APPROVAL", "p-ask-orders"))
                .isEqualTo(com.ws.wsAgenticSecurityGateway.intent.model.RuleKind.ACCESS);
        assertThat(StepWords.ruleKind(TaskStep.Status.WAITING, "ALLOW", "p-allow")).as("the same action waits")
                .isNull();
        assertThat(StepWords.ruleKind(TaskStep.Status.NOT_RUN, "ALLOW", "p-allow")).as("a hold kept it").isNull();
        assertThat(StepWords.ruleKind(TaskStep.Status.DONE, "ALLOW", "p-allow")).isNull();
        assertThat(StepWords.ruleKind(TaskStep.Status.FAILED, "ALLOW", "p-allow")).isNull();
        assertThat(StepWords.ruleKind(null, "DENY", "p-1")).isNull();

        Hop refused = new Hop(CapabilityType.TOOL, "x", Map.of(), null, null);
        refused.resolve("broker", "place_order");
        refused.notePolicyDecision("DENY", IntentRules.OFF_TASK);
        TaskStep row = StepWords.step(refused, valid("TSLA isn't part of your request",
                ReasonCode.NOT_PART_OF_REQUEST));
        assertThat(row.ruleKind()).isEqualTo(com.ws.wsAgenticSecurityGateway.intent.model.RuleKind.REQUEST);
        assertThat(row.reasonCode()).isEqualTo("NOT_PART_OF_REQUEST");
        // The same step again folds into one row; a step another kind of rule decided doesn't.
        assertThat(row.mergeKey()).isEqualTo(StepWords.step(refused, valid("TSLA isn't part of your request",
                ReasonCode.NOT_PART_OF_REQUEST)).mergeKey());
        TaskStep byAccess = TaskStep.of(row.at(), row.kind(), row.service(), row.action(), row.fromYou(),
                row.status(), row.reason(), row.reasonCode(), com.ws.wsAgenticSecurityGateway.intent.model.RuleKind
                        .ACCESS, row.holdId());
        assertThat(byAccess.mergeKey()).isNotEqualTo(row.mergeKey());
        assertThat(row.again(row.at().plusSeconds(1)).ruleKind()).isEqualTo(row.ruleKind());
    }

    @Test
    @DisplayName("M0b: a step of a request that ran a step with checks off says so, and asks to send it again")
    void ranWithChecksOff() {
        Map<String, Object> f = invalid("NONE");
        f.put(IntentFacts.REASON, IntentFacts.Values.OFF_STEP_REASON);
        f.put(IntentFacts.REASON_CODE, ReasonCode.RAN_WITH_CHECKS_OFF.name());
        assertThat(deny(IntentRules.NO_VALID_TASK, f).reason())
                .isEqualTo(new Reason(ReasonCode.REQUEST_RAN_UNCHECKED, StepWords.RAN_WITH_CHECKS_OFF));
        Map<String, Object> stopped = invalid("STOPPED");
        stopped.put(IntentFacts.REASON, IntentFacts.Values.OFF_STEP_REASON);
        stopped.put(IntentFacts.REASON_CODE, ReasonCode.RAN_WITH_CHECKS_OFF.name());
        assertThat(deny(IntentRules.NO_VALID_TASK, stopped).text()).isEqualTo(StepWords.RAN_WITH_CHECKS_OFF);
        assertThat(deny(IntentRules.NO_VALID_TASK, invalid("STOPPED")).text()).isEqualTo(StepWords.STOPPED);
        Map<String, Object> wordsOnly = invalid("NONE");
        wordsOnly.put(IntentFacts.REASON, IntentFacts.Values.OFF_STEP_REASON);
        assertThat(deny(IntentRules.NO_VALID_TASK, wordsOnly).text()).as("the words alone don't decide")
                .isEqualTo(StepWords.NO_REQUEST);
    }
}
