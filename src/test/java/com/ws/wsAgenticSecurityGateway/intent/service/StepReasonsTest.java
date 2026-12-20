package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.model.HoldOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.RuleKind;
import com.ws.wsAgenticSecurityGateway.intent.wording.FinanceWording;
import com.ws.wsAgenticSecurityGateway.intent.wording.Reason;
import com.ws.wsAgenticSecurityGateway.intent.wording.ReasonCode;
import com.ws.wsAgenticSecurityGateway.intent.wording.Wording;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * What every screen says about a decided step (build order step 53): the one place the trail, the Audit page and the
 * step list get a step's reason and who decided it, so the same step reads the same everywhere.
 */
class StepReasonsTest {

    private static final Wording NEUTRAL = Wording.NEUTRAL;
    private static final Wording FINANCE = FinanceWording.get();
    private static final String RESEARCH_ONLY = "your request was research-only";

    private static Map<String, Object> facts(ReasonCode code, String reason) {
        Map<String, Object> f = new HashMap<>();
        f.put(IntentFacts.TASK_VALID, true);
        f.put(IntentFacts.TASK_STATUS, "VALID");
        f.put(IntentFacts.REASON_CODE, code.name());
        f.put(IntentFacts.REASON, reason);
        return f;
    }

    private static StepReasons.Said said(String decision, List<String> ids, Map<String, Object> f,
                                         HoldOutcome.Result hold) {
        return StepReasons.of(decision, ids, f, hold, false, CapabilityType.TOOL, NEUTRAL);
    }

    private static Reason neutral(ReasonCode c) {
        return NEUTRAL.reason(c);
    }

    @Test
    @DisplayName("a refusal: no policy, a check that didn't finish, an access rule, or the request's own reason")
    void refusals() {
        assertThat(said("DENY", List.of("DEFAULT_DENY"), null, null))
                .isEqualTo(new StepReasons.Said(neutral(ReasonCode.NO_RULE_ALLOWS), RuleKind.NONE, false));
        assertThat(said("DENY", List.of("EVAL_ERROR"), null, null))
                .isEqualTo(new StepReasons.Said(neutral(ReasonCode.CHECK_FAILED), RuleKind.CHECK, false));
        assertThat(said("DENY", List.of("p-finance-7"), null, null))
                .isEqualTo(new StepReasons.Said(neutral(ReasonCode.RULE_BLOCKED), RuleKind.ACCESS, false));
        assertThat(said("DENY", List.of("intent-off-task"), facts(ReasonCode.NOT_PART_OF_REQUEST, "TSLA isn't in it"), null))
                .isEqualTo(new StepReasons.Said(new Reason(ReasonCode.NOT_PART_OF_REQUEST, "TSLA isn't in it"),
                        RuleKind.REQUEST, false));
        assertThat(said("DENY", null, null, null).kind()).as("nothing known decided").isEqualTo(RuleKind.NONE);
        // A refusal is a refusal whatever a hold made of the step.
        assertThat(said("DENY", List.of("p-finance-7"), null, HoldOutcome.Result.HELD).waiting()).isFalse();
    }

    @Test
    @DisplayName("a refused repeat of the same call stopped its request, as the step list says; not in Watch only")
    void aRepeatStopsTheRequest() {
        Map<String, Object> loop = facts(ReasonCode.SAME_CALL_REPEATED, "the same call was already tried 5 times");
        loop.put(IntentFacts.LOOP, true);
        assertThat(said("DENY", List.of("intent-loop"), loop, null).reason()).isEqualTo(new Reason(
                ReasonCode.SAME_CALL_REPEATED, "the same call was already tried 5 times; your request was stopped"));
        assertThat(said("DENY", List.of("p-finance-7"), loop, null).reason().text())
                .isEqualTo("an access rule blocked it; your request was stopped");
        assertThat(StepReasons.of("DENY", List.of("intent-loop"), loop, null, true, CapabilityType.TOOL, NEUTRAL)
                .reason().text()).as("Watch only never stops a request")
                .isEqualTo("the same call was already tried 5 times");
        Map<String, Object> said = facts(ReasonCode.SAME_CALL_REPEATED, "tried again; your request was stopped");
        said.put(IntentFacts.LOOP, true);
        assertThat(said("DENY", List.of("intent-loop"), said, null).reason().text()).as("said once")
                .isEqualTo("tried again; your request was stopped");
        Map<String, Object> notLoop = facts(ReasonCode.SAME_CALL_REPEATED, "the same call was already tried 5 times");
        notLoop.put(IntentFacts.LOOP, false);
        assertThat(said("DENY", List.of("intent-loop"), notLoop, null).reason().text())
                .isEqualTo("the same call was already tried 5 times");
        assertThat(said("DENY", List.of("EVAL_ERROR"), loop, null).reason()).as("a check that didn't finish")
                .isEqualTo(neutral(ReasonCode.CHECK_FAILED));
    }

    @Test
    @DisplayName("the request's own rules asked: the request's reason while its card waits and before; without one, "
            + "that it needed the person's approval")
    void askedByTheRequest() {
        Map<String, Object> f = facts(ReasonCode.READ_ONLY_REQUEST, RESEARCH_ONLY);
        assertThat(said("REQUIRE_APPROVAL", List.of("intent-change-in-research"), f, HoldOutcome.Result.HELD))
                .isEqualTo(new StepReasons.Said(new Reason(ReasonCode.READ_ONLY_REQUEST, RESEARCH_ONLY),
                        RuleKind.REQUEST, true));
        assertThat(said("REQUIRE_APPROVAL", List.of("intent-change-in-research"), f, null))
                .isEqualTo(new StepReasons.Said(new Reason(ReasonCode.READ_ONLY_REQUEST, RESEARCH_ONLY),
                        RuleKind.REQUEST, false));
        Map<String, Object> onTask = facts(ReasonCode.ON_TASK, "this is part of your request");
        assertThat(said("REQUIRE_APPROVAL", List.of("intent-any-send"), onTask, HoldOutcome.Result.HELD))
                .isEqualTo(new StepReasons.Said(neutral(ReasonCode.APPROVAL_NEEDED), RuleKind.REQUEST, true));
        assertThat(said("REQUIRE_APPROVAL", List.of("intent-any-send"), null, null).reason())
                .isEqualTo(neutral(ReasonCode.APPROVAL_NEEDED));
        Map<String, Object> blank = facts(ReasonCode.READ_ONLY_REQUEST, " ");
        assertThat(said("REQUIRE_APPROVAL", List.of("intent-any-send"), blank, null).reason())
                .as("a blank reason isn't said").isEqualTo(neutral(ReasonCode.APPROVAL_NEEDED));
        assertThat(neutral(ReasonCode.APPROVAL_NEEDED).text()).isEqualTo("it needed your approval");
    }

    @Test
    @DisplayName("an administrator's approval rule asked: it asks while a card waits, else it applies; beside the "
            + "request's own rules, the request's reason leads")
    void askedByAnApprovalRule() {
        assertThat(said("REQUIRE_APPROVAL", List.of("p-ask-orders"), null, HoldOutcome.Result.HELD))
                .isEqualTo(new StepReasons.Said(neutral(ReasonCode.RULE_ASKS), RuleKind.ACCESS, true));
        assertThat(said("REQUIRE_APPROVAL", List.of("p-ask-orders"), null, null))
                .isEqualTo(new StepReasons.Said(neutral(ReasonCode.RULE_APPLIES), RuleKind.ACCESS, false));
        assertThat(said("REQUIRE_APPROVAL", List.of("intent-change-in-research", "p-ask-orders"),
                facts(ReasonCode.READ_ONLY_REQUEST, RESEARCH_ONLY), HoldOutcome.Result.HELD))
                .isEqualTo(new StepReasons.Said(new Reason(ReasonCode.READ_ONLY_REQUEST, RESEARCH_ONLY),
                        RuleKind.ACCESS, true));
        assertThat(said("REQUIRE_APPROVAL", List.of("intent-any-send", "p-ask-orders"), null, null).reason())
                .as("no request reason to lead").isEqualTo(neutral(ReasonCode.RULE_APPLIES));
        assertThat(neutral(ReasonCode.RULE_ASKS).text()).isEqualTo("an approval rule asks you to confirm this action");
        assertThat(neutral(ReasonCode.RULE_APPLIES).text()).isEqualTo("an approval rule applies to this action");
    }

    @Test
    @DisplayName("an allowed step a hold kept: the same action already waits, or why it wasn't run; no rule decided")
    void allowedButKept() {
        assertThat(said("ALLOW", List.of("p-allow-orders"), null, HoldOutcome.Result.SAME))
                .isEqualTo(new StepReasons.Said(neutral(ReasonCode.SAME_ACTION_WAITING), null, true));
        assertThat(said("ALLOW", List.of("p-allow-orders"), null, HoldOutcome.Result.DECLINED))
                .isEqualTo(new StepReasons.Said(neutral(ReasonCode.DECLINED_EARLIER), null, false));
        assertThat(said("ALLOW", List.of("p-allow-orders"), null, HoldOutcome.Result.EXPIRED).reason())
                .isEqualTo(neutral(ReasonCode.EXPIRED_EARLIER));
        assertThat(said("ALLOW", List.of("p-allow-orders"), null, null)).as("nothing stopped it").isNull();
        assertThat(said("ALLOW", List.of("p-allow-orders"), null, HoldOutcome.Result.OFF)).isNull();
        assertThat(said(null, List.of(), null, null)).isNull();
    }

    @Test
    @DisplayName("an ask a hold couldn't keep says why, and who asked")
    void askNotKept() {
        assertThat(said("REQUIRE_APPROVAL", List.of("intent-any-send"), null, HoldOutcome.Result.CAP_REACHED))
                .isEqualTo(new StepReasons.Said(neutral(ReasonCode.HOLD_CAP_REACHED), RuleKind.REQUEST, false));
        assertThat(StepReasons.of("REQUIRE_APPROVAL", List.of("p-ask-7"), null, HoldOutcome.Result.NOT_HOLDABLE, false,
                CapabilityType.SKILL, NEUTRAL))
                .isEqualTo(new StepReasons.Said(neutral(ReasonCode.NOT_HOLDABLE), RuleKind.ACCESS, false));
        // The "continue?" question keeps a tool call, but not an agent's step.
        assertThat(StepReasons.of("REQUIRE_APPROVAL", List.of("intent-call-budget"), null,
                HoldOutcome.Result.BUDGET_ASKED, false, CapabilityType.TOOL, FINANCE).waiting()).isTrue();
        assertThat(StepReasons.of("REQUIRE_APPROVAL", List.of("intent-call-budget"), null,
                HoldOutcome.Result.BUDGET_ASKED, false, CapabilityType.SKILL, FINANCE).reason())
                .isEqualTo(new Reason(ReasonCode.MORE_CALLS_ASKED, "this request needed your OK for more lookups"));
        // Off or Watch only: never held, whatever the hold step said.
        assertThat(StepReasons.of("REQUIRE_APPROVAL", List.of("p-ask-7"), null, HoldOutcome.Result.OFF, true,
                CapabilityType.TOOL, NEUTRAL))
                .isEqualTo(new StepReasons.Said(neutral(ReasonCode.NOT_HELD), RuleKind.ACCESS, false));
        assertThat(StepReasons.of("REQUIRE_APPROVAL", List.of("intent-any-send"), null, null, true,
                CapabilityType.TOOL, NEUTRAL).reason()).isEqualTo(neutral(ReasonCode.NOT_HELD));
    }

    @Test
    @DisplayName("in the request's door's words, the neutral words when none are given; as the routes return it")
    void wordsAndShape() {
        StepReasons.Said s = StepReasons.of("DENY", List.of("intent-words-wrong-place"),
                Map.of(IntentFacts.WORDS_WRONG_PLACE, true, IntentFacts.TASK_VALID, true), null, false,
                CapabilityType.SKILL, NEUTRAL.named("Support desk"));
        assertThat(s.reason().text()).isEqualTo("your words were passed on by something other than Support desk");
        assertThat(StepReasons.of("DENY", List.of("p-1"), null, null, false, null, null).reason())
                .isEqualTo(neutral(ReasonCode.RULE_BLOCKED));
        assertThat(s.toMap()).containsExactly(Map.entry("text", s.reason().text()),
                Map.entry("code", "WORDS_PASSED_ON"), Map.entry("kind", "REQUEST"));
        Map<String, Object> noKind = new StepReasons.Said(neutral(ReasonCode.SAME_ACTION_WAITING), null, true).toMap();
        assertThat(noKind).containsEntry("kind", null).containsOnlyKeys("text", "code", "kind");
    }
}
