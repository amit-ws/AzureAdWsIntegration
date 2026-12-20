package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.model.HoldOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import com.ws.wsAgenticSecurityGateway.intent.model.RuleKind;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskStep;
import com.ws.wsAgenticSecurityGateway.intent.wording.Reason;
import com.ws.wsAgenticSecurityGateway.intent.wording.ReasonCode;
import com.ws.wsAgenticSecurityGateway.intent.wording.Wording;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

/**
 * What every screen says about a step a policy decided (build order step 53): its reason, in the words of the door the
 * request came through, and who decided it. The person's trail and the Audit page say it through here, and the
 * person's step list through {@link StepWords}, which this builds on, so no screen keeps words of its own.
 */
public final class StepReasons {

    /**
     * A step's reason and who decided it.
     *
     * @param reason  why, with its code
     * @param kind    who decided, or null when no rule stopped or held the step (an allowed step a hold kept)
     * @param waiting whether a card waits for the person
     */
    public record Said(Reason reason, RuleKind kind, boolean waiting) {

        /** As the routes return it: the words, their code and who decided. */
        public Map<String, Object> toMap() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("text", reason.text());
            m.put("code", reason.code().name());
            m.put("kind", kind != null ? kind.name() : null);
            return m;
        }
    }

    private StepReasons() {
    }

    /**
     * What the screens say about a decided step: a refusal's reason; for an ask, why the person is asked while its card
     * waits, else why it wasn't run; for an allowed step a hold kept from running, why. Null for a step no rule or hold
     * stopped.
     *
     * @param decision    the policy answer
     * @param ids         the rules that decided, or the basis when none matched (EVAL_ERROR: the check didn't finish)
     * @param facts       the step's own facts as the gateway wrote them (those {@link StepWords#blocked} reads, and
     *                    whether the step repeated the same call, which stopped its request)
     * @param hold        what a hold made of the step, from its record; null when there is none
     * @param notEnforced the step's checks were off or watching only, so it was never held
     * @param type        the kind of step
     * @param words       the words of the request's door
     */
    public static Said of(String decision, List<String> ids, Map<String, Object> facts, HoldOutcome.Result hold,
                          boolean notEnforced, CapabilityType type, Wording words) {
        List<String> decided = ids != null ? ids : List.of();
        Wording w = words != null ? words : Wording.NEUTRAL;
        RuleKind kind = RuleKind.of(decision, decided);
        if ("DENY".equalsIgnoreCase(decision)) {
            if (decided.equals(List.of("EVAL_ERROR"))) {
                return new Said(w.reason(ReasonCode.CHECK_FAILED), kind, false);
            }
            Reason why = StepWords.blocked(decided, facts, w);
            // A refused repeat of the same call stops its request when checks are on, as the step list says (M1).
            boolean stopped = !notEnforced && facts != null && Boolean.TRUE.equals(facts.get(IntentFacts.LOOP))
                    && !why.text().endsWith(StepWords.STOPPED_THE_REQUEST);
            return new Said(stopped ? why.followedBy(StepWords.STOPPED_THE_REQUEST) : why, kind, false);
        }
        boolean ask = "REQUIRE_APPROVAL".equalsIgnoreCase(decision);
        if (hold != null && hold != HoldOutcome.Result.OFF) {
            StepWords.Outcome o = StepWords.held(new HoldOutcome(hold, null, false, null), type, w);
            if (o.status() == TaskStep.Status.WAITING) {
                // An allowed step goes to a hold only when the same action already waits for the person.
                return new Said(ask ? asked(decided, facts, true, w) : w.reason(ReasonCode.SAME_ACTION_WAITING),
                        kind, true);
            }
            return o.reason() != null ? new Said(o.reason(), kind, false) : null;
        }
        if (!ask) {
            return null;
        }
        // Only a step in On is ever held; in On, an ask whose hold isn't written yet isn't said to wait.
        return new Said(notEnforced ? w.reason(ReasonCode.NOT_HELD) : asked(decided, facts, false, w), kind, false);
    }

    /**
     * Why the person is asked, as the step's card leads: when one of the gateway's own rules asked, the reason the
     * step's facts give (its code decides), also beside an administrator's rule; when only the gateway's rules asked
     * and the facts give none, that it needed their approval; else that an approval rule asks them to confirm (while a
     * card waits) or applies to the action.
     */
    static Reason asked(List<String> ids, Map<String, Object> f, boolean waiting, Wording words) {
        if (ids.stream().anyMatch(IntentRules::isIntentRule)) {
            Map<String, Object> facts = f != null ? f : Map.of();
            Optional<ReasonCode> code = ReasonCode.of(facts.get(IntentFacts.REASON_CODE));
            if (code.isPresent() && code.get() != ReasonCode.ON_TASK
                    && facts.get(IntentFacts.REASON) instanceof String s && !s.isBlank()) {
                return new Reason(code.get(), s);
            }
            if (ids.stream().allMatch(IntentRules::isIntentRule)) {
                return words.reason(ReasonCode.APPROVAL_NEEDED);
            }
        }
        return words.reason(waiting ? ReasonCode.RULE_ASKS : ReasonCode.RULE_APPLIES);
    }
}
