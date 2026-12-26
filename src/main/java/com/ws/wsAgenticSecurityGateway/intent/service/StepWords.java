package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.wording.Reason;
import com.ws.wsAgenticSecurityGateway.intent.wording.ReasonCode;
import com.ws.wsAgenticSecurityGateway.intent.wording.Wording;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import com.ws.wsAgenticSecurityGateway.intent.model.RuleKind;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskStep;
import com.ws.wsAgenticSecurityGateway.intent.model.WordsOutcome;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;

import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * The one place the person's step words live (intent-authZ MVP, piece 13): what happened to a step, and why, in plain
 * lower-case words. Built only from what the gateway itself decided and saw; never from an agent's text. Never a rule
 * id, a policy reason, a fact name or the person's words: the only request details are the ones the step's facts
 * already carry for the person (values, directions and numbers).
 */
public final class StepWords {

    static final String WRONG_PLACE = Wording.NEUTRAL.reason(ReasonCode.WORDS_PASSED_ON).text();
    static final String STOPPED = ReasonCode.REQUEST_HAD_STOPPED.text();
    static final String RAN_WITH_CHECKS_OFF = ReasonCode.REQUEST_RAN_UNCHECKED.text();
    static final String ENDED = ReasonCode.REQUEST_HAD_ENDED.text();
    static final String NO_REQUEST = ReasonCode.NO_CURRENT_REQUEST.text();
    static final String OUTSIDE = ReasonCode.OUTSIDE_REQUEST.text();
    static final String OTHER_RULE = ReasonCode.RULE_BLOCKED.text();
    static final String NO_RULE = ReasonCode.NO_RULE_ALLOWS.text();
    static final String CHECK_FAILED = ReasonCode.CHECK_FAILED.text();
    static final String REPORTED_PROBLEM = ReasonCode.REPORTED_PROBLEM.text();
    static final String NO_CLEAR_ANSWER = ReasonCode.NO_CLEAR_ANSWER.text();
    static final String NOT_SENT = ReasonCode.NOT_SENT.text();
    /** Added to the reason of the step that stopped its request, whatever rule decided it (M1). */
    static final String STOPPED_THE_REQUEST = "; your request was stopped";
    static final String ALREADY_HANDLED = ReasonCode.ALREADY_HANDLED.text();
    static final String DECLINED_EARLIER = ReasonCode.DECLINED_EARLIER.text();
    static final String EXPIRED_EARLIER = ReasonCode.EXPIRED_EARLIER.text();
    static final String REQUEST_STOPPED = ReasonCode.REQUEST_WAS_STOPPED.text();
    static final String NOT_HOLDABLE = ReasonCode.NOT_HOLDABLE.text();
    static final String CAP_REACHED = ReasonCode.HOLD_CAP_REACHED.text();
    static final String HOLD_LIMIT = ReasonCode.HOLD_LIMIT_REACHED.text();
    static final String TOO_LARGE = ReasonCode.TOO_LARGE_TO_HOLD.text();
    static final String NOT_CHECKED = ReasonCode.ANSWERS_NOT_CHECKED.text();
    static final String NOT_HELD = ReasonCode.NOT_HELD.text();
    /** A name shown on screen: what registries normally hold. Anything else is shown as "a tool" or "an agent". */
    private static final Pattern PLAIN_NAME = Pattern.compile("[A-Za-z0-9._-]{1,64}");
    /**
     * What happened to a step and why.
     *
     * @param status what happened
     * @param reason why, with its code; null for a plain success or a waiting step
     * @param holdId the approval the person can answer or answered, or null
     */
    public record Outcome(TaskStep.Status status, Reason reason, UUID holdId) {

        /** The reason's words, or null. */
        public String text() {
            return reason != null ? reason.text() : null;
        }

        /** The reason's code, or null. */
        public ReasonCode code() {
            return reason != null ? reason.code() : null;
        }
    }

    private StepWords() {
    }

    /**
     * The row for a step that is over, from what the gateway noted on it. Null when there is nothing to file (intent
     * off, or an approved run, whose hold shows how it went).
     *
     * @param hop   the step
     * @param facts the facts it was decided on
     */
    public static TaskStep step(Hop hop, Map<String, Object> facts) {
        if (hop == null || facts == null || hop.approvedRun()) {
            return null;
        }
        Wording words = hop.intentWording();
        Outcome o = hop.recordNotSaved() ? notRun(words.reason(ReasonCode.RECORD_NOT_SAVED), null)
                : hop.notSentAfterAll() ? notRun(words.reason(ReasonCode.NOT_SENT), null)
                // Build order step 96: it ran, but On withheld its answer, which didn't match the tool's shape
                : hop.answerWithheld() != null
                ? new Outcome(TaskStep.Status.FAILED, words.reason(ReasonCode.ANSWER_WITHHELD), null)
                : of(hop.dispatched(), hop.resultOk(), hop.downstreamFailed(), hop.policyDecision(),
                hop.decidedBy(), hop.holdOutcome(), hop.capabilityType(), facts, words);
        if (hop.stoppedTheRequest() && o.reason() != null && !o.text().endsWith(STOPPED_THE_REQUEST)) {
            o = new Outcome(o.status(), o.reason().followedBy(STOPPED_THE_REQUEST), o.holdId());
        }
        WordsOutcome w = hop.wordsOutcome();
        boolean fromYou = w != null && (w.outcome() == WordsOutcome.Outcome.CREATED
                || w.outcome() == WordsOutcome.Outcome.REUSED);
        CapabilityType type = hop.capabilityType();
        String action = type == CapabilityType.RESOURCE ? null
                : plainName(hop.originalName() != null ? hop.originalName() : hop.publicName());
        Instant at = hop.intentFactsAt() != null ? hop.intentFactsAt() : Instant.now();
        return TaskStep.of(at, kindOf(type), plainName(hop.serverName()), action, fromYou, o.status(), o.text(),
                o.code() != null ? o.code().name() : null,
                hop.notSentAfterAll() || hop.recordNotSaved() ? null
                        : ruleKind(o.status(), hop.policyDecision(), hop.decidedBy()),
                o.holdId());
    }

    /**
     * Who decided a step (build order step 53): the kind of rule that refused it or asked about it; a check that
     * didn't finish; null for a step that was sent, or allowed but not sent (no rule stopped or held it).
     *
     * @param status    what happened to the step
     * @param decision  the policy answer, or null
     * @param decidedBy the rule ids (comma-separated) or basis that decided it
     */
    static RuleKind ruleKind(TaskStep.Status status, String decision, String decidedBy) {
        if (status == null || status == TaskStep.Status.DONE || status == TaskStep.Status.FAILED) {
            return null;
        }
        boolean known = "DENY".equalsIgnoreCase(decision) || "REQUIRE_APPROVAL".equalsIgnoreCase(decision)
                || "ALLOW".equalsIgnoreCase(decision);
        if (!known) {
            // No answer the gateway knows: the step wasn't run because its check didn't finish (as of() says it).
            return status == TaskStep.Status.NOT_RUN ? RuleKind.CHECK : null;
        }
        return RuleKind.of(decision, ids(decidedBy));
    }

    /**
     * What happened, in this order: a step that was sent (done, or failed); one a hold decided; one a rule refused;
     * one allowed but not sent; one whose check didn't finish.
     *
     * @param dispatched       the step was handed to the server or agent
     * @param resultOk         ...and came back without an error
     * @param downstreamFailed ...but the server or agent itself reported a failure
     * @param decision         the policy answer, or null when it wasn't evaluated
     * @param decidedBy        the rule ids (comma-separated) or basis that decided it
     * @param hold             what a hold made of it, or null
     * @param type             the kind of step
     * @param facts            the facts it was decided on
     */
    public static Outcome of(boolean dispatched, boolean resultOk, boolean downstreamFailed, String decision,
                             String decidedBy, HoldOutcome hold, CapabilityType type, Map<String, Object> facts) {
        return of(dispatched, resultOk, downstreamFailed, decision, decidedBy, hold, type, facts, Wording.NEUTRAL);
    }

    /** As {@link #of(boolean, boolean, boolean, String, String, HoldOutcome, CapabilityType, Map)}, in a door's words. */
    public static Outcome of(boolean dispatched, boolean resultOk, boolean downstreamFailed, String decision,
                             String decidedBy, HoldOutcome hold, CapabilityType type, Map<String, Object> facts,
                             Wording words) {
        if (dispatched) {
            // The other side's own failure first: an error answer from another agent is a failure it reported (M1).
            if (downstreamFailed) {
                return new Outcome(TaskStep.Status.FAILED, words.reason(ReasonCode.REPORTED_PROBLEM), null);
            }
            return resultOk ? new Outcome(TaskStep.Status.DONE, null, null)
                    : new Outcome(TaskStep.Status.FAILED, words.reason(ReasonCode.NO_CLEAR_ANSWER), null);
        }
        if (hold != null && hold.result() != null && hold.result() != HoldOutcome.Result.OFF) {
            return held(hold, type, facts, words);
        }
        if ("DENY".equalsIgnoreCase(decision)) {
            List<String> ids = ids(decidedBy);
            if (ids.equals(List.of("EVAL_ERROR"))) {
                return notRun(words.reason(ReasonCode.CHECK_FAILED), null);
            }
            return new Outcome(TaskStep.Status.BLOCKED, blocked(ids, facts, words), null);
        }
        if ("ALLOW".equalsIgnoreCase(decision)) {
            return notRun(words.reason(ReasonCode.NOT_SENT), null);
        }
        if ("REQUIRE_APPROVAL".equalsIgnoreCase(decision)) {
            return notRun(words.reason(ReasonCode.NOT_HELD), null);
        }
        return notRun(words.reason(ReasonCode.CHECK_FAILED), null);
    }

    /**
     * Why a step that needed the person's approval couldn't wait for it: it can't be approved yet. Since build order
     * step 88 every step a person can approve waits (a prompt or resource nobody reviewed too), so only a step of no
     * kind that waits gets here.
     */
    static Reason notHoldable(Wording words) {
        return words.reason(ReasonCode.NOT_HOLDABLE);
    }

    /**
     * Why a rule refused the step: an administrator's rule or none, else the gateway's own reason from the step's
     * facts (its code decides, never its words: build order step 52).
     */
    static Reason blocked(List<String> ids, Map<String, Object> f, Wording words) {
        if (ids.isEmpty() || ids.equals(List.of("DEFAULT_DENY")) || ids.equals(List.of("NO_POLICIES"))) {
            return words.reason(ReasonCode.NO_RULE_ALLOWS);
        }
        if (!ids.stream().allMatch(IntentRules::isIntentRule)) {
            return words.reason(ReasonCode.RULE_BLOCKED);
        }
        Map<String, Object> facts = f != null ? f : Map.of();
        if (Boolean.TRUE.equals(facts.get(IntentFacts.WORDS_WRONG_PLACE))) {
            return words.reason(ReasonCode.WORDS_PASSED_ON);
        }
        Optional<ReasonCode> code = ReasonCode.of(facts.get(IntentFacts.REASON_CODE));
        if (!Boolean.TRUE.equals(facts.get(IntentFacts.TASK_VALID))) {
            if (code.orElse(null) == ReasonCode.RAN_WITH_CHECKS_OFF) {
                return words.reason(ReasonCode.REQUEST_RAN_UNCHECKED);
            }
            String status = String.valueOf(facts.get(IntentFacts.TASK_STATUS));
            if ("EXPIRED".equals(status)) {
                return words.reason(ReasonCode.REQUEST_HAD_ENDED);
            }
            if ("AGENT_MOVED_ON".equals(status)) {
                return words.reason(ReasonCode.ASSISTANT_MOVED_ON); // build order step 73
            }
            return words.reason("STOPPED".equals(status) || "REVOKED".equals(status) ? ReasonCode.REQUEST_HAD_STOPPED
                    : ReasonCode.NO_CURRENT_REQUEST);
        }
        // The step that stopped its request says so in step(), whichever limit or rule it was (M1).
        if (code.isPresent() && code.get() != ReasonCode.ON_TASK
                && facts.get(IntentFacts.REASON) instanceof String s && !s.isBlank()) {
            return new Reason(code.get(), s);
        }
        return words.reason(ReasonCode.OUTSIDE_REQUEST);
    }

    /** What a hold made of the step, in a door's words. */
    static Outcome held(HoldOutcome h, CapabilityType type, Wording words) {
        return held(h, type, Map.of(), words);
    }

    /** As {@link #held(HoldOutcome, CapabilityType, Wording)}, with the facts the step was decided on. */
    static Outcome held(HoldOutcome h, CapabilityType type, Map<String, Object> facts, Wording words) {
        UUID id = h.holdId();
        return switch (h.result()) {
            case HELD, SAME -> new Outcome(TaskStep.Status.WAITING, null, id);
            // The "continue?" question carries a tool call (and runs it once on Continue); any other step isn't
            // kept by it, so it wasn't run.
            case BUDGET_ASKED -> type == CapabilityType.TOOL ? new Outcome(TaskStep.Status.WAITING, null, id)
                    : notRun(words.reason(ReasonCode.MORE_CALLS_ASKED), id);
            case BUDGET_WAITING -> notRun(words.reason(ReasonCode.MORE_CALLS_WAITING), id);
            case ALREADY_HANDLED -> notRun(words.reason(ReasonCode.ALREADY_HANDLED), id);
            case APPROVED_CHANGE_MADE -> notRun(words.reason(ReasonCode.APPROVED_CHANGE_MADE), id);
            case APPROVED_RUN_NO_ASK -> notRun(words.reason(ReasonCode.APPROVED_RUN_NO_ASK), id);
            case OWN_CREDENTIALS -> notRun(words.reason(ReasonCode.OWN_CREDENTIALS), null); // build order step 91
            // Build order step 71: the step got the kept result of the call the person approved; nothing was sent.
            case SERVED -> new Outcome(TaskStep.Status.DONE, words.reason(ReasonCode.RESULT_SERVED), id);
            case DECLINED -> notRun(words.reason(ReasonCode.DECLINED_EARLIER), id);
            case EXPIRED -> notRun(words.reason(ReasonCode.EXPIRED_EARLIER), id);
            case CANCELLED -> notRun(words.reason(ReasonCode.REQUEST_WAS_STOPPED), id);
            case NOT_HOLDABLE -> notRun(notHoldable(words), null);
            case CAP_REACHED -> notRun(words.reason(ReasonCode.HOLD_CAP_REACHED), null);
            case HOLD_LIMIT -> notRun(words.reason(ReasonCode.HOLD_LIMIT_REACHED), null);
            case TOO_LARGE -> notRun(words.reason(ReasonCode.TOO_LARGE_TO_HOLD), null);
            case NOT_CHECKED -> notRun(words.reason(ReasonCode.ANSWERS_NOT_CHECKED), null);
            case NO_TASK, DENY_FACT, NOT_HELD, OFF -> notRun(words.reason(ReasonCode.NOT_HELD), null);
            // Values to add (build order step 69): a step whose tool call the new card keeps runs once they are added;
            // any other step wasn't kept, and can be tried again once they are.
            case ADD_ASKED -> type == CapabilityType.TOOL ? new Outcome(TaskStep.Status.WAITING, null, id)
                    : notRun(words.reason(ReasonCode.ADD_ASKED), id);
            case ADD_WAITING -> notRun(words.reason(ReasonCode.ADD_WAITING), id);
            case ADD_DECLINED -> notRun(words.reason(ReasonCode.ADD_DECLINED_EARLIER), id);
            case ADD_EXPIRED -> notRun(words.reason(ReasonCode.ADD_EXPIRED_EARLIER), id);
            case ADD_LIMIT -> notRun(words.reason(ReasonCode.ADD_LIMIT_REACHED), null);
            case ADD_RETRY -> notRun(words.reason(ReasonCode.ADD_RETRY), null);
            case ADD_RECORD_CHANGED -> notRun(words.reason(ReasonCode.ADD_RECORD_CHANGED), null);
            // A plan to confirm (build order step 114) keeps no step: the request goes on once the person confirms it.
            case PLAN_ASKED -> notRun(words.reason(ReasonCode.PLAN_ASKED), id);
            case PLAN_WAITING -> notRun(words.reason(ReasonCode.PLAN_WAITING), id);
            case PLAN_DECLINED -> notRun(words.reason(ReasonCode.PLAN_DECLINED_EARLIER), id);
            case PLAN_EXPIRED -> notRun(words.reason(ReasonCode.PLAN_EXPIRED_EARLIER), id);
            case PLAN_RETRY -> notRun(words.reason(ReasonCode.PLAN_RETRY), id);
            case PLAN_RECORD_CHANGED -> notRun(words.reason(ReasonCode.PLAN_RECORD_CHANGED), null);
        };
    }

    /**
     * Why a door refused a call for who was asking (Step 48): the person blocked or waiting for approval, the request's
     * access revoked, the calling agent's service identity blocked or waiting, or the calling agent blocked, waiting or
     * removed. Null for any other code (a session's own refusals among them): nothing is filed.
     */
    static Reason refusedAtDoor(GatewayErrorCode code) {
        if (code == null) {
            return null;
        }
        ReasonCode reason = switch (code) {
            case HUMAN_BLOCKED -> ReasonCode.DOOR_PERSON_BLOCKED;
            case HUMAN_PENDING_APPROVAL -> ReasonCode.DOOR_PERSON_WAITING;
            case TOKEN_REVOKED -> ReasonCode.DOOR_ACCESS_REVOKED;
            case NHI_BLOCKED -> ReasonCode.DOOR_SERVICE_BLOCKED;
            case NHI_PENDING_APPROVAL -> ReasonCode.DOOR_SERVICE_WAITING;
            case AGENT_BLOCKED -> ReasonCode.DOOR_AGENT_BLOCKED;
            case AGENT_PENDING_APPROVAL -> ReasonCode.DOOR_AGENT_WAITING;
            case AGENT_DEPROVISIONED -> ReasonCode.DOOR_AGENT_REMOVED;
            default -> null;
        };
        return reason != null ? Wording.NEUTRAL.reason(reason) : null;
    }

    /** "tool", "agent", "prompt" or "resource". */
    static String kindOf(CapabilityType type) {
        if (type == null) {
            return "tool";
        }
        return switch (type) {
            case TOOL -> "tool";
            case SKILL -> "agent";
            case PROMPT -> "prompt";
            case RESOURCE, RESOURCE_TEMPLATE -> "resource";
        };
    }

    /** The name when it is a plain registry name; null otherwise (the screen then says "a tool" or "an agent"). */
    static String plainName(String name) {
        return name != null && PLAIN_NAME.matcher(name).matches() ? name : null;
    }

    private static Outcome notRun(Reason reason, UUID holdId) {
        return new Outcome(TaskStep.Status.NOT_RUN, reason, holdId);
    }

    private static List<String> ids(String decidedBy) {
        if (decidedBy == null) {
            return List.of();
        }
        return Arrays.stream(decidedBy.split(",")).map(String::trim).filter(s -> !s.isEmpty()).toList();
    }
}
