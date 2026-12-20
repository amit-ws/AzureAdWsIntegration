package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldOutcome;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentFacts;
import com.ws.wsAgenticSecurityGateway.intent.model.IntentRules;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskStep;
import com.ws.wsAgenticSecurityGateway.intent.model.WordsOutcome;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;

import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * The one place the person's step words live (intent-authZ MVP, piece 13): what happened to a step, and why, in plain
 * lower-case words. Built only from what the gateway itself decided and saw; never from an agent's text. Never a rule
 * id, a policy reason, a fact name or the person's words: the only request details are the ones the step's facts
 * already carry for the person (tickers, sides and numbers).
 */
public final class StepWords {

    static final String WRONG_PLACE = "your words were passed on by something other than this console";
    static final String STOPPED = "your request had already been stopped";
    static final String RAN_WITH_CHECKS_OFF = "your request ran while task checks were off; send your message again";
    static final String ENDED = "your request had already ended";
    static final String NO_REQUEST = "no current request of yours covered this step";
    static final String OUTSIDE = "it's outside what you asked for";
    static final String OTHER_RULE = "an access rule blocked it";
    static final String NO_RULE = "no access rule allows this step";
    static final String CHECK_FAILED = "the gateway couldn't finish checking it";
    static final String REPORTED_PROBLEM = "it was sent, but the other side reported a problem";
    static final String NO_CLEAR_ANSWER = "it was sent, but no clear answer came back";
    static final String NOT_SENT = "it was allowed, but couldn't be sent (the service may not be connected)";
    /** Added to the reason of the step that stopped its request, whatever rule decided it (M1). */
    static final String STOPPED_THE_REQUEST = "; your request was stopped";
    static final String MORE_LOOKUPS_ASKED = "this request needed your OK for more lookups";
    static final String MORE_LOOKUPS_WAITING = "more lookups needed your OK";
    static final String ALREADY_HANDLED = "this exact action was already handled for this request";
    static final String DECLINED_EARLIER = "you declined this exact action earlier";
    static final String EXPIRED_EARLIER = "nobody approved this exact action in time";
    static final String REQUEST_STOPPED = "your request was stopped";
    static final String NOT_HOLDABLE = "it needed your approval, which can't be given for this kind of step yet";
    static final String CAP_REACHED = "too many actions in this request were already waiting for you";
    static final String HOLD_LIMIT = "this request had already asked you about too many actions";
    static final String TOO_LARGE = "it was too large to hold for your approval";
    static final String NOT_CHECKED = "it couldn't be checked against your earlier answers";
    static final String NOT_HELD = "it needed your approval but couldn't be held for it";
    // A call a door refused for who was asking, inside the person's request (Step 48, see DoorRefusalSteps).
    static final String DOOR_PERSON_BLOCKED = "your account was blocked by an administrator";
    static final String DOOR_PERSON_WAITING = "your account was waiting for an administrator's approval";
    static final String DOOR_ACCESS_REVOKED = "an administrator revoked this request's access";
    static final String DOOR_SERVICE_BLOCKED = "the calling agent's service identity was blocked by an administrator";
    static final String DOOR_SERVICE_WAITING =
            "the calling agent's service identity was waiting for an administrator's approval";
    static final String DOOR_AGENT_BLOCKED = "the calling agent was blocked by an administrator";
    static final String DOOR_AGENT_WAITING = "the calling agent was waiting for an administrator's approval";
    static final String DOOR_AGENT_REMOVED = "the calling agent was removed by an administrator";

    /** A name shown on screen: what registries normally hold. Anything else is shown as "a tool" or "an agent". */
    private static final Pattern PLAIN_NAME = Pattern.compile("[A-Za-z0-9._-]{1,64}");
    private static final String ON_TASK = IntentFacts.Values.ON_TASK;

    /** What happened to a step and why. */
    public record Outcome(TaskStep.Status status, String reason, UUID holdId) {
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
        Outcome o = hop.notSentAfterAll() ? new Outcome(TaskStep.Status.NOT_RUN, NOT_SENT, null)
                : of(hop.dispatched(), hop.resultOk(), hop.downstreamFailed(), hop.policyDecision(),
                hop.decidedBy(), hop.holdOutcome(), hop.capabilityType(), facts);
        if (hop.stoppedTheRequest() && o.reason() != null && !o.reason().endsWith(STOPPED_THE_REQUEST)) {
            o = new Outcome(o.status(), o.reason() + STOPPED_THE_REQUEST, o.holdId());
        }
        WordsOutcome w = hop.wordsOutcome();
        boolean fromYou = w != null && (w.outcome() == WordsOutcome.Outcome.CREATED
                || w.outcome() == WordsOutcome.Outcome.REUSED);
        CapabilityType type = hop.capabilityType();
        String action = type == CapabilityType.RESOURCE ? null
                : plainName(hop.originalName() != null ? hop.originalName() : hop.publicName());
        Instant at = hop.intentFactsAt() != null ? hop.intentFactsAt() : Instant.now();
        return TaskStep.of(at, kindOf(type), plainName(hop.serverName()), action, fromYou, o.status(), o.reason(),
                o.holdId());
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
        if (dispatched) {
            // The other side's own failure first: an error answer from another agent is a failure it reported (M1).
            if (downstreamFailed) {
                return new Outcome(TaskStep.Status.FAILED, REPORTED_PROBLEM, null);
            }
            return resultOk ? new Outcome(TaskStep.Status.DONE, null, null)
                    : new Outcome(TaskStep.Status.FAILED, NO_CLEAR_ANSWER, null);
        }
        if (hold != null && hold.result() != null && hold.result() != HoldOutcome.Result.OFF) {
            return held(hold, type);
        }
        if ("DENY".equalsIgnoreCase(decision)) {
            List<String> ids = ids(decidedBy);
            if (ids.equals(List.of("EVAL_ERROR"))) {
                return new Outcome(TaskStep.Status.NOT_RUN, CHECK_FAILED, null);
            }
            return new Outcome(TaskStep.Status.BLOCKED, blocked(ids, facts), null);
        }
        if ("ALLOW".equalsIgnoreCase(decision)) {
            return new Outcome(TaskStep.Status.NOT_RUN, NOT_SENT, null);
        }
        if ("REQUIRE_APPROVAL".equalsIgnoreCase(decision)) {
            return notRun(NOT_HELD, null);
        }
        return new Outcome(TaskStep.Status.NOT_RUN, CHECK_FAILED, null);
    }

    /** Why a rule refused the step. */
    static String blocked(List<String> ids, Map<String, Object> f) {
        if (ids.isEmpty() || ids.equals(List.of("DEFAULT_DENY")) || ids.equals(List.of("NO_POLICIES"))) {
            return NO_RULE;
        }
        if (!ids.stream().allMatch(IntentRules::isIntentRule)) {
            return OTHER_RULE;
        }
        Map<String, Object> facts = f != null ? f : Map.of();
        if (Boolean.TRUE.equals(facts.get(IntentFacts.WORDS_WRONG_PLACE))) {
            return WRONG_PLACE;
        }
        if (!Boolean.TRUE.equals(facts.get(IntentFacts.TASK_VALID))) {
            if (IntentFacts.Values.OFF_STEP_REASON.equals(facts.get(IntentFacts.REASON))) {
                return RAN_WITH_CHECKS_OFF;
            }
            String status = String.valueOf(facts.get(IntentFacts.TASK_STATUS));
            if ("EXPIRED".equals(status)) {
                return ENDED;
            }
            return "STOPPED".equals(status) || "REVOKED".equals(status) ? STOPPED : NO_REQUEST;
        }
        // The step that stopped its request says so in step(), whichever limit or rule it was (M1).
        return facts.get(IntentFacts.REASON) instanceof String s && !s.isBlank() && !ON_TASK.equals(s) ? s : OUTSIDE;
    }

    /** What a hold made of the step. */
    static Outcome held(HoldOutcome h, CapabilityType type) {
        UUID id = h.holdId();
        return switch (h.result()) {
            case HELD, SAME -> new Outcome(TaskStep.Status.WAITING, null, id);
            // The "continue?" question carries a tool call (and runs it once on Continue); any other step isn't
            // kept by it, so it wasn't run.
            case BUDGET_ASKED -> type == CapabilityType.TOOL ? new Outcome(TaskStep.Status.WAITING, null, id)
                    : notRun(MORE_LOOKUPS_ASKED, id);
            case BUDGET_WAITING -> notRun(MORE_LOOKUPS_WAITING, id);
            case ALREADY_HANDLED -> notRun(ALREADY_HANDLED, id);
            case DECLINED -> notRun(DECLINED_EARLIER, id);
            case EXPIRED -> notRun(EXPIRED_EARLIER, id);
            case CANCELLED -> notRun(REQUEST_STOPPED, id);
            case NOT_HOLDABLE -> notRun(NOT_HOLDABLE, null);
            case CAP_REACHED -> notRun(CAP_REACHED, null);
            case HOLD_LIMIT -> notRun(HOLD_LIMIT, null);
            case TOO_LARGE -> notRun(TOO_LARGE, null);
            case NOT_CHECKED -> notRun(NOT_CHECKED, null);
            case NO_TASK, DENY_FACT, NOT_HELD, OFF -> notRun(NOT_HELD, null);
        };
    }

    /**
     * Why a door refused a call for who was asking (Step 48): the person blocked or waiting for approval, the request's
     * access revoked, the calling agent's service identity blocked or waiting, or the calling agent blocked, waiting or
     * removed. Null for any other code (a session's own refusals among them): nothing is filed.
     */
    static String refusedAtDoor(GatewayErrorCode code) {
        if (code == null) {
            return null;
        }
        return switch (code) {
            case HUMAN_BLOCKED -> DOOR_PERSON_BLOCKED;
            case HUMAN_PENDING_APPROVAL -> DOOR_PERSON_WAITING;
            case TOKEN_REVOKED -> DOOR_ACCESS_REVOKED;
            case NHI_BLOCKED -> DOOR_SERVICE_BLOCKED;
            case NHI_PENDING_APPROVAL -> DOOR_SERVICE_WAITING;
            case AGENT_BLOCKED -> DOOR_AGENT_BLOCKED;
            case AGENT_PENDING_APPROVAL -> DOOR_AGENT_WAITING;
            case AGENT_DEPROVISIONED -> DOOR_AGENT_REMOVED;
            default -> null;
        };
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
            case RESOURCE -> "resource";
        };
    }

    /** The name when it is a plain registry name; null otherwise (the screen then says "a tool" or "an agent"). */
    static String plainName(String name) {
        return name != null && PLAIN_NAME.matcher(name).matches() ? name : null;
    }

    private static Outcome notRun(String reason, UUID holdId) {
        return new Outcome(TaskStep.Status.NOT_RUN, reason, holdId);
    }

    private static List<String> ids(String decidedBy) {
        if (decidedBy == null) {
            return List.of();
        }
        return Arrays.stream(decidedBy.split(",")).map(String::trim).filter(s -> !s.isEmpty()).toList();
    }
}
