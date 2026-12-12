package com.ws.wsAgenticSecurityGateway.intent.model;

import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;

/**
 * Watch only (M0b): what On would have done with a step, recorded next to the decision that really counted (Off's).
 * Nothing here is ever enforced or shown to the person; it goes only into the records and the admin's run reports.
 *
 * @param decision       On's decision: ALLOW, DENY or REQUIRE_APPROVAL, or ERROR when the second check failed
 * @param decidedBy      the rule ids (or the engine's marker) behind it, or "once-only check" when an earlier answer
 *                       about the same call would have refused it
 * @param reason         On's reason, in the engine's words
 * @param durationMicros how long Watch only added to the step: applying the request's facts plus the second check
 * @param hold           for an approval answer, what On's hold would have made of it (a {@link HoldOutcome.Result}
 *                       name, for example HELD or NOT_HOLDABLE); for an earlier answer, that answer (for example
 *                       ALREADY_HANDLED); else null
 * @param card           the card On would have shown (a {@link HoldCard} name), or null
 */
public record WouldHave(String decision, String decidedBy, String reason, Integer durationMicros, String hold,
                        String card) {

    /** The longest values the records keep, as the columns allow. */
    public static final int MAX_DECISION = 20;
    public static final int MAX_DECIDED_BY = 512;
    public static final int MAX_REASON = 1024;
    public static final int MAX_HOLD = 20;
    public static final int MAX_CARD = 32;

    /** Decided-by for an earlier answer about the same call (On's once-only check). */
    public static final String ONCE_ONLY_CHECK = "once-only check";
    /** The decision when the second check itself failed. */
    public static final String ERROR = "ERROR";
    /** The reason recorded when the second check failed. */
    public static final String CHECK_FAILED = "The would-have check failed.";

    public WouldHave {
        decision = cap(decision, MAX_DECISION);
        decidedBy = cap(decidedBy, MAX_DECIDED_BY);
        reason = cap(reason, MAX_REASON);
        hold = cap(hold, MAX_HOLD);
        card = cap(card, MAX_CARD);
        if (durationMicros != null && durationMicros < 0) {
            durationMicros = 0;
        }
    }

    /** What a hold would have made of an approval answer: its result and the card it would have shown. */
    public record Projection(HoldOutcome.Result result, HoldCard card) {
    }

    /**
     * On's answer from the second check, with how long Watch added and, for an approval answer, what the hold would
     * have made of it. A missing answer (the second check failed) is recorded as an error.
     */
    public static WouldHave of(PolicyEvaluationResult r, long nanos, Projection p) {
        if (r == null) {
            return evalError(nanos);
        }
        return new WouldHave(r.getDecision(), r.decidedBy(), r.getReason(), micros(nanos),
                p != null && p.result() != null ? p.result().name() : null,
                p != null && p.card() != null ? p.card().name() : null);
    }

    /**
     * On would have refused an allowed call because of an earlier answer about the same call in the same request
     * (handled, declined, expired, stopped or withdrawn, or still waiting).
     */
    public static WouldHave earlierAnswer(Projection prior, long nanos) {
        HoldOutcome.Result result = prior != null ? prior.result() : null;
        return new WouldHave("DENY", ONCE_ONLY_CHECK, earlierAnswerReason(result), micros(nanos),
                result != null ? result.name() : null,
                prior != null && prior.card() != null ? prior.card().name() : null);
    }

    /** The second check (or what On's hold would have made of it) couldn't be worked out. */
    public static WouldHave evalError(long nanos) {
        return new WouldHave(ERROR, null, CHECK_FAILED, micros(nanos), null, null);
    }

    /** The same answer with the time Watch added in all, once the step's last part of it is known. */
    public WouldHave withNanos(long nanos) {
        return new WouldHave(decision, decidedBy, reason, micros(nanos), hold, card);
    }

    private static String earlierAnswerReason(HoldOutcome.Result result) {
        if (result == null) {
            return "An earlier answer about this exact action in this request would have stopped it.";
        }
        return switch (result) {
            case SAME -> "This exact action was already waiting for the person's approval in this request.";
            case ALREADY_HANDLED -> "This exact action was already approved and handled for this request.";
            case DECLINED -> "The person had declined this exact action in this request.";
            case EXPIRED -> "Nobody had approved this exact action in time in this request.";
            case CANCELLED -> "This request had been stopped, or its approval withdrawn.";
            default -> "An earlier answer about this exact action in this request would have stopped it.";
        };
    }

    private static Integer micros(long nanos) {
        long us = Math.max(0L, nanos) / 1_000L;
        return us > Integer.MAX_VALUE ? Integer.MAX_VALUE : (int) us;
    }

    private static String cap(String s, int max) {
        return s != null && s.length() > max ? s.substring(0, max) : s;
    }
}
