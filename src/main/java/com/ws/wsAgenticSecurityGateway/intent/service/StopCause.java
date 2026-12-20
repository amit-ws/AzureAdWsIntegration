package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.capture.ReaderCauses;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;
import com.ws.wsAgenticSecurityGateway.intent.wording.Reason;
import com.ws.wsAgenticSecurityGateway.intent.wording.ReasonCode;
import com.ws.wsAgenticSecurityGateway.intent.wording.Wording;

import java.util.Map;

/**
 * Why a person's request was stopped (build order step 23), by one plain name that every screen and record words the
 * same way: the console words it for the person from {@link #code()}, and the cards, the records and the run reports
 * take their words from here. A limit is always named with its number. No finance words (the neutrality check).
 *
 * <p>Where each is kept: the task keeps the older stop codes ({@code TaskStore.STOP_*}, read with {@link #ofTask}); a
 * card a stop withdrew keeps {@link #cardReason}, which carries the limit in force when it was withdrawn ("repeat-limit:5"),
 * so the card stays true if the limit is changed later; the stop's record keeps the task code and the limit. Cards
 * withdrawn before this step keep older sentences, which {@link #ofCard} still reads.
 */
public enum StopCause {

    /** The same call was tried more times than the repeat limit allows. */
    REPEAT_LIMIT("repeat-limit"),
    /** So many of the request's steps were refused that it was stopped (the refusal limit). */
    REFUSAL_LIMIT("refusal-limit"),
    /** The person stopped it: their Stop, or Stop on the "continue?" question. */
    PERSON("person"),
    /** One of its steps ran while task checks were off, so it can't go on once they're on (M0b). */
    CHECKS_OFF(ReaderCauses.CHECKS_OFF),
    /**
     * A gateway admin ended it (build order step 13). A card kept as withdrawn by an admin on its own (the request goes
     * on) reads with this cause too, marked {@link Withdrawn#onlyThisCard}.
     */
    ADMIN("admin");

    /** Cards withdrawn before step 23 kept these sentences. */
    static final String OLD_REPEAT_CARD = "the request was stopped: a step repeated too often";
    static final String OLD_REFUSAL_CARD = "the request was stopped: too many steps were refused";
    static final String OLD_PERSON_CARD = "the person stopped this request";

    private final String code;

    StopCause(String code) {
        this.code = code;
    }

    /** The plain name the screens get ({@code stopCause}). */
    public String code() {
        return code;
    }

    /** The cause of a task stopped with this stored code; null when it isn't one (or there is none). */
    public static StopCause ofTask(String taskCode) {
        if (taskCode == null) {
            return null;
        }
        return switch (taskCode) {
            case TaskStore.STOP_LOOP -> REPEAT_LIMIT;
            case TaskStore.STOP_REFUSALS -> REFUSAL_LIMIT;
            case TaskStore.STOP_PERSON -> PERSON;
            case TaskStore.STOP_INTENT_OFF -> CHECKS_OFF;
            case TaskStore.STOP_ADMIN -> ADMIN;
            default -> null;
        };
    }

    /** The limit this cause names, as the gateway runs now; null for a cause that isn't a limit. */
    public Integer limit(IntentProperties p) {
        if (p == null) {
            return null;
        }
        return switch (this) {
            case REPEAT_LIMIT -> p.getLoopCap();
            case REFUSAL_LIMIT -> p.getRefusalCap();
            default -> null;
        };
    }

    /** What a card this stop withdrew keeps as its reason: the plain name, with the limit for a limit. */
    public String cardReason(Integer limit) {
        if (this == CHECKS_OFF) {
            return StoredHold.WITHDRAWN_INTENT_OFF; // what the card screens already read for checks off
        }
        return limit != null && (this == REPEAT_LIMIT || this == REFUSAL_LIMIT) ? code + ":" + limit : code;
    }

    /**
     * A cause with the limit it named, as a withdrawn card keeps them. {@code onlyThisCard}: an admin withdrew this one
     * card and the request went on (build order step 13).
     */
    public record Withdrawn(StopCause cause, Integer limit, boolean onlyThisCard) {
        public Withdrawn(StopCause cause, Integer limit) {
            this(cause, limit, false);
        }
    }

    /** Why a card was withdrawn, from the reason it keeps; null when no stop named one (or it isn't a stop's). */
    public static Withdrawn ofCard(String reason) {
        if (reason == null || reason.isBlank()) {
            return null;
        }
        switch (reason) {
            case OLD_REPEAT_CARD:
                return new Withdrawn(REPEAT_LIMIT, null);
            case OLD_REFUSAL_CARD:
                return new Withdrawn(REFUSAL_LIMIT, null);
            case OLD_PERSON_CARD:
                return new Withdrawn(PERSON, null);
            case StoredHold.WITHDRAWN_INTENT_OFF:
                return new Withdrawn(CHECKS_OFF, null);
            case StoredHold.WITHDRAWN_BY_ADMIN:
                return new Withdrawn(ADMIN, null, true);
            default:
                break;
        }
        int colon = reason.indexOf(':');
        String name = colon < 0 ? reason : reason.substring(0, colon);
        Integer limit = null;
        if (colon >= 0) {
            try {
                limit = Integer.valueOf(reason.substring(colon + 1));
            } catch (NumberFormatException e) {
                return null;
            }
            if (limit < 1) {
                return null;
            }
        }
        for (StopCause c : values()) {
            if (c.code.equals(name) && c != CHECKS_OFF && (limit == null || c == REPEAT_LIMIT || c == REFUSAL_LIMIT)) {
                return new Withdrawn(c, limit);
            }
        }
        return null;
    }

    /**
     * Why, as a clause after "because": "the same call was tried more than 5 times". Without the limit (an older
     * record) it says so without a number.
     */
    public String because(Integer limit) {
        return switch (this) {
            case REPEAT_LIMIT -> limit != null ? "the same call was tried more than " + limit + " times"
                    : "the same call was tried too many times";
            case REFUSAL_LIMIT -> limit != null ? limit + " of its steps were refused"
                    : "too many of its steps were refused";
            case PERSON -> "the person stopped it";
            case CHECKS_OFF -> "one of its steps ran while task checks were off";
            case ADMIN -> "an administrator ended it";
        };
    }

    // ── Words for each place ────────────────────────────────────────────────────────────────────────────────

    /** The person's card that a stop withdrew ("The request was stopped because ... It won't run."). */
    public static String personCard(Withdrawn w) {
        if (w == null || w.cause() == CHECKS_OFF) {
            return "The request was stopped. It won't run.";
        }
        if (w.cause() == PERSON) {
            return "You stopped this request. It won't run.";
        }
        if (w.cause() == ADMIN) {
            return w.onlyThisCard() ? "An administrator withdrew this approval. It won't run."
                    : "An administrator ended this request. It won't run.";
        }
        return "The request was stopped because " + w.cause().because(w.limit()) + ". It won't run.";
    }

    /** The person's answer to a card a stop withdrew is refused with this. */
    public static String personAnswerRefused(Withdrawn w) {
        if (w == null || w.cause() == CHECKS_OFF) {
            return ApprovalService.STOPPED;
        }
        if (w.cause() == PERSON) {
            return "You stopped this request, so this won't run.";
        }
        if (w.cause() == ADMIN) {
            return w.onlyThisCard() ? "An administrator withdrew this approval, so this won't run."
                    : "An administrator ended this request, so this won't run.";
        }
        return "This request was stopped because " + w.cause().because(w.limit()) + ", so this won't run.";
    }

    /** The admins' card list. */
    public static String adminCard(Withdrawn w) {
        if (w == null || w.cause() == CHECKS_OFF) {
            return "Withdrawn: the request was stopped while it waited.";
        }
        if (w.cause() == PERSON) {
            return "Withdrawn: the person stopped the request while it waited.";
        }
        if (w.cause() == ADMIN) {
            return w.onlyThisCard() ? "Withdrawn by an administrator."
                    : "Withdrawn: an administrator ended the request while it waited.";
        }
        return "Withdrawn: the request was stopped because " + w.cause().because(w.limit()) + ".";
    }

    /** The agent's reply when it asks again for an action a stop withdrew ({@code %s} is the card's reference). */
    public static String agentReply(Withdrawn w) {
        if (w == null || w.cause() == CHECKS_OFF) {
            return HoldService.CANCELLED;
        }
        if (w.cause() == PERSON) {
            return "The person stopped this request (ref %s). This action was not run and won't be.";
        }
        if (w.cause() == ADMIN) {
            return w.onlyThisCard() ? "An administrator withdrew this action (ref %s). It was not run and won't be."
                    : "An administrator ended this request (ref %s). This action was not run and won't be.";
        }
        return "This request was stopped (ref %s) because " + w.cause().because(w.limit())
                + ". This action was not run and won't be.";
    }

    /** Why a step of a stopped request is refused, as the person reads it on the step. Not for checks off. */
    public String stepReason(Integer limit) {
        return reason(limit).text();
    }

    /**
     * Why a step of a stopped request is refused, with its code (build order step 52): the person's or an
     * administrator's stop, or the limit with its number; for checks off, the request that ran with them off.
     */
    public Reason reason(Integer limit) {
        Wording w = Wording.NEUTRAL;
        return switch (this) {
            case PERSON -> w.reason(ReasonCode.STOPPED_BY_PERSON);
            case ADMIN -> w.reason(ReasonCode.STOPPED_BY_ADMIN);
            case REPEAT_LIMIT -> w.reason(ReasonCode.STOPPED_REPEAT_LIMIT, Map.of("because", because(limit)));
            case REFUSAL_LIMIT -> w.reason(ReasonCode.STOPPED_REFUSAL_LIMIT, Map.of("because", because(limit)));
            case CHECKS_OFF -> w.reason(ReasonCode.RAN_WITH_CHECKS_OFF);
        };
    }

    /** The record's line and the run report's event ("The request was stopped: the same call was tried ..."). */
    public static String recordLine(StopCause cause, Integer limit) {
        if (cause == null) {
            return "The request was stopped";
        }
        if (cause == PERSON) {
            return "The request was stopped by the person";
        }
        if (cause == ADMIN) {
            return "The request was ended by an administrator";
        }
        return "The request was stopped: " + cause.because(limit);
    }

    /** The run list's and the report's line for admins ("Stopped: the same call was tried more than 5 times"). */
    public static String runLine(StopCause cause, Integer limit) {
        if (cause == null) {
            return "Stopped";
        }
        if (cause == PERSON) {
            return "Stopped by the person";
        }
        if (cause == ADMIN) {
            return "Ended by an administrator";
        }
        return "Stopped: " + cause.because(limit);
    }
}
