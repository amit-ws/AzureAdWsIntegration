package com.ws.wsAgenticSecurityGateway.intent.model;

import java.time.Instant;
import java.util.UUID;

/**
 * One step of a task as the person's own screens show it (intent-authZ MVP, piece 13). The gateway writes it when the
 * step is over; an agent never can. It never holds argument values, rule ids or the person's words.
 *
 * @param at      when the step was decided (the first time, when identical steps were merged)
 * @param lastAt  when the last identical step was decided
 * @param count   how many identical steps this row stands for (at least 1)
 * @param kind    {@code agent}, {@code tool}, {@code prompt} or {@code resource}
 * @param service the server or agent that was called, or null when its name isn't plain
 * @param action  what was called on it (tool, skill or prompt name), or null when its name isn't plain
 * @param fromYou whether this was the console's own step, carrying the person's message
 * @param status  what happened
 * @param reason     why, in plain lower-case words; null for a plain success or a waiting step
 * @param reasonCode the reason's stable code (build order step 52), or null with no reason
 * @param ruleKind   who decided the step (build order step 53), or null when no rule stopped or held it
 * @param holdId     the approval the person can answer or answered, or null
 */
public record TaskStep(Instant at, Instant lastAt, int count, String kind, String service, String action,
                       boolean fromYou, Status status, String reason, String reasonCode, RuleKind ruleKind,
                       UUID holdId) {

    /** What happened to the step. */
    public enum Status {
        /** It was sent and came back without a problem. */
        DONE,
        /** It was sent, but the other side reported a problem or no clear answer came back. */
        FAILED,
        /** A rule refused it. */
        BLOCKED,
        /** It waits for the person's approval. */
        WAITING,
        /** It wasn't run, for a reason other than a refusing rule. */
        NOT_RUN
    }

    /** A first occurrence, its reason with its code, and who decided it. */
    public static TaskStep of(Instant at, String kind, String service, String action, boolean fromYou, Status status,
                              String reason, String reasonCode, RuleKind ruleKind, UUID holdId) {
        return new TaskStep(at, at, 1, kind, service, action, fromYou, status, reason, reasonCode, ruleKind, holdId);
    }

    /** A first occurrence, its reason with its code; no rule kind. */
    public static TaskStep of(Instant at, String kind, String service, String action, boolean fromYou, Status status,
                              String reason, String reasonCode, UUID holdId) {
        return of(at, kind, service, action, fromYou, status, reason, reasonCode, null, holdId);
    }

    /** A first occurrence whose reason has no code (rows from before reason codes). */
    public static TaskStep of(Instant at, String kind, String service, String action, boolean fromYou, Status status,
                              String reason, UUID holdId) {
        return of(at, kind, service, action, fromYou, status, reason, null, holdId);
    }

    /** Identical steps share this key, and are shown as one row with a count. */
    public String mergeKey() {
        return kind + '\u0000' + service + '\u0000' + action + '\u0000' + fromYou + '\u0000' + status + '\u0000'
                + reason + '\u0000' + reasonCode + '\u0000' + ruleKind + '\u0000' + holdId;
    }

    /** This row, standing for one more identical step decided at {@code when}. */
    public TaskStep again(Instant when) {
        Instant last = when != null && (lastAt == null || when.isAfter(lastAt)) ? when : lastAt;
        return new TaskStep(at, last, count + 1, kind, service, action, fromYou, status, reason, reasonCode, ruleKind,
                holdId);
    }
}
