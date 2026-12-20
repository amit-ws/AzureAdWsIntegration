package com.ws.wsAgenticSecurityGateway.intent.model;

import java.util.List;

/**
 * Who decided a step (build order step 53), carried beside its reason so every screen says it the same way: one of
 * the gateway's own rules about the person's request, an administrator's access or approval policy, no policy at all,
 * a check that couldn't finish, or a door, for who was asking. A step no rule decided (sent, failed, not sent) has
 * none.
 */
public enum RuleKind {

    /** One of the gateway's own rules about the person's request. */
    REQUEST,
    /** An administrator's access or approval policy. */
    ACCESS,
    /** No policy allows the step. */
    NONE,
    /** The check couldn't finish. */
    CHECK,
    /** A door refused the call for who was asking. */
    DOOR;

    /**
     * Who decided, from the ids that decided (rule ids, or the basis when no rule matched): a check that didn't
     * finish, no policy, an administrator's policy (also beside the gateway's own rules, as the step list reads it),
     * or the gateway's own rules.
     *
     * @param ids the deciding ids, or the basis; empty or null when none is known
     */
    public static RuleKind of(List<String> ids) {
        if (ids == null || ids.isEmpty() || ids.equals(List.of("DEFAULT_DENY")) || ids.equals(List.of("NO_POLICIES"))) {
            return NONE;
        }
        if (ids.equals(List.of("EVAL_ERROR"))) {
            return CHECK;
        }
        return ids.stream().allMatch(IntentRules::isIntentRule) ? REQUEST : ACCESS;
    }

    /**
     * Who asked the person about a step: the gateway's own rules when only they asked, else an administrator's approval
     * policy (also when the check didn't say which rule asked, as the step's card reads it).
     *
     * @param ids the ids of the rules that asked
     */
    public static RuleKind ofAsk(List<String> ids) {
        return ids != null && !ids.isEmpty() && ids.stream().allMatch(IntentRules::isIntentRule) ? REQUEST : ACCESS;
    }

    /**
     * Who decided a step whose policy answer was {@code decision}: a refusal by {@link #of}, an ask by {@link #ofAsk};
     * null for any other answer (no rule stopped or held the step).
     */
    public static RuleKind of(String decision, List<String> ids) {
        if ("DENY".equalsIgnoreCase(decision)) {
            return of(ids);
        }
        return "REQUIRE_APPROVAL".equalsIgnoreCase(decision) ? ofAsk(ids) : null;
    }
}
