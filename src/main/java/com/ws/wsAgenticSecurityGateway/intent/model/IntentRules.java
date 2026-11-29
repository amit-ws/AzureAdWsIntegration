package com.ws.wsAgenticSecurityGateway.intent.model;

/**
 * Policy ids the gateway's own intent rules use (intent-authZ MVP). The rules themselves come in piece 12; the ids are
 * fixed here so a hold can tell an intent rule's "ask" from an administrator's own approval rule.
 *
 * <p>Why it matters: the engine only answers "ask a person". When the call budget is reached and an administrator's
 * approval rule also matched, the step must be held as that action (card POLICY), never turned into the generic
 * "needs more lookups, continue?" question, or one Continue click would approve an action the person never saw.
 */
public final class IntentRules {

    /** Every intent rule id starts with this. Administrators' own rules must not (piece 12 reserves it). */
    public static final String PREFIX = "intent-";

    /** The call-budget rule: asks "this request needs more lookups, continue?" when the allowance is used up. */
    public static final String CALL_BUDGET = "intent-call-budget";

    private IntentRules() {
    }

    /** Whether a policy id belongs to one of the gateway's own intent rules. */
    public static boolean isIntentRule(String policyId) {
        return policyId != null && policyId.startsWith(PREFIX);
    }
}
