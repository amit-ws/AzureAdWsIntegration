package com.ws.wsAgenticSecurityGateway.pdp.service;

/**
 * Whether a policy id or name belongs to the gateway's own rules (engine plan M6). The policy package asks through this,
 * so it needs no import of the code that writes those rules.
 */
@FunctionalInterface
public interface SystemRulePredicate {

    /** No rule is the gateway's own. */
    SystemRulePredicate NONE = ref -> false;

    /** True when {@code ref} is the id of one of the gateway's own rules, or starts the way their ids do. */
    boolean isSystemRule(String ref);
}
