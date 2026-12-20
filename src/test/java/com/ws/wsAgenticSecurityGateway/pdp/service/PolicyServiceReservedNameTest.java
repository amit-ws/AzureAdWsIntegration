package com.ws.wsAgenticSecurityGateway.pdp.service;

import com.ws.wsAgenticSecurityGateway.intent.service.IntentRuleSet;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Policy names and ids starting with "intent-" are the gateway's own (intent-authZ): an administrator's rule may not
 * take one by its name, its @id or its policy id, in any case, or it would be trusted as one of the gateway's rules.
 */
class PolicyServiceReservedNameTest {

    private static final SystemRules RULES = new IntentRuleSet(new CedarPolicyEngine());

    @Test
    @DisplayName("names and ids starting with 'intent-' are refused, in any case; everything else is fine")
    void reserved() {
        assertThat(PolicyService.reservedNameError(RULES, "intent-call-budget", null, null)).contains("reserved");
        assertThat(PolicyService.reservedNameError(RULES, "my rule", "Intent-Call-Budget", null)).contains("reserved");
        assertThat(PolicyService.reservedNameError(RULES, "my rule", null, " INTENT-x")).contains("reserved");
        assertThat(PolicyService.reservedNameError(RULES, "fin-advisor-to-av", "fin-advisor-to-av", null)).isNull();
        assertThat(PolicyService.reservedNameError(RULES, "intentional", "intent", null)).isNull();
        assertThat(PolicyService.reservedNameError(RULES, (String) null, null, null)).isNull();
    }

    @Test
    @DisplayName("without the gateway's own rules, no name is kept for them")
    void noRules() {
        assertThat(PolicyService.reservedNameError((SystemRules) null, "intent-call-budget")).isNull();
    }
}
