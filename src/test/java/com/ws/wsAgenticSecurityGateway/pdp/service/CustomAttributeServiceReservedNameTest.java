package com.ws.wsAgenticSecurityGateway.pdp.service;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Custom attribute names the gateway keeps for its own values: the built-in context names in any case, and names
 * starting with "intent" (engine plan M1, item 7).
 */
class CustomAttributeServiceReservedNameTest {

    private static final String C1 = "This name is used by the gateway for its own value, so it can't be a custom "
            + "attribute. Choose another name.";

    @Test
    @DisplayName("names starting with 'intent', in any case, are refused with a plain reason; others are fine")
    void intentNames() {
        assertThat(CustomAttributeService.reservedNameError("intentTaskValid")).isEqualTo(C1);
        assertThat(CustomAttributeService.reservedNameError("IntentX")).isEqualTo(C1);
        assertThat(CustomAttributeService.reservedNameError("INTENT")).isEqualTo(C1);
        assertThat(CustomAttributeService.reservedNameError("riskScore")).isNull();
        assertThat(CustomAttributeService.reservedNameError("int")).isNull();
        assertThat(CustomAttributeService.reservedNameError(null)).isNull();
    }

    @Test
    @DisplayName("every built-in context name is refused, in any case, so look-alikes can't confuse")
    void builtInNames() {
        for (String name : CedarPolicyEngine.CONTEXT_NAMES) {
            assertThat(CustomAttributeService.reservedNameError(name)).as(name).isEqualTo(C1);
            assertThat(CustomAttributeService.reservedNameError(name.toUpperCase())).as(name).isEqualTo(C1);
        }
        assertThat(CedarPolicyEngine.CONTEXT_NAMES).hasSize(18);
        assertThat(CustomAttributeService.reservedNameError("rootverified")).isEqualTo(C1);
        assertThat(CustomAttributeService.reservedNameError("hours")).isNull();
        assertThat(CustomAttributeService.reservedNameError("region")).isNull();
    }
}
