package com.ws.wsAgenticSecurityGateway.pdp.service;

import com.ws.wsAgenticSecurityGateway.intent.service.IntentValueNames;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Custom attribute names the gateway keeps for its own values: the built-in context names in any case, and names
 * starting with "intent" (engine plan M1, item 7).
 */
class CustomAttributeServiceReservedNameTest {

    private static final List<PolicyValueNames> SOURCES = List.of(new IntentValueNames());

    private static final String C1 = "This name is used by the gateway for its own value, so it can't be a custom "
            + "attribute. Choose another name.";

    @Test
    @DisplayName("names starting with 'intent', in any case, are refused with a plain reason; others are fine")
    void intentNames() {
        assertThat(CustomAttributeService.reservedNameError("intentTaskValid", SOURCES)).isEqualTo(C1);
        assertThat(CustomAttributeService.reservedNameError("IntentX", SOURCES)).isEqualTo(C1);
        assertThat(CustomAttributeService.reservedNameError("INTENT", SOURCES)).isEqualTo(C1);
        assertThat(CustomAttributeService.reservedNameError("riskScore", SOURCES)).isNull();
        assertThat(CustomAttributeService.reservedNameError("int", SOURCES)).isNull();
        assertThat(CustomAttributeService.reservedNameError(null, SOURCES)).isNull();
    }

    @Test
    @DisplayName("every built-in context name is refused, in any case, so look-alikes can't confuse")
    void builtInNames() {
        for (String name : CedarPolicyEngine.CONTEXT_NAMES) {
            assertThat(CustomAttributeService.reservedNameError(name, SOURCES)).as(name).isEqualTo(C1);
            assertThat(CustomAttributeService.reservedNameError(name.toUpperCase(), SOURCES)).as(name).isEqualTo(C1);
        }
        assertThat(CedarPolicyEngine.CONTEXT_NAMES).hasSize(18);
        assertThat(CustomAttributeService.reservedNameError("rootverified", SOURCES)).isEqualTo(C1);
        assertThat(CustomAttributeService.reservedNameError("hours", SOURCES)).isNull();
        assertThat(CustomAttributeService.reservedNameError("region", SOURCES)).isNull();
    }

    @Test
    @DisplayName("a name is kept for request values only by a source that declares them; the built-in names always")
    void keptBySource() {
        assertThat(CustomAttributeService.reservedNameError("intentTaskValid", List.of())).isNull();
        assertThat(CustomAttributeService.reservedNameError("hour", List.of())).isEqualTo(C1);
    }
}
