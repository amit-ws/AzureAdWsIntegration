package com.ws.wsAgenticSecurityGateway.pdp.service;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/** Custom attribute names starting with "intent" are reserved for the gateway's task facts (piece 7). */
class CustomAttributeServiceReservedNameTest {

    @Test
    @DisplayName("names starting with 'intent', in any case, are refused with a plain reason; others are fine")
    void reservedNames() {
        assertThat(CustomAttributeService.reservedNameError("intentTaskValid"))
                .isEqualTo("attributeName can't start with \"intent\": those names are reserved by the gateway");
        assertThat(CustomAttributeService.reservedNameError("IntentX")).isNotNull();
        assertThat(CustomAttributeService.reservedNameError("INTENT")).isNotNull();
        assertThat(CustomAttributeService.reservedNameError("riskScore")).isNull();
        assertThat(CustomAttributeService.reservedNameError("int")).isNull();
        assertThat(CustomAttributeService.reservedNameError(null)).isNull();
    }
}
