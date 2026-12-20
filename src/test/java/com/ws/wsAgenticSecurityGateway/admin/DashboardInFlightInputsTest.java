package com.ws.wsAgenticSecurityGateway.admin;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The calls-running-now page shows a call's inputs hidden (build order step 58): what was handed over hidden is shown
 * as it is, plain inputs are hidden as they're read, a resource's address is shown, and anything else isn't shown.
 */
class DashboardInFlightInputsTest {

    @Test
    @DisplayName("plain inputs are hidden on reading; hidden ones are kept; an address is kept; a cut-short one isn't shown")
    void hiddenInputs() {
        String plain = "{\"symbol\":\"MSFT\",\"quantity\":10}";
        String shown = DashboardController.hiddenInputs(plain);
        assertThat(shown).doesNotContain("MSFT").contains("\"symbol\":{\"hidden\":\"text\",\"size\":4}")
                .contains("\"quantity\":{\"hidden\":\"number\"}");
        assertThat(DashboardController.hiddenInputs(shown)).isEqualTo(shown);
        assertThat(DashboardController.hiddenInputs("market://quotes/daily")).isEqualTo("market://quotes/daily");
        assertThat(DashboardController.hiddenInputs("{\"symbol\":\"MSFT\",\"note\":\"to some")).isEqualTo("(hidden)");
        assertThat(DashboardController.hiddenInputs(null)).isNull();
        assertThat(DashboardController.hiddenInputs("")).isEmpty();
    }
}
