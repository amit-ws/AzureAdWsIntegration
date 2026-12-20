package com.ws.wsAgenticSecurityGateway.orchestration;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A call running now is handed to the in-flight page with its inputs hidden (build order step 58): names and kinds,
 * never values, cut at the page's limit.
 */
class HopOrchestratorInFlightInputsTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    @Test
    @DisplayName("inputs are handed over hidden: each input's name with what it was, never its value")
    void hidden() {
        ObjectNode args = JSON.createObjectNode().put("symbol", "MSFT").put("to", "someone@example.org").put("qty", 10);
        String shown = HopOrchestrator.inFlightInputs(args);
        assertThat(shown).doesNotContain("MSFT", "someone").contains("\"symbol\":{\"hidden\":\"text\",\"size\":4}")
                .contains("\"qty\":{\"hidden\":\"number\"}");
        assertThat(shown).doesNotContain("match"); // the page has no use for a match
    }

    @Test
    @DisplayName("many inputs are cut at 2000 characters, still hidden")
    void cut() {
        ObjectNode args = JSON.createObjectNode();
        for (int i = 0; i < 200; i++) {
            args.put("field_" + i, "secret-value-" + i);
        }
        String shown = HopOrchestrator.inFlightInputs(args);
        assertThat(shown).hasSize(2003).endsWith("...").doesNotContain("secret-value");
    }
}
