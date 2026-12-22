package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.intent.setup.DefinitionChange.Kind;
import com.ws.wsAgenticSecurityGateway.intent.setup.DefinitionChange.Result;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Build order step 85: what an admin reads when a prompt, resource or address template changed after its label was
 * approved. It only reads, so a change never turns it into a send: it is refused until someone approves it again.
 */
class LabelUpkeepReasonsTest {

    @Test
    @DisplayName("a changed prompt, resource or template is refused until someone approves it again, in plain words")
    void readReasons() {
        assertThat(LabelUpkeep.staleReason(new Result(Kind.CHANGED, List.of("arguments"), List.of()), "prompt"))
                .isEqualTo("This prompt changed after its label was approved (arguments): the label no longer "
                        + "applies, so it is refused until someone approves it again.");
        assertThat(LabelUpkeep.staleReason(new Result(Kind.CHANGED, List.of("uriTemplate"), List.of()),
                "address template")).isEqualTo("This address template changed after its label was approved (address "
                + "template): the label no longer applies, so it is refused until someone approves it again.");
        assertThat(LabelUpkeep.staleReason(new Result(Kind.INPUT_ADDED, List.of("arguments"), List.of(),
                List.of("airport")), "prompt")).isEqualTo("This prompt gained inputs after its label was approved "
                + "(airport), which a request may leave out. The label still applies to requests that leave them "
                + "out; one that uses them is refused until someone approves the prompt again.");
        assertThat(LabelUpkeep.staleReason(Result.of(Kind.UNCLEAR), "resource")).isEqualTo("This resource changed "
                + "after its label was approved, and the gateway can't tell how: the label no longer applies, so it is "
                + "refused until someone approves it again.");
        for (String what : List.of("prompt", "resource", "address template")) {
            assertThat(LabelUpkeep.staleReason(new Result(Kind.CHANGED, List.of("mimeType"), List.of()), what))
                    .as(what).doesNotContain("send").doesNotContain("change something");
        }
    }

    @Test
    @DisplayName("a tool keeps its own words")
    void toolReasons() {
        assertThat(LabelUpkeep.staleReason(new Result(Kind.CHANGED, List.of("inputSchema"), List.of()), "tool"))
                .isEqualTo(String.format(LabelUpkeep.CHANGED_REASON, "tool", "inputs", "tool"));
    }
}
