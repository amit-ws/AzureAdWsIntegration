package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.intent.setup.DefinitionChange.Kind;
import com.ws.wsAgenticSecurityGateway.intent.setup.DefinitionChange.Result;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Build order step 85: what an admin reads when a prompt, resource or address template changed after its label was
 * approved. It only reads, so a change never turns it into a send; since build order step 88 a step it can't be relied
 * on for asks the person until someone approves it again (before, it was refused).
 */
class LabelUpkeepReasonsTest {

    @Test
    @DisplayName("a changed prompt, resource or template asks the person until someone approves it again, in plain "
            + "words, and never says it is refused or sends anything")
    void readReasons() {
        assertThat(LabelUpkeep.staleReason(new Result(Kind.CHANGED, List.of("arguments"), List.of()), "prompt"))
                .isEqualTo("This prompt changed after its label was approved (arguments): the label no longer "
                        + "applies, so it counts as not reviewed and asks the person until someone approves it "
                        + "again.");
        assertThat(LabelUpkeep.staleReason(new Result(Kind.CHANGED, List.of("uriTemplate"), List.of()),
                "address template")).isEqualTo("This address template changed after its label was approved (address "
                + "template): the label no longer applies, so it counts as not reviewed and asks the person until "
                + "someone approves it again.");
        assertThat(LabelUpkeep.staleReason(new Result(Kind.INPUT_ADDED, List.of("arguments"), List.of(),
                List.of("airport")), "prompt")).isEqualTo("This prompt gained inputs after its label was approved "
                + "(airport), which a request may leave out. The label still applies to requests that leave them "
                + "out; one that uses them asks the person until someone approves the prompt again.");
        assertThat(LabelUpkeep.staleReason(Result.of(Kind.UNCLEAR), "resource")).isEqualTo("This resource changed "
                + "after its label was approved, and the gateway can't tell how: the label no longer applies, so it "
                + "counts as not reviewed and asks the person until someone approves it again.");
        for (String what : List.of("prompt", "resource", "address template")) {
            for (Result r : List.of(new Result(Kind.CHANGED, List.of("mimeType"), List.of()), Result.of(Kind.UNCLEAR),
                    new Result(Kind.INPUT_ADDED, List.of("arguments"), List.of(), List.of("airport")))) {
                assertThat(LabelUpkeep.staleReason(r, what)).as("%s %s", what, r.kind()).doesNotContain("send")
                        .doesNotContain("change something").doesNotContain("refused").contains("asks the person");
            }
        }
    }

    @Test
    @DisplayName("a tool keeps its own words")
    void toolReasons() {
        assertThat(LabelUpkeep.staleReason(new Result(Kind.CHANGED, List.of("inputSchema"), List.of()), "tool"))
                .isEqualTo(String.format(LabelUpkeep.CHANGED_REASON, "tool", "inputs", "tool"));
    }
}
