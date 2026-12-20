package com.ws.wsAgenticSecurityGateway.intent.report;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The Runs page names who decided each step (build order step 53) the way the person's screens and the Audit page do;
 * a step an earlier answer decided names nobody.
 */
class RunTextsRuleKindTest {

    @Test
    @DisplayName("refusals and asks name who decided; allowed steps and earlier answers name nobody")
    void whoDecided() {
        assertThat(RunTexts.ruleKind("DENY", List.of("intent-off-task"))).isEqualTo("REQUEST");
        assertThat(RunTexts.ruleKind("DENY", List.of("p-finance-7"))).isEqualTo("ACCESS");
        assertThat(RunTexts.ruleKind("DENY", List.of())).isEqualTo("NONE");
        assertThat(RunTexts.ruleKind("DENY", null)).isEqualTo("NONE");
        assertThat(RunTexts.ruleKind("DENY", List.of("EVAL_ERROR"))).isEqualTo("CHECK");
        assertThat(RunTexts.ruleKind("REQUIRE_APPROVAL", List.of("intent-any-send"))).isEqualTo("REQUEST");
        assertThat(RunTexts.ruleKind("REQUIRE_APPROVAL", List.of("p-ask-orders"))).isEqualTo("ACCESS");
        assertThat(RunTexts.ruleKind("ALLOW", List.of("p-allow"))).isNull();
        assertThat(RunTexts.ruleKind(null, List.of())).isNull();
        assertThat(RunTexts.ruleKind("DENY", List.of(RunSteps.ONCE_ONLY))).as("an earlier answer decided").isNull();
    }
}
