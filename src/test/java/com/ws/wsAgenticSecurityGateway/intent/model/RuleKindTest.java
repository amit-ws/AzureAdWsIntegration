package com.ws.wsAgenticSecurityGateway.intent.model;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Who decided a step (build order step 53), the same way on every screen: the gateway's own rules about the request, an
 * administrator's policy, no policy, a check that didn't finish, or the door.
 */
class RuleKindTest {

    @Test
    @DisplayName("a refusal: no policy, a check that didn't finish, the request's own rules, or an administrator's")
    void refusals() {
        assertThat(RuleKind.of((List<String>) null)).isEqualTo(RuleKind.NONE);
        assertThat(RuleKind.of(List.of())).isEqualTo(RuleKind.NONE);
        assertThat(RuleKind.of(List.of("DEFAULT_DENY"))).isEqualTo(RuleKind.NONE);
        assertThat(RuleKind.of(List.of("NO_POLICIES"))).isEqualTo(RuleKind.NONE);
        assertThat(RuleKind.of(List.of("EVAL_ERROR"))).isEqualTo(RuleKind.CHECK);
        assertThat(RuleKind.of(List.of("intent-off-task"))).isEqualTo(RuleKind.REQUEST);
        assertThat(RuleKind.of(List.of("intent-off-task", "intent-loop"))).isEqualTo(RuleKind.REQUEST);
        assertThat(RuleKind.of(List.of("p-finance-7"))).isEqualTo(RuleKind.ACCESS);
        assertThat(RuleKind.of(List.of("intent-off-task", "p-finance-7"))).as("beside an administrator's policy")
                .isEqualTo(RuleKind.ACCESS);
        assertThat(RuleKind.of(List.of("intent-off-task", "DEFAULT_DENY"))).isEqualTo(RuleKind.ACCESS);
    }

    @Test
    @DisplayName("an ask: the request's own rules only when only they asked, else an approval rule")
    void asks() {
        assertThat(RuleKind.ofAsk(List.of("intent-any-send"))).isEqualTo(RuleKind.REQUEST);
        assertThat(RuleKind.ofAsk(List.of("intent-any-send", "intent-call-budget"))).isEqualTo(RuleKind.REQUEST);
        assertThat(RuleKind.ofAsk(List.of("p-ask-orders"))).isEqualTo(RuleKind.ACCESS);
        assertThat(RuleKind.ofAsk(List.of("intent-any-send", "p-ask-orders"))).isEqualTo(RuleKind.ACCESS);
        assertThat(RuleKind.ofAsk(List.of())).as("no rule named").isEqualTo(RuleKind.ACCESS);
        assertThat(RuleKind.ofAsk(null)).isEqualTo(RuleKind.ACCESS);
    }

    @Test
    @DisplayName("by the policy answer: a refusal or an ask is said, any other answer decided nothing")
    void byAnswer() {
        assertThat(RuleKind.of("DENY", List.of("intent-off-task"))).isEqualTo(RuleKind.REQUEST);
        assertThat(RuleKind.of("deny", List.of("EVAL_ERROR"))).isEqualTo(RuleKind.CHECK);
        assertThat(RuleKind.of("REQUIRE_APPROVAL", List.of("p-ask-orders"))).isEqualTo(RuleKind.ACCESS);
        assertThat(RuleKind.of("REQUIRE_APPROVAL", List.of("intent-any-send"))).isEqualTo(RuleKind.REQUEST);
        assertThat(RuleKind.of("ALLOW", List.of("p-allow-orders"))).isNull();
        assertThat(RuleKind.of((String) null, List.of("p-allow-orders"))).isNull();
        assertThat(RuleKind.of("SOMETHING_NEW", List.of())).isNull();
    }
}
