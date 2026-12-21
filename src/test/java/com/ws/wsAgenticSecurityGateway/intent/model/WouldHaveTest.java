package com.ws.wsAgenticSecurityGateway.intent.model;

import com.ws.wsAgenticSecurityGateway.pdp.dto.PolicyEvaluationResult;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/** What On would have done with a Watch only step (engine plan M0b, step 7), as the records keep it. */
class WouldHaveTest {

    @Test
    @DisplayName("an answer from the second check: decision, rules, reason, time in microseconds, and the projected card")
    void fromTheSecondCheck() {
        WouldHave w = WouldHave.of(PolicyEvaluationResult.requireApproval(Set.of(IntentRules.CHANGE_IN_READ_ONLY), 1L),
                2_500_000L, new WouldHave.Projection(HoldOutcome.Result.HELD, HoldCard.CHANGE_IN_RESEARCH));

        assertThat(w.decision()).isEqualTo("REQUIRE_APPROVAL");
        assertThat(w.decidedBy()).isEqualTo(IntentRules.CHANGE_IN_READ_ONLY);
        assertThat(w.durationMicros()).isEqualTo(2_500);
        assertThat(w.hold()).isEqualTo("HELD");
        assertThat(w.card()).isEqualTo("CHANGE_IN_RESEARCH");

        WouldHave allowed = WouldHave.of(PolicyEvaluationResult.allow(Set.of("permit"), 1L), 0L, null);
        assertThat(allowed.decision()).isEqualTo("ALLOW");
        assertThat(allowed.hold()).isNull();
        assertThat(allowed.card()).isNull();
    }

    @Test
    @DisplayName("no answer (the second check failed): recorded as an error, never as a decision")
    void missingAnswer() {
        WouldHave w = WouldHave.of(null, 1_000L, null);
        assertThat(w.decision()).isEqualTo(WouldHave.ERROR);
        assertThat(w.decidedBy()).isNull();
        assertThat(w.reason()).isEqualTo(WouldHave.CHECK_FAILED);
        assertThat(w.durationMicros()).isEqualTo(1);
        assertThat(WouldHave.evalError(0L)).isEqualTo(new WouldHave(WouldHave.ERROR, null, WouldHave.CHECK_FAILED, 0,
                null, null));
    }

    @Test
    @DisplayName("an earlier answer about the same call: a refusal by the once-only check, said in plain words")
    void earlierAnswer() {
        for (HoldOutcome.Result r : HoldOutcome.Result.values()) {
            WouldHave w = WouldHave.earlierAnswer(new WouldHave.Projection(r, HoldCard.POLICY), 0L);
            assertThat(w.decision()).isEqualTo("DENY");
            assertThat(w.decidedBy()).isEqualTo(WouldHave.ONCE_ONLY_CHECK);
            assertThat(w.hold()).isEqualTo(r.name());
            assertThat(w.card()).isEqualTo("POLICY");
            assertThat(w.reason()).isNotBlank().doesNotContain("intent-").doesNotContain("_");
        }
        assertThat(WouldHave.earlierAnswer(new WouldHave.Projection(HoldOutcome.Result.ALREADY_HANDLED, null), 0L)
                .reason()).contains("already approved and handled");
        assertThat(WouldHave.earlierAnswer(null, 0L).hold()).isNull();
    }

    @Test
    @DisplayName("values are cut to what the records keep; a negative or huge time stays in range")
    void bounds() {
        WouldHave w = new WouldHave("x".repeat(50), "r".repeat(600), "y".repeat(2_000), -5, "h".repeat(40),
                "c".repeat(40));
        assertThat(w.decision()).hasSize(WouldHave.MAX_DECISION);
        assertThat(w.decidedBy()).hasSize(WouldHave.MAX_DECIDED_BY);
        assertThat(w.reason()).hasSize(WouldHave.MAX_REASON);
        assertThat(w.hold()).hasSize(WouldHave.MAX_HOLD);
        assertThat(w.card()).hasSize(WouldHave.MAX_CARD);
        assertThat(w.durationMicros()).isZero();
        assertThat(w.withNanos(Long.MAX_VALUE).durationMicros()).isEqualTo(Integer.MAX_VALUE);
        assertThat(w.withNanos(-1L).durationMicros()).isZero();
        assertThat(w.withNanos(7_000L)).isEqualTo(new WouldHave(w.decision(), w.decidedBy(), w.reason(), 7, w.hold(),
                w.card()));
    }
}
