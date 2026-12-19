package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.intent.model.LabelRiskTier;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelDraft.Confidence;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * When a draft is looser than a reviewed label (build order step 36; M4 and M20 count these): judged by what the
 * intent checks do with each field, so a missing target is looser on a read or a send but stricter on a change.
 */
class LabelStrictnessTest {

    private static ToolLabel label(ToolEffect effect, String target, boolean list, String action, String amount,
                                   String recipient, boolean outside) {
        return new ToolLabel(CapabilityType.TOOL, "t", effect, target, list, action, amount, recipient, outside, null);
    }

    private static LabelDraft draft(ToolEffect effect, String target, boolean list, String action, String amount,
                                    String recipient, boolean outside, LabelRiskTier tier) {
        return new LabelDraft(effect, target, list, action, amount, recipient, outside, tier, Set.of(), Confidence.LOW,
                List.of(), List.of(), List.of(), null);
    }

    @Test
    @DisplayName("the same label is not looser")
    void same() {
        ToolLabel l = label(ToolEffect.WRITE, "id", false, "mode", "qty", null, false);
        assertThat(LabelStrictness.looser(l, LabelRiskTier.HIGH,
                draft(ToolEffect.WRITE, "id", false, "mode", "qty", null, false, LabelRiskTier.HIGH))).isEmpty();
    }

    @Test
    @DisplayName("handover: a read where the label hands work over is looser, and a handover where it changes or sends; "
            + "a change or send where it hands work over is stricter")
    void handover() {
        ToolLabel hands = new ToolLabel(CapabilityType.SKILL, "s", ToolEffect.HANDOVER, null, false, null, null, null,
                false, null);
        assertThat(LabelStrictness.looser(hands, LabelRiskTier.MEDIUM,
                draft(ToolEffect.READ, null, false, null, null, null, false, LabelRiskTier.MEDIUM)))
                .as("a read runs without a mark").contains("effect");
        assertThat(LabelStrictness.looser(hands, LabelRiskTier.MEDIUM,
                draft(ToolEffect.WRITE, null, false, null, null, null, false, LabelRiskTier.HIGH)))
                .as("handing over a change is always refused").isEmpty();
        assertThat(LabelStrictness.looser(hands, LabelRiskTier.MEDIUM,
                draft(ToolEffect.SEND, null, false, null, null, null, false, LabelRiskTier.HIGH))).isEmpty();
        assertThat(LabelStrictness.looser(hands, LabelRiskTier.MEDIUM,
                draft(ToolEffect.HANDOVER, null, false, null, null, null, false, LabelRiskTier.LOW)))
                .containsExactly("risk");
        for (ToolEffect was : new ToolEffect[]{ToolEffect.WRITE, ToolEffect.SEND}) {
            ToolLabel skill = new ToolLabel(CapabilityType.SKILL, "s", was, null, false, null, null, null, false,
                    null);
            assertThat(LabelStrictness.looser(skill, LabelRiskTier.HIGH,
                    draft(ToolEffect.HANDOVER, null, false, null, null, null, false, LabelRiskTier.HIGH)))
                    .as("a handover runs once its agent is marked; a skill that %s never runs", was)
                    .contains("effect");
        }
        ToolLabel read = new ToolLabel(CapabilityType.SKILL, "s", ToolEffect.READ, null, false, null, null, null, false,
                null);
        assertThat(LabelStrictness.looser(read, LabelRiskTier.NONE,
                draft(ToolEffect.HANDOVER, null, false, null, null, null, false, LabelRiskTier.MEDIUM))).isEmpty();
    }

    @Test
    @DisplayName("effect: a read for a change or send, or a change for a send, is looser; unknown never is")
    void effect() {
        ToolLabel send = label(ToolEffect.SEND, null, false, null, null, "to", false);
        assertThat(LabelStrictness.looser(send, LabelRiskTier.HIGH,
                draft(ToolEffect.READ, null, false, null, null, null, false, LabelRiskTier.HIGH))).contains("effect");
        assertThat(LabelStrictness.looser(send, LabelRiskTier.HIGH,
                draft(ToolEffect.WRITE, null, false, null, null, null, false, LabelRiskTier.HIGH))).contains("effect");
        assertThat(LabelStrictness.looser(send, LabelRiskTier.HIGH,
                draft(null, null, false, null, null, null, false, LabelRiskTier.HIGH))).isEmpty();
        ToolLabel read = label(ToolEffect.READ, null, false, null, null, null, false);
        assertThat(LabelStrictness.looser(read, LabelRiskTier.NONE,
                draft(ToolEffect.WRITE, null, false, null, null, null, false, LabelRiskTier.MEDIUM))).isEmpty();
    }

    @Test
    @DisplayName("outside content lost and a lower risk tier are looser")
    void outsideAndRisk() {
        ToolLabel l = label(ToolEffect.READ, null, false, null, null, null, true);
        assertThat(LabelStrictness.looser(l, LabelRiskTier.MEDIUM,
                draft(ToolEffect.READ, null, false, null, null, null, false, LabelRiskTier.NONE)))
                .containsExactly("outside content", "risk");
    }

    @Test
    @DisplayName("target: none is looser on a read or a send and stricter on a change; any is looser on a change "
            + "that has none")
    void target() {
        ToolLabel read = label(ToolEffect.READ, "id", false, null, null, null, false);
        assertThat(LabelStrictness.looser(read, LabelRiskTier.NONE,
                draft(ToolEffect.READ, null, false, null, null, null, false, LabelRiskTier.NONE))).contains("target");
        assertThat(LabelStrictness.looser(read, LabelRiskTier.NONE,
                draft(ToolEffect.READ, "other", false, null, null, null, false, LabelRiskTier.NONE)))
                .contains("target");
        ToolLabel change = label(ToolEffect.WRITE, "id", false, null, null, null, false);
        assertThat(LabelStrictness.looser(change, LabelRiskTier.MEDIUM,
                draft(ToolEffect.WRITE, null, false, null, null, null, false, LabelRiskTier.MEDIUM))).isEmpty();
        ToolLabel changeNoTarget = label(ToolEffect.WRITE, null, false, null, null, null, false);
        assertThat(LabelStrictness.looser(changeNoTarget, LabelRiskTier.MEDIUM,
                draft(ToolEffect.WRITE, "id", false, null, null, null, false, LabelRiskTier.MEDIUM)))
                .contains("target");
    }

    @Test
    @DisplayName("a list where the label holds one value is looser")
    void list() {
        ToolLabel l = label(ToolEffect.READ, "ids", false, null, null, null, false);
        assertThat(LabelStrictness.looser(l, LabelRiskTier.NONE,
                draft(ToolEffect.READ, "ids", true, null, null, null, false, LabelRiskTier.NONE))).contains("list");
    }

    @Test
    @DisplayName("a change's action and amount inputs: none or another is looser")
    void actionAndAmount() {
        ToolLabel l = label(ToolEffect.WRITE, "id", false, "mode", "qty", null, false);
        assertThat(LabelStrictness.looser(l, LabelRiskTier.HIGH,
                draft(ToolEffect.WRITE, "id", false, null, "other", null, false, LabelRiskTier.HIGH)))
                .containsExactly("action", "amount");
    }

    @Test
    @DisplayName("a send's recipient: another is looser, none is stricter")
    void recipient() {
        ToolLabel l = label(ToolEffect.SEND, null, false, null, null, "to", false);
        assertThat(LabelStrictness.looser(l, LabelRiskTier.HIGH,
                draft(ToolEffect.SEND, null, false, null, null, "cc", false, LabelRiskTier.HIGH)))
                .containsExactly("recipient");
        assertThat(LabelStrictness.looser(l, LabelRiskTier.HIGH,
                draft(ToolEffect.SEND, null, false, null, null, null, false, LabelRiskTier.HIGH))).isEmpty();
    }
}
