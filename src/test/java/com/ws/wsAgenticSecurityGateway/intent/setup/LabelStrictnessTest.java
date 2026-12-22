package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.intent.model.LabelRiskTier;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRole;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.model.ScopeSet;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelDraft.Confidence;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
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
    @DisplayName("Build order step 83: a role that lets a value through an input the label asks about or refuses is "
            + "looser; the same roles, stricter ones, and inputs either label's checks read are not")
    void inputs() {
        ToolLabel none = label(ToolEffect.READ, "symbol", false, null, null, null, false);
        LabelDraft read = draft(ToolEffect.READ, "symbol", false, null, null, null, false, LabelRiskTier.NONE);
        Map<String, String> noValues = Map.of();
        assertThat(LabelStrictness.looser(none, LabelRiskTier.NONE, read, Map.of(), noValues)).isEmpty();
        assertThat(LabelStrictness.looser(none, LabelRiskTier.NONE, read, Map.of("datatype", LabelRole.IGNORABLE),
                noValues)).as("an input that asked now passes").containsExactly("inputs");
        assertThat(LabelStrictness.looser(none, LabelRiskTier.NONE, read, Map.of("sort", LabelRole.PINNED),
                Map.of("sort", "LATEST"))).as("a fixed value passes where every value asked").containsExactly("inputs");
        assertThat(LabelStrictness.looser(none, LabelRiskTier.NONE, read, Map.of("to", LabelRole.RECIPIENT,
                "x", LabelRole.NEW_VALUE, "y", LabelRole.FORBIDDEN), noValues))
                .as("a role no check reads still asks; ruling out is stricter").isEmpty();
        assertThat(LabelStrictness.looser(none, LabelRiskTier.NONE, read, Map.of("symbol", LabelRole.SCOPE),
                noValues)).as("the input the checks read is judged as the target").isEmpty();
        // The old form, used where roles always come from the draft, never says "inputs".
        assertThat(LabelStrictness.looser(none, LabelRiskTier.NONE, read)).isEmpty();
        assertThat(LabelStrictness.looser(none, LabelRiskTier.NONE,
                draft(null, null, false, null, null, null, false, null), Map.of("datatype", LabelRole.IGNORABLE),
                noValues)).as("a draft that says nothing is checked as unreviewed").isEmpty();

        ToolLabel roles = none.withInputs(Map.of("datatype", LabelRole.IGNORABLE, "to", LabelRole.RECIPIENT,
                "sort", LabelRole.PINNED, "limit", LabelRole.FORBIDDEN), Map.of("sort", "LATEST"));
        Map<String, LabelRole> same = Map.of("datatype", LabelRole.SCOPE, "to", LabelRole.RECIPIENT, "sort",
                LabelRole.PINNED, "limit", LabelRole.FORBIDDEN);
        assertThat(LabelStrictness.looser(roles, LabelRiskTier.NONE, read, same, Map.of("sort", "LATEST")))
                .as("one understood role for another").isEmpty();
        assertThat(LabelStrictness.looser(roles, LabelRiskTier.NONE, read, Map.of("datatype", LabelRole.SCOPE,
                "to", LabelRole.PAYLOAD, "sort", LabelRole.PINNED, "limit", LabelRole.FORBIDDEN),
                Map.of("sort", "LATEST"))).as("a recipient that asked now passes").containsExactly("inputs");
        assertThat(LabelStrictness.looser(roles, LabelRiskTier.NONE, read, Map.of("datatype", LabelRole.SCOPE,
                "to", LabelRole.RECIPIENT, "sort", LabelRole.PINNED), Map.of("sort", "LATEST")))
                .as("a ruled-out input left out").containsExactly("inputs");
        assertThat(LabelStrictness.looser(roles, LabelRiskTier.NONE, read, Map.of("datatype", LabelRole.SCOPE,
                "to", LabelRole.RECIPIENT, "sort", LabelRole.PINNED, "limit", LabelRole.FORBIDDEN),
                Map.of("sort", "RELEVANCE"))).as("another fixed value").containsExactly("inputs");
        assertThat(LabelStrictness.looser(roles, LabelRiskTier.NONE, read, Map.of("datatype", LabelRole.SCOPE,
                "to", LabelRole.RECIPIENT, "sort", LabelRole.SCOPE, "limit", LabelRole.FORBIDDEN), noValues))
                .as("a fixed input freed").containsExactly("inputs");
        assertThat(LabelStrictness.looser(roles, LabelRiskTier.NONE, read, Map.of("datatype", LabelRole.SCOPE,
                "to", LabelRole.RECIPIENT, "sort", LabelRole.FORBIDDEN, "limit", LabelRole.FORBIDDEN), noValues))
                .as("a fixed input ruled out is stricter").isEmpty();
        assertThat(LabelStrictness.looser(roles, LabelRiskTier.NONE,
                draft(ToolEffect.READ, "limit", false, null, null, null, false, LabelRiskTier.NONE), same,
                Map.of("sort", "LATEST"))).as("a ruled-out input made the target lets values through")
                .containsExactly("target", "inputs");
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

    @Test
    @DisplayName("Build order step 84: a scope input's approved values are looser when they let through a value the "
            + "label in force asks about; the same values, fewer, or none are not")
    void scope() {
        ToolLabel reviewed = label(ToolEffect.READ, "symbol", false, null, null, null, false)
                .withInputs(Map.of("range", LabelRole.SCOPE), Map.of(), Map.of("range", ScopeSet.of(List.of("1y"))));
        LabelDraft read = draft(ToolEffect.READ, "symbol", false, null, null, null, false, LabelRiskTier.NONE);
        Map<String, LabelRole> scope = Map.of("range", LabelRole.SCOPE);
        assertThat(LabelStrictness.looser(reviewed, LabelRiskTier.NONE, read, scope, Map.of(),
                Map.of("range", ScopeSet.of(List.of("1y"))))).isEmpty();
        assertThat(LabelStrictness.looser(reviewed, LabelRiskTier.NONE, read, scope, Map.of(), Map.of()))
                .as("no values approved: every value asks").isEmpty();
        assertThat(LabelStrictness.looser(reviewed, LabelRiskTier.NONE, read, scope, Map.of(),
                Map.of("range", ScopeSet.of(List.of("1y", "5y"))))).containsExactly("scope");
        assertThat(LabelStrictness.looser(reviewed, LabelRiskTier.NONE, read, scope, Map.of(),
                Map.of("range", ScopeSet.ANY))).containsExactly("scope");
        assertThat(LabelStrictness.looser(reviewed, LabelRiskTier.NONE, read, Map.of("range", LabelRole.IGNORABLE),
                Map.of())).as("a scope input now read as changing nothing").containsExactly("inputs");

        ToolLabel any = reviewed.withInputs(scope, Map.of(), Map.of("range", ScopeSet.ANY));
        assertThat(LabelStrictness.looser(any, LabelRiskTier.NONE, read, scope, Map.of(),
                Map.of("range", ScopeSet.ANY))).as("any value, as before").isEmpty();
        ToolLabel bare = label(ToolEffect.READ, "symbol", false, null, null, null, false);
        assertThat(LabelStrictness.looser(bare, LabelRiskTier.NONE, read, scope, Map.of(),
                Map.of("range", ScopeSet.of(List.of("1y"))))).as("an input with no role now passes values")
                .containsExactly("inputs");
        assertThat(LabelStrictness.looser(bare, LabelRiskTier.NONE, read, scope, Map.of(), Map.of()))
                .as("a scope with no values approved lets nothing through").isEmpty();
    }
}
