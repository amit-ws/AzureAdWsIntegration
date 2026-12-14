package com.ws.wsAgenticSecurityGateway.intent.model;

import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Reading the labelled inputs out of a live call's arguments (intent-authZ MVP, piece 2). The label says
 * <em>which</em> argument holds the target, side, quantity or recipient; these readers pull the values out the
 * same way for every tool, so later checks never parse arguments themselves.
 */
class ToolLabelTest {

    private static ToolLabel singleTarget() {
        return new ToolLabel(CapabilityType.TOOL, "srv_quote", ToolEffect.READ,
                "symbol", false, null, null, null, false, null);
    }

    private static ToolLabel listTarget() {
        return new ToolLabel(CapabilityType.TOOL, "srv_news", ToolEffect.READ,
                "tickers", true, null, null, null, true, null);
    }

    private static ToolLabel order() {
        return new ToolLabel(CapabilityType.TOOL, "srv_order", ToolEffect.WRITE,
                "symbol", false, "side", "qty", null, false, null);
    }

    private static ToolLabel send() {
        return new ToolLabel(CapabilityType.TOOL, "srv_send", ToolEffect.SEND,
                null, false, null, null, "recipient", false, null);
    }

    private static Map<String, Object> args(Object... kv) {
        Map<String, Object> m = new HashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            m.put((String) kv[i], kv[i + 1]);
        }
        return m;
    }

    @Test
    @DisplayName("single target: the value, trimmed")
    void singleTarget_trimmed() {
        assertThat(singleTarget().targets(args("symbol", "  XYZ "))).containsExactly("XYZ");
    }

    @Test
    @DisplayName("single target holding a comma is kept whole, so it can never match a task target by accident")
    void singleTarget_commaKeptWhole() {
        assertThat(singleTarget().targets(args("symbol", "AAA,BBB"))).containsExactly("AAA,BBB");
    }

    @Test
    @DisplayName("list target: split on commas, each item trimmed, empty items dropped")
    void listTarget_splitTrimmedEmptiesDropped() {
        assertThat(listTarget().targets(args("tickers", " AAA, BBB ,,CCC , "))).containsExactly("AAA", "BBB", "CCC");
    }

    @Test
    @DisplayName("a JSON array value gives one target per element, whatever the label says")
    void arrayValue_onePerElement() {
        assertThat(listTarget().targets(args("tickers", List.of("AAA", " BBB ", "")))).containsExactly("AAA", "BBB");
        assertThat(singleTarget().targets(args("symbol", List.of("AAA", "BBB")))).containsExactly("AAA", "BBB");
    }

    @Test
    @DisplayName("list label: commas inside array elements are split too, so no element can hide extra targets")
    void listLabel_arrayElementsSplitOnCommas() {
        assertThat(listTarget().targets(args("tickers", List.of("AAA,BBB", " CCC , DDD", ""))))
                .containsExactly("AAA", "BBB", "CCC", "DDD");
    }

    @Test
    @DisplayName("single-value label: an array element holding a comma is kept whole (never matches by accident)")
    void singleLabel_arrayElementCommaKeptWhole() {
        assertThat(singleTarget().targets(args("symbol", List.of("AAA,BBB")))).containsExactly("AAA,BBB");
    }

    @Test
    @DisplayName("labelledArguments lists every argument the label names, in role order")
    void labelledArguments() {
        assertThat(order().labelledArguments()).containsExactly("symbol", "side", "qty");
        assertThat(send().labelledArguments()).containsExactly("recipient");
        assertThat(singleTarget().labelledArguments()).containsExactly("symbol");
        assertThat(new ToolLabel(CapabilityType.SKILL, "a.b", ToolEffect.READ,
                null, false, null, null, null, false, null).labelledArguments()).isEmpty();
    }

    @Test
    @DisplayName("target absent, blank, or arguments missing entirely → no targets")
    void absentTarget_empty() {
        assertThat(listTarget().targets(args("sort", "LATEST"))).isEmpty();
        assertThat(listTarget().targets(args("tickers", "   "))).isEmpty();
        assertThat(listTarget().targets(null)).isEmpty();
    }

    @Test
    @DisplayName("a label with no target argument never reports targets")
    void noTargetRole_empty() {
        assertThat(send().targets(args("symbol", "AAA", "recipient", "me"))).isEmpty();
    }

    @Test
    @DisplayName("a non-string target value is read as text")
    void numericTarget_asText() {
        assertThat(singleTarget().targets(args("symbol", 42))).containsExactly("42");
    }

    @Test
    @DisplayName("side, quantity and recipient: trimmed text; absent or blank → empty")
    void sideQuantityRecipient() {
        ToolLabel order = order();
        Map<String, Object> call = args("symbol", "AAA", "side", " BUY ", "qty", 10);
        assertThat(order.action(call)).contains("BUY");
        assertThat(order.quantity(call)).contains("10");
        assertThat(order.recipient(call)).isEmpty();

        assertThat(order.action(args("side", "  "))).isEmpty();
        assertThat(order.quantity(args())).isEmpty();
        assertThat(order.action(null)).isEmpty();

        assertThat(send().recipient(args("recipient", " me "))).contains("me");
        assertThat(send().recipient(args("recipient", ""))).isEmpty();
    }

    @Test
    @DisplayName("roles the label does not declare are never read, even if the call carries that argument")
    void undeclaredRoles_neverRead() {
        Map<String, Object> call = args("symbol", "AAA", "side", "SELL", "qty", 500, "recipient", "x@example.com");
        ToolLabel read = singleTarget();
        assertThat(read.action(call)).isEmpty();
        assertThat(read.quantity(call)).isEmpty();
        assertThat(read.recipient(call)).isEmpty();
    }
}
