package com.ws.wsAgenticSecurityGateway.intent.model;

import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.util.Arrays;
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

    /**
     * Build order step 83: what a tool's other inputs are for. A call that gives a value to an input the label doesn't
     * understand is asked about (rule 45); a value the label doesn't allow is refused; an input left out asks nothing.
     */
    @Nested
    @DisplayName("every input has a role")
    class InputRoles {

        private ToolLabel quote() {
            return singleTarget().withInputs(Map.of("datatype", LabelRole.IGNORABLE, "limit", LabelRole.PAGE_SIZE,
                    "range", LabelRole.SCOPE, "q", LabelRole.QUERY, "body", LabelRole.PAYLOAD, "region",
                    LabelRole.PINNED, "debug", LabelRole.FORBIDDEN, "other", LabelRole.TARGET, "set",
                    LabelRole.NEW_VALUE, "team", LabelRole.AUDIENCE), Map.of("region", "EU"),
                    Map.of("range", ScopeSet.of(List.of("1y", "5y"))));
        }

        @Test
        @DisplayName("inputs that shape a read or carry content are understood; the checked inputs always are")
        void understood() {
            Map<String, Object> call = args("symbol", "AAA", "datatype", "json", "limit", 5, "range", "1y", "q",
                    "earnings", "body", "text");
            assertThat(quote().uncovered(call)).isEmpty();
            assertThat(quote().notAllowed(call)).isEmpty();
            assertThat(order().uncovered(args("symbol", "AAA", "side", "BUY", "qty", 3))).isEmpty();
            assertThat(send().uncovered(args("recipient", "a@b.example"))).isEmpty();
        }

        @Test
        @DisplayName("an input with no role, or a role no check reads on it, is uncovered, in name order")
        void uncovered() {
            Map<String, Object> call = args("symbol", "AAA", "zeta", 1, "other", "BBB", "set", "x", "team", "ops",
                    "alpha", "y");
            assertThat(quote().uncovered(call)).containsExactly("alpha", "other", "set", "team", "zeta");
            assertThat(singleTarget().uncovered(args("symbol", "AAA", "extra", true))).containsExactly("extra");
        }

        @Test
        @DisplayName("an input left out, or given null, asks nothing: a new optional input keeps calls working")
        void leftOut() {
            Map<String, Object> call = args("symbol", "AAA", "alpha", null);
            assertThat(quote().uncovered(call)).isEmpty();
            assertThat(quote().uncovered(null)).isEmpty();
            assertThat(quote().notAllowed(null)).isEmpty();
            assertThat(quote().notAllowed(args("debug", null, "region", null))).isEmpty();
        }

        @Test
        @DisplayName("a never-used input is refused with any value; a fixed input only with another value")
        void notAllowed() {
            assertThat(quote().notAllowed(args("debug", false))).containsExactly("debug");
            assertThat(quote().notAllowed(args("debug", ""))).containsExactly("debug");
            assertThat(quote().notAllowed(args("region", "US", "debug", 1))).containsExactly("debug", "region");
            assertThat(quote().notAllowed(args("region", " EU "))).isEmpty();
            assertThat(quote().notAllowed(args("region", "eu"))).containsExactly("region");
            assertThat(quote().uncovered(args("region", "US", "debug", 1))).isEmpty();
        }

        @Test
        @DisplayName("a fixed number matches as plain text: 2, 2.0 and 2.00 are one value")
        void pinnedNumber() {
            ToolLabel l = singleTarget().withInputs(Map.of("n", LabelRole.PINNED), Map.of("n", "2"));
            assertThat(l.notAllowed(args("n", 2))).isEmpty();
            assertThat(l.notAllowed(args("n", 2.0))).isEmpty();
            assertThat(l.notAllowed(args("n", 2L))).isEmpty();
            assertThat(l.notAllowed(args("n", 3))).containsExactly("n");
            assertThat(l.notAllowed(args("n", List.of(2)))).containsExactly("n");
        }

        @Test
        @DisplayName("a role for a checked input is dropped: the check's job is its role; a fixed value needs PINNED")
        void kept() {
            ToolLabel l = order().withInputs(Map.of("side", LabelRole.IGNORABLE, "qty", LabelRole.PAGE_SIZE, "note",
                    LabelRole.PAYLOAD, "mode", LabelRole.SCOPE), Map.of("mode", "x", "note", "y", "gone", "z"));
            assertThat(l.inputs()).containsOnlyKeys("mode", "note");
            assertThat(l.pinned()).isEmpty();
            assertThat(l.role("side")).isEqualTo(LabelRole.ACTION);
            assertThat(l.role("qty")).isEqualTo(LabelRole.QUANTITY);
            assertThat(l.role("symbol")).isEqualTo(LabelRole.TARGET);
            assertThat(send().role("recipient")).isEqualTo(LabelRole.RECIPIENT);
            assertThat(l.role("note")).isEqualTo(LabelRole.PAYLOAD);
            assertThat(l.role("nothing")).isNull();
            assertThat(l.role(null)).isNull();
            Map<String, LabelRole> odd = new HashMap<>();
            odd.put(null, LabelRole.SCOPE);
            odd.put(" ", LabelRole.SCOPE);
            odd.put("x", null);
            Map<String, String> oddPins = new HashMap<>();
            oddPins.put("p", null);
            assertThat(singleTarget().withInputs(odd, oddPins).inputs()).isEmpty();
            assertThat(singleTarget().withInputs(Map.of("p", LabelRole.PINNED), oddPins).pinned()).isEmpty();
            assertThat(singleTarget().withInputs(null, null).inputs()).isEmpty();
        }

        @Test
        @DisplayName("Build order step 84: a scope input passes with a value approved for it or one the request named, "
                + "as written and trimmed; any other value, or not one plain value, is outside its scope")
        void scopes() {
            ToolLabel l = quote();
            assertThat(l.scopeAllows("range", " 5y ", List.of())).isTrue();
            assertThat(l.scopeAllows("range", "10y", List.of())).isFalse();
            assertThat(l.scopeAllows("range", "10y", List.of(" 10y"))).as("named").isTrue();
            assertThat(l.scopeAllows("range", "5Y", List.of())).as("as written").isFalse();
            assertThat(l.scopeAllows("range", List.of("1y"), List.of("1y"))).isFalse();
            assertThat(l.scopeAllows("range", null, List.of())).isFalse();
            assertThat(l.scopeAllows("range", " ", List.of(" "))).isFalse();
            assertThat(l.outsideScope(args("symbol", "AAA", "range", "10y", "zeta", 1), List.of()))
                    .containsExactly("range");
            assertThat(l.uncovered(args("symbol", "AAA", "range", "10y", "zeta", 1), List.of()))
                    .containsExactly("range", "zeta");
            assertThat(l.outsideScope(args("symbol", "AAA", "range", "10y"), List.of("10y"))).isEmpty();
            ToolLabel any = singleTarget().withInputs(Map.of("range", LabelRole.SCOPE), Map.of(),
                    Map.of("range", ScopeSet.ANY));
            assertThat(any.uncovered(args("range", "whatever"))).isEmpty();
            assertThat(any.uncovered(args("range", Map.of("a", 1)))).containsExactly("range");
            ToolLabel none = singleTarget().withInputs(Map.of("range", LabelRole.SCOPE), Map.of());
            assertThat(none.uncovered(args("range", "1y"))).as("no values approved").containsExactly("range");
        }

        @Test
        @DisplayName("Build order step 84: a new value is read with its target by a change, and a group told by a "
                + "send; anywhere else nothing reads them")
        void readWithTheTarget() {
            ToolLabel change = order().withInputs(Map.of("gate", LabelRole.NEW_VALUE, "team", LabelRole.AUDIENCE),
                    Map.of());
            assertThat(change.readsWithTarget(LabelRole.NEW_VALUE)).isTrue();
            assertThat(change.readsWithTarget(LabelRole.AUDIENCE)).isFalse();
            assertThat(change.uncovered(args("symbol", "AAA", "gate", "B12", "team", "ops")))
                    .containsExactly("team");
            ToolLabel notice = new ToolLabel(CapabilityType.TOOL, "notice", ToolEffect.SEND, "flight", false, null,
                    null, null, false, null).withInputs(Map.of("team", LabelRole.AUDIENCE, "gate",
                    LabelRole.NEW_VALUE), Map.of());
            assertThat(notice.readsWithTarget(LabelRole.AUDIENCE)).isTrue();
            assertThat(notice.uncovered(args("flight", "AI202", "team", "CREW", "gate", "B12")))
                    .containsExactly("gate");
            ToolLabel noTarget = new ToolLabel(CapabilityType.TOOL, "notice", ToolEffect.SEND, null, false, null,
                    null, "to", false, null).withInputs(Map.of("team", LabelRole.AUDIENCE), Map.of());
            assertThat(noTarget.readsWithTarget(LabelRole.AUDIENCE)).as("a send to a recipient").isFalse();
            assertThat(change.inputsWith(LabelRole.NEW_VALUE)).containsExactly("gate");
            assertThat(ToolLabel.plainValue(args("gate", " B12 "), "gate")).contains("B12");
            assertThat(ToolLabel.plainValue(args("gate", List.of("B12")), "gate")).isEmpty();
            assertThat(ToolLabel.plainValue(args("gate", 12), "gate")).contains("12");
        }

        @Test
        @DisplayName("the roles can't be changed through the label")
        void unchangeable() {
            ToolLabel l = quote();
            org.assertj.core.api.Assertions.assertThatThrownBy(() -> l.inputs().put("x", LabelRole.SCOPE))
                    .isInstanceOf(UnsupportedOperationException.class);
            org.assertj.core.api.Assertions.assertThatThrownBy(() -> l.pinned().put("x", "y"))
                    .isInstanceOf(UnsupportedOperationException.class);
            assertThat(l.uncovered(args("a", 1)).getClass().getSimpleName()).doesNotContain("ArrayList");
        }

        @Test
        @DisplayName("only query, content, page size and format inputs are understood alone; build order step 84: a "
                + "scope only with approved values")
        void understoodAlone() {
            assertThat(Arrays.stream(LabelRole.values()).filter(LabelRole::understoodAlone))
                    .containsExactlyInAnyOrder(LabelRole.QUERY, LabelRole.PAYLOAD, LabelRole.PAGE_SIZE,
                            LabelRole.IGNORABLE);
        }
    }
}
