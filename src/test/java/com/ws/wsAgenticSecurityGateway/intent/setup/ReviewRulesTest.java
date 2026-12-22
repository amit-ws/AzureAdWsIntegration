package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.intent.model.LabelRiskTier;
import com.ws.wsAgenticSecurityGateway.intent.model.LabelRole;
import com.ws.wsAgenticSecurityGateway.intent.model.ScopeSet;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * What a label must meet before an admin approves it (build order step 37): a config pack's rules, in plain words, with
 * the two differences an admin review has (a change may be marked low risk; each input named must be the tool's own).
 */
class ReviewRulesTest {

    private static final Set<String> ORDER_INPUTS = Set.of("symbol", "side", "quantity", "notes");
    private static final String PIN = "A".repeat(43);

    private static ReviewRules.Proposed label(ToolEffect effect, LabelRiskTier tier, String target, String action,
                                              String amount, String recipient) {
        return new ReviewRules.Proposed(effect, target, false, action, amount, recipient, false, tier, null);
    }

    @Test
    @DisplayName("Build order step 83: a draft's roles as a label keeps them: a format input counts as one that doesn't "
            + "change what a call does, an input with no role gets none, and only the drafter's own roles are taken")
    void draftedRoles() {
        assertThat(ReviewRules.draftedRoles("[{\"input\":\"datatype\",\"role\":\"FORMAT\",\"required\":false},"
                + "{\"input\":\"limit\",\"role\":\"PAGE_SIZE\"},{\"input\":\"symbol\",\"role\":\"TARGET\"},"
                + "{\"input\":\"tickers\",\"role\":null},{\"input\":\"sort\",\"role\":\"PINNED\"},"
                + "{\"input\":\"x\",\"role\":\"FORBIDDEN\"},{\"input\":\"y\",\"role\":\"IGNORABLE\"},"
                + "{\"input\":\"z\",\"role\":\"scope\"},{\"input\":\"n\",\"role\":7},{\"role\":\"QUERY\"}]"))
                .containsExactlyInAnyOrderEntriesOf(Map.of("datatype", LabelRole.IGNORABLE, "limit",
                        LabelRole.PAGE_SIZE, "symbol", LabelRole.TARGET));
        for (String unreadable : new String[]{null, "", " ", "not json", "{}", "{\"input\":\"a\",\"role\":\"SCOPE\"}",
                "[{\"input\":\"a\",\"role\":\"SCOPE\"}"}) {
            assertThat(ReviewRules.draftedRoles(unreadable)).as("%s", unreadable).isEmpty();
        }
    }

    @Test
    @DisplayName("a good label has no problems, and an admin may mark a change low risk")
    void goodLabels() {
        assertThat(ReviewRules.problems(CapabilityType.TOOL, label(ToolEffect.READ, LabelRiskTier.NONE, "symbol",
                null, null, null), ORDER_INPUTS)).isEmpty();
        assertThat(ReviewRules.problems(CapabilityType.TOOL, label(ToolEffect.WRITE, LabelRiskTier.LOW, "symbol",
                "side", "quantity", null), ORDER_INPUTS)).isEmpty();
        assertThat(ReviewRules.problems(CapabilityType.TOOL, label(ToolEffect.SEND, LabelRiskTier.HIGH, null, null,
                null, "notes"), ORDER_INPUTS)).isEmpty();
        assertThat(ReviewRules.problems(CapabilityType.SKILL, label(ToolEffect.READ, LabelRiskTier.NONE, null, null,
                null, null), Set.of())).isEmpty();
    }

    @Test
    @DisplayName("each problem is said in plain words, and every problem is listed, not just the first")
    void problemsInPlainWords() {
        assertThat(ReviewRules.problems(CapabilityType.TOOL, label(null, null, null, null, null, null), ORDER_INPUTS))
                .containsExactly("Choose what it does: reads only, changes something, or sends something.",
                        "Choose its risk.");
        assertThat(ReviewRules.problems(CapabilityType.TOOL, label(ToolEffect.WRITE, LabelRiskTier.NONE, null, null,
                null, "notes"), ORDER_INPUTS)).containsExactly(
                "A tool that changes something has a risk: choose low, medium or high.",
                "A tool that changes something must name the input it acts on.",
                "A tool that changes something can't name who receives it: a tool that sends is a send.");
        assertThat(ReviewRules.problems(CapabilityType.TOOL, label(ToolEffect.READ, LabelRiskTier.HIGH, "account",
                null, "symbol", null), ORDER_INPUTS)).containsExactly(
                "A tool that only reads has no risk: choose None.",
                "'account' isn't one of its inputs.",
                "A tool that only reads can name only the input it acts on.");
        assertThat(ReviewRules.problems(CapabilityType.TOOL, label(ToolEffect.SEND, LabelRiskTier.MEDIUM, "symbol",
                "symbol", "quantity", null), ORDER_INPUTS)).containsExactly(
                "A tool that sends something is high risk.",
                "'symbol' can play only one role.",
                "A tool that sends something must name the input saying who receives it, or the input it acts on and "
                        + "the input naming the group its server tells.",
                "A tool that sends something can't name which way or how much.");
        assertThat(ReviewRules.problems(CapabilityType.SKILL, label(ToolEffect.READ, LabelRiskTier.NONE, "symbol",
                null, null, null), Set.of("symbol"))).containsExactly(
                "A skill takes free text, so none of its inputs can have a role.");
        ReviewRules.Proposed list = new ReviewRules.Proposed(ToolEffect.READ, null, true, null, null, null, false,
                LabelRiskTier.NONE, "line one\nline two");
        assertThat(ReviewRules.problems(CapabilityType.TOOL, list, ORDER_INPUTS))
                .containsExactly("Choose the input it acts on before marking it as a list.");
        ReviewRules.Proposed longNote = new ReviewRules.Proposed(ToolEffect.READ, null, false, null, null, null,
                false, LabelRiskTier.NONE, "x".repeat(301));
        assertThat(ReviewRules.problems(CapabilityType.TOOL, longNote, ORDER_INPUTS))
                .containsExactly("Keep the note to 300 characters.");
        ReviewRules.Proposed control = new ReviewRules.Proposed(ToolEffect.READ, null, false, null, null, null,
                false, LabelRiskTier.NONE, "bell\u0007");
        assertThat(ReviewRules.problems(CapabilityType.TOOL, control, ORDER_INPUTS))
                .containsExactly("The note can hold plain text and line breaks only.");
    }

    @Test
    @DisplayName("Build order step 85: a prompt, resource or address template is labelled too, but it only reads, so "
            + "its label says reads with no risk and names at most the input it acts on")
    void readOnlyKinds() {
        Set<String> flight = Set.of("flight_number");
        for (CapabilityType type : List.of(CapabilityType.PROMPT, CapabilityType.RESOURCE,
                CapabilityType.RESOURCE_TEMPLATE)) {
            assertThat(ReviewRules.problems(type, label(ToolEffect.READ, LabelRiskTier.NONE, null, null, null, null),
                    Set.of())).as("%s", type).isEmpty();
        }
        assertThat(ReviewRules.problems(CapabilityType.PROMPT, label(ToolEffect.READ, LabelRiskTier.NONE,
                "flight_number", null, null, null), flight)).isEmpty();
        assertThat(ReviewRules.problems(CapabilityType.RESOURCE_TEMPLATE, label(ToolEffect.READ, LabelRiskTier.NONE,
                "flight_number", null, null, null), flight)).isEmpty();
        assertThat(ReviewRules.problems(CapabilityType.PROMPT, label(ToolEffect.WRITE, LabelRiskTier.MEDIUM,
                "flight_number", null, null, null), flight)).containsExactly("A prompt only reads: choose reads only.");
        assertThat(ReviewRules.problems(CapabilityType.RESOURCE, label(ToolEffect.READ, LabelRiskTier.HIGH, null,
                null, null, null), Set.of())).containsExactly("A resource that only reads has no risk: choose None.");
        assertThat(ReviewRules.problems(CapabilityType.RESOURCE_TEMPLATE, label(ToolEffect.SEND, LabelRiskTier.HIGH,
                null, null, null, "flight_number"), flight)).containsExactly(
                "An address template only reads: choose reads only.",
                "An address template only reads, so it can name only the input it acts on.");
        assertThat(ReviewRules.problems(CapabilityType.PROMPT, label(null, LabelRiskTier.NONE, null, null, null,
                null), Set.of())).containsExactly("Choose what it does: a prompt only reads.");
        assertThat(ReviewRules.problems(CapabilityType.PROMPT, label(ToolEffect.HANDOVER, LabelRiskTier.MEDIUM, null,
                null, null, null), Set.of())).containsExactly("A prompt only reads: choose reads only.");
        assertThat(ReviewRules.problems(CapabilityType.RESOURCE, label(ToolEffect.READ, LabelRiskTier.NONE,
                "flight_number", null, null, null), Set.of()))
                .containsExactly("'flight_number' isn't one of its inputs.");
    }

    @Test
    @DisplayName("Build order step 85: a prompt's arguments and an address template's parts are its inputs; a plain "
            + "resource has none")
    void readOnlyInputs() {
        assertThat(ReviewRules.inputs("{\"name\":\"brief\",\"arguments\":[{\"name\":\"flight_number\","
                + "\"required\":true},{\"name\":\"tone\"}]}")).containsExactly(
                new ReviewRules.Input("flight_number", true), new ReviewRules.Input("tone", false));
        assertThat(ReviewRules.inputs("{\"name\":\"status\",\"uriTemplate\":\"flights://{flight_number}/status\"}"))
                .containsExactly(new ReviewRules.Input("flight_number", true));
        assertThat(ReviewRules.inputs("{\"name\":\"board\",\"uri\":\"flights://board\"}")).isEmpty();
        assertThat(ReviewRules.inputNames("{\"uriTemplate\":\"f://{+path}\"}")).isEmpty();
    }

    @Test
    @DisplayName("an input that isn't the tool's own is a problem, even one a config pack could name")
    void onlyTheToolsOwnInputs() {
        assertThat(ReviewRules.problems(CapabilityType.TOOL, label(ToolEffect.READ, LabelRiskTier.NONE, "ticker",
                null, null, null), ORDER_INPUTS)).containsExactly("'ticker' isn't one of its inputs.");
        assertThat(ReviewRules.problems(CapabilityType.TOOL, label(ToolEffect.READ, LabelRiskTier.NONE, "symbol",
                null, null, null), null)).containsExactly("'symbol' isn't one of its inputs.");
        // Blank roles count as none.
        ReviewRules.Proposed blank = new ReviewRules.Proposed(ToolEffect.READ, " ", false, "", null, null, false,
                LabelRiskTier.NONE, "  ");
        assertThat(blank.targetArg()).isNull();
        assertThat(blank.actionArg()).isNull();
        assertThat(blank.note()).isNull();
    }

    @Test
    @DisplayName("the rules agree with a config pack's on every combination, except that an admin may mark a change or "
            + "a handover low")
    void sameRulesAsAConfigPack() {
        List<String> disagreements = new ArrayList<>();
        String[] names = {null, "symbol", "side", "quantity", "notes"};
        int combos = 0;
        for (CapabilityType type : List.of(CapabilityType.TOOL, CapabilityType.SKILL)) {
            for (ToolEffect effect : ToolEffect.values()) {
                for (LabelRiskTier tier : LabelRiskTier.values()) {
                    for (String target : names) {
                        for (String action : names) {
                            for (String amount : new String[]{null, "quantity"}) {
                                for (String recipient : new String[]{null, "notes", "symbol"}) {
                                    for (boolean asList : new boolean[]{false, true}) {
                                        combos++;
                                        ReviewRules.Proposed p = new ReviewRules.Proposed(effect, target, asList,
                                                action, amount, recipient, false, tier, null);
                                        boolean ours = ReviewRules.problems(type, p, ORDER_INPUTS).isEmpty();
                                        boolean pack = LabelPack.check(raw(type, p)).isEmpty();
                                        // Only an admin marks a change or a handover low: a pack's is medium or high.
                                        boolean adminLow = (effect == ToolEffect.WRITE || effect == ToolEffect.HANDOVER)
                                                && tier == LabelRiskTier.LOW;
                                        boolean expected = adminLow ? LabelPack.check(raw(type, new ReviewRules
                                                .Proposed(effect, target, asList, action, amount, recipient, false,
                                                LabelRiskTier.MEDIUM, null))).isEmpty() : pack;
                                        if (ours != expected) {
                                            disagreements.add(type + " " + effect + " " + tier + " t=" + target
                                                    + " a=" + action + " q=" + amount + " r=" + recipient + " list="
                                                    + asList + ": ours " + ours + ", pack " + pack);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        assertThat(combos).isGreaterThan(2000);
        assertThat(disagreements).isEmpty();
    }

    private static LabelPack.RawLabel raw(CapabilityType type, ReviewRules.Proposed p) {
        boolean tool = type == CapabilityType.TOOL;
        return new LabelPack.RawLabel(type, tool ? "MCP" : "A2A", tool ? "broker" : "advisor",
                tool ? "place_order" : "analyze", tool ? "broker_place_order" : publicSkill(),
                tool ? "mcp.tool/1" : "a2a.skill/1", PIN, p.effect(), p.targetArg(), p.targetIsList(), p.actionArg(),
                p.quantityArg(), p.recipientArg(), p.outsideContent(), p.riskTier(), p.note(),
                p.inputs().isEmpty() ? null : p.inputs(), p.pinned().isEmpty() ? null : p.pinned(),
                p.scopes().isEmpty() ? null : p.scopes());
    }

    private static String publicSkill() {
        return com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.A2aCapabilityRegistrar.publicName("advisor",
                "analyze");
    }

    @Test
    @DisplayName("a tool's inputs are read from its input schema, in its order, with which are required")
    void inputsFromTheDefinition() {
        String def = "{\"name\":\"place_order\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"symbol\":{},"
                + "\"side\":{},\"quantity\":{}},\"required\":[\"symbol\",\"quantity\"]}}";
        assertThat(ReviewRules.inputs(def)).containsExactly(new ReviewRules.Input("symbol", true),
                new ReviewRules.Input("side", false), new ReviewRules.Input("quantity", true));
        assertThat(ReviewRules.inputNames(def)).containsExactly("symbol", "side", "quantity");
        assertThat(ReviewRules.inputs("{\"name\":\"analyze\",\"description\":\"free text\"}")).isEmpty();
        assertThat(ReviewRules.inputs("not json")).isEmpty();
        assertThat(ReviewRules.inputs(null)).isEmpty();
    }

    @Test
    @DisplayName("where a label loosens is said in the page's words")
    void looserInWords() {
        assertThat(ReviewRules.words(List.of("risk"))).isEqualTo("its risk");
        assertThat(ReviewRules.words(List.of("effect", "risk", "target")))
                .isEqualTo("what it does, its risk and the input it acts on");
        assertThat(ReviewRules.words(List.of())).isEmpty();
    }

    @Test
    @DisplayName("step 39: loosening a handover's label needs a second admin, said in plain words, whether the draft, "
            + "the label in force or the admin's version hands work over")
    void handoverNeedsASecondAdmin() {
        IntentLabelDraftEntity skill = IntentLabelDraftEntity.builder().kind("SKILL").effect("HANDOVER")
                .flags("").build();
        assertThat(SetupReviewService.secondAdminWhy(skill, null, null)).containsExactly("hands work to another agent");
        assertThat(SetupReviewService.secondAdminText(skill, null, null)).isEqualTo("This loosens the label of a "
                + "skill that hands work to another agent, so a second admin must approve it. Until then nothing "
                + "changes.");

        IntentLabelDraftEntity read = IntentLabelDraftEntity.builder().kind("SKILL").effect("READ").build();
        assertThat(SetupReviewService.secondAdminWhy(read, null, null)).isEmpty();
        assertThat(SetupReviewService.secondAdminText(read, null, null)).isNull();
        assertThat(SetupReviewService.secondAdminWhy(read, IntentLabelEntity.builder().effect("HANDOVER").build(),
                null)).as("the label in force hands work over").containsExactly("hands work to another agent");
        assertThat(SetupReviewService.secondAdminWhy(read, null, new ReviewRules.Proposed(ToolEffect.HANDOVER, null,
                false, null, null, null, false, LabelRiskTier.LOW, null))).containsExactly("hands work to another agent");
    }

    @Test
    @DisplayName("Build order step 84: a scope input may list the values approved for it, or take any value; each "
            + "problem in plain words")
    void scopes() {
        Set<String> inputs = Set.of("symbol", "range", "notes");
        ReviewRules.Proposed read = label(ToolEffect.READ, LabelRiskTier.NONE, "symbol", null, null, null);
        Map<String, LabelRole> roles = Map.of("range", LabelRole.SCOPE, "notes", LabelRole.QUERY);
        assertThat(ReviewRules.problems(CapabilityType.TOOL, read.withInputs(roles, Map.of(),
                Map.of("range", ScopeSet.of(List.of("1y", "5y")))), inputs)).isEmpty();
        assertThat(ReviewRules.problems(CapabilityType.TOOL, read.withInputs(roles, Map.of(),
                Map.of("range", ScopeSet.ANY)), inputs)).isEmpty();
        assertThat(ReviewRules.problems(CapabilityType.TOOL, read.withInputs(roles, Map.of(),
                Map.of("notes", ScopeSet.of(List.of("x")))), inputs))
                .containsExactly("Values can be approved only for an input that sets a scope: 'notes' doesn't.");
        assertThat(ReviewRules.problems(CapabilityType.TOOL, read.withInputs(roles, Map.of(),
                Map.of("range", new ScopeSet(true, List.of("1y")))), inputs))
                .containsExactly("The scope of 'range' takes any value, so it lists none.");
        assertThat(ReviewRules.problems(CapabilityType.TOOL, read.withInputs(roles, Map.of(),
                Map.of("range", new ScopeSet(false, List.of()))), inputs))
                .containsExactly("List at least one value for the scope of 'range', or approve any value.");
        List<String> many = new ArrayList<>();
        for (int i = 0; i < 51; i++) {
            many.add("v" + i);
        }
        assertThat(ReviewRules.problems(CapabilityType.TOOL, read.withInputs(roles, Map.of(),
                Map.of("range", new ScopeSet(false, many))), inputs))
                .containsExactly("The scope of 'range' can list at most 50 values.");
        assertThat(ReviewRules.problems(CapabilityType.TOOL, read.withInputs(roles, Map.of(),
                Map.of("range", new ScopeSet(false, List.of("x".repeat(101))))), inputs))
                .containsExactly("Each value of the scope of 'range' is plain text of 1 to 100 characters.");
        assertThat(ReviewRules.draftedScopes("[{\"input\":\"range\",\"role\":\"SCOPE\",\"values\":[\"5y\",\" 1y\"]},"
                + "{\"input\":\"q\",\"role\":\"QUERY\",\"values\":[\"a\"]},{\"input\":\"x\",\"role\":\"SCOPE\","
                + "\"values\":[]},{\"input\":\"y\",\"role\":\"SCOPE\",\"values\":[7]}]"))
                .containsExactlyEntriesOf(Map.of("range", ScopeSet.of(List.of("1y", "5y"))));
        assertThat(ReviewRules.draftedScopes("not json")).isEmpty();
    }

    @Test
    @DisplayName("Build order step 84: a send may name what it is about and the input naming the group its server "
            + "tells, instead of who receives it; a config pack's rules agree")
    void audienceSends() {
        Set<String> inputs = Set.of("flight", "audience", "message");
        ReviewRules.Proposed notice = new ReviewRules.Proposed(ToolEffect.SEND, "flight", false, null, null, null,
                false, LabelRiskTier.HIGH, null).withInputs(Map.of("audience", LabelRole.AUDIENCE, "message",
                LabelRole.PAYLOAD), Map.of());
        assertThat(ReviewRules.problems(CapabilityType.TOOL, notice, inputs)).isEmpty();
        assertThat(LabelPack.check(raw(CapabilityType.TOOL, notice))).isEmpty();
        ReviewRules.Proposed noTarget = new ReviewRules.Proposed(ToolEffect.SEND, null, false, null, null, null,
                false, LabelRiskTier.HIGH, null).withInputs(Map.of("audience", LabelRole.AUDIENCE), Map.of());
        assertThat(ReviewRules.problems(CapabilityType.TOOL, noTarget, inputs)).containsExactly(
                "A tool that sends something must name the input saying who receives it, or the input it acts on and "
                        + "the input naming the group its server tells.");
        assertThat(LabelPack.check(raw(CapabilityType.TOOL, noTarget))).isNotEmpty();
        ReviewRules.Proposed noGroup = new ReviewRules.Proposed(ToolEffect.SEND, "flight", false, null, null, null,
                false, LabelRiskTier.HIGH, null);
        assertThat(ReviewRules.problems(CapabilityType.TOOL, noGroup, inputs)).isNotEmpty();
        assertThat(LabelPack.check(raw(CapabilityType.TOOL, noGroup))).isNotEmpty();
    }
}
