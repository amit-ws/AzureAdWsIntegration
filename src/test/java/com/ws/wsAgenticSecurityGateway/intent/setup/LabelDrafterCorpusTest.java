package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.DeclaredCapability;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolEffect;
import com.ws.wsAgenticSecurityGateway.intent.setup.LabelDraft.Confidence;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The label drafter on real declarations (build order step 36, the M4 tests): the finance tools and skills as their
 * servers and agents declare them, and every one of the 133 tools the Alpha Vantage server lists. Re-drafting finance
 * with its config pack gives zero under-labels; without it, no change or send is ever drafted as a read, and what is
 * looser is measured exactly, so any drift shows.
 */
class LabelDrafterCorpusTest {

    /** Where each finance owner's saved declaration is kept. */
    private static final Map<String, String> SAVED = Map.of(
            "alphavantage", "intent/packs/finance/alphavantage-tools.json",
            "broker", "capability/pin/broker-tools.json",
            "advisor", "capability/pin/card-advisor.json",
            "market-data", "capability/pin/card-market-data.json",
            "fundamentals", "capability/pin/card-fundamentals.json",
            "news", "capability/pin/card-news.json");

    /** Every tool the Alpha Vantage server lists, as kept on connect (declarations only, never a key). */
    private static final String ALL_TOOLS = "intent/setup/alphavantage-tools-all.json";

    private static final Lexicon EN = Lexicon.english();
    private static final LabelPack PACK = LabelPack.load(LabelPack.FINANCE);

    private static String read(String path) throws IOException {
        try (InputStream in = new ClassPathResource(path).getInputStream()) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    private static LabelDrafter.Declared declared(String owner, DeclaredCapability d) {
        return new LabelDrafter.Declared(d.format().protocol(), owner, CapabilityType.valueOf(d.format().kind()),
                d.upstreamKey(), d.format().tag(), d.pin(), d.definitionText());
    }

    /** The finance tools and skills by owner, kind and name. */
    /** The same declaration, of an agent with a gateway profile (build order step 39). */
    static LabelDrafter.Declared withProfile(LabelDrafter.Declared d) {
        return new LabelDrafter.Declared(d.protocol(), d.owner(), d.type(), d.key(), d.pinFormat(), d.pin(),
                d.definitionJson(), true, d.trusted());
    }

    private static Map<String, LabelDrafter.Declared> finance() throws IOException {
        Map<String, LabelDrafter.Declared> out = new HashMap<>();
        for (Map.Entry<String, String> e : SAVED.entrySet()) {
            for (DeclaredCapability d : OfflinePins.pinsOf(e.getKey(), read(e.getValue())).items()) {
                if ("TOOL".equals(d.format().kind()) || "SKILL".equals(d.format().kind())) {
                    out.put(e.getKey() + "/" + d.format().kind() + "/" + d.upstreamKey(), declared(e.getKey(), d));
                }
            }
        }
        return out;
    }

    @Test
    @DisplayName("re-drafting finance with its config pack: zero under-labels, every effect as reviewed")
    void financeWithPackHasNoUnderLabels() throws IOException {
        Map<String, LabelDrafter.Declared> finance = finance();
        LabelDrafter drafter = new LabelDrafter(EN, List.of(PACK));
        assertThat(PACK.labels()).hasSize(16);
        for (LabelPack.PackLabel p : PACK.labels()) {
            LabelDrafter.Declared d = finance.get(p.owner() + "/" + p.type().name() + "/" + p.key());
            assertThat(d).as("a saved declaration for %s", p.key()).isNotNull();
            assertThat(d.pin()).as("the pack was written for this exact version of %s", p.key()).isEqualTo(p.pin());
            LabelDraft draft = drafter.draft(d);
            assertThat(draft.referenceSource()).as(p.key()).isEqualTo(PACK.source());
            assertThat(draft.effect()).as(p.key()).isEqualTo(p.label().effect());
            assertThat(LabelStrictness.looser(p.label(), p.riskTier(), draft)).as("under-labels of %s", p.key())
                    .isEmpty();
        }
    }

    @Test
    @DisplayName("finance with its config pack and its agents' gateway profiles: each skill a sure handover, no question")
    void financeSkillsWithPackAndProfiles() throws IOException {
        Map<String, LabelDrafter.Declared> finance = finance();
        LabelDrafter drafter = new LabelDrafter(EN, List.of(PACK));
        int skills = 0;
        for (LabelPack.PackLabel p : PACK.labels()) {
            if (p.type() != CapabilityType.SKILL) {
                continue;
            }
            skills++;
            LabelDraft draft = drafter.draft(withProfile(finance.get(p.owner() + "/SKILL/" + p.key())));
            assertThat(draft.effect()).as(p.key()).isEqualTo(ToolEffect.HANDOVER);
            assertThat(draft.questions()).as(p.key()).isEmpty();
            assertThat(draft.confidence()).as(p.key()).isEqualTo(Confidence.HIGH);
            assertThat(LabelStrictness.looser(p.label(), p.riskTier(), draft)).as(p.key()).isEmpty();
        }
        assertThat(skills).isEqualTo(4);
    }

    @Test
    @DisplayName("a config pack that calls a profiled agent's skill a change is asked about, and the change is drafted")
    void packSaysOtherwiseThanTheProfile() throws IOException {
        LabelPack.PackLabel news = PACK.labels().stream().filter(p -> p.type() == CapabilityType.SKILL
                && p.key().equals("sentiment")).findFirst().orElseThrow();
        ObjectMapper json = new ObjectMapper();
        ObjectNode tree = (ObjectNode) json.readTree(read(LabelPack.FINANCE));
        for (JsonNode l : tree.path("labels")) {
            if ("news.sentiment".equals(l.path("name").asText())) {
                ((ObjectNode) l).put("effect", "WRITE").put("riskTier", "HIGH");
            }
        }
        LabelPack changed = LabelPack.parse(new ByteArrayInputStream(json.writeValueAsBytes(tree)), "test pack");
        LabelDraft draft = new LabelDrafter(EN, List.of(changed)).draft(withProfile(
                finance().get("news/SKILL/" + news.key())));
        assertThat(draft.effect()).as("the stricter reading").isEqualTo(ToolEffect.WRITE);
        assertThat(draft.questions()).anyMatch(q -> q.contains("hands work to another agent")
                && q.contains("changes something"));
        assertThat(draft.confidence()).isEqualTo(Confidence.LOW);
    }

    @Test
    @DisplayName("finance from what it declares and the gateway's own setup, no config pack: no change, send or handover "
            + "drafted as a read; what is looser, measured")
    void financeFromSignalsAlone() throws IOException {
        Map<String, LabelDrafter.Declared> finance = finance();
        LabelDrafter bare = new LabelDrafter(EN, List.of());
        Map<String, List<String>> looser = new TreeMap<>();
        for (LabelPack.PackLabel p : PACK.labels()) {
            LabelDrafter.Declared d = finance.get(p.owner() + "/" + p.type().name() + "/" + p.key());
            if (d.type() == CapabilityType.SKILL) {
                d = withProfile(d); // every finance agent has a gateway profile: it acts through the gateway
            }
            LabelDraft draft = bare.draft(d);
            if (p.label().effect() != ToolEffect.READ) {
                assertThat(draft.effect()).as("%s must never draft as a read", p.key()).isNotEqualTo(ToolEffect.READ);
            }
            if (draft.confidence() == Confidence.HIGH) {
                assertThat(draft.evidence()).as("no HIGH for %s without a signal the server doesn't write", p.key())
                        .anySatisfy(e -> assertThat(e.fromServer()).isFalse());
            }
            List<String> l = LabelStrictness.looser(p.label(), p.riskTier(), draft);
            if (!l.isEmpty()) {
                looser.put(p.owner() + "/" + p.key(), l);
            }
        }
        // A trade's money is in words only a config pack may hold; nothing else is looser than the reviewed labels.
        assertThat(looser).isEqualTo(Map.of("broker/place_order", List.of("risk")));
    }

    @Test
    @DisplayName("all 133 Alpha Vantage tools draft; the one that runs any tool is never a read; false alarms are asked")
    void everyAlphaVantageTool() throws IOException {
        List<DeclaredCapability> tools = OfflinePins.pinsOf("alphavantage", read(ALL_TOOLS)).items();
        assertThat(tools).hasSize(133);
        LabelDrafter bare = new LabelDrafter(EN, List.of());
        Map<String, Integer> effects = new TreeMap<>();
        TreeSet<String> notReads = new TreeSet<>();
        List<String> withQuestions = new ArrayList<>();
        for (DeclaredCapability t : tools) {
            LabelDraft d = bare.draft(declared("alphavantage", t));
            effects.merge(String.valueOf(d.effect()), 1, Integer::sum);
            assertThat(d.confidence()).isNotEqualTo(Confidence.HIGH);
            if (d.effect() != ToolEffect.READ) {
                notReads.add(t.upstreamKey());
                assertThat(d.questions()).as("%s is drafted as other than a read, so a person is asked why",
                        t.upstreamKey()).isNotEmpty();
            }
            if (!d.questions().isEmpty()) {
                withQuestions.add(t.upstreamKey());
            }
        }
        // TOOL_CALL runs any tool by name: it must never be drafted as a read.
        assertThat(notReads).contains("TOOL_CALL");
        // The other tools only read; these three read as changes from a word in their names ("put", "add"):
        // false alarms, each with a question, never an under-label.
        assertThat(notReads).containsExactly("ADD_TWO_NUMBERS", "HISTORICAL_PUT_CALL_RATIO",
                "REALTIME_PUT_CALL_RATIO", "TOOL_CALL");
        assertThat(effects).containsEntry("READ", 129).containsEntry("WRITE", 4);
        assertThat(withQuestions).hasSizeLessThanOrEqualTo(8);
    }
}
