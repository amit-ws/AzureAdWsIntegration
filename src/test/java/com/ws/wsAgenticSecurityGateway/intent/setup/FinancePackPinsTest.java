package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.DeclaredCapability;
import com.ws.wsAgenticSecurityGateway.intent.model.ToolLabel;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.core.io.ClassPathResource;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.Iterator;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The finance reference pack's version fingerprints (engine M3, build order step 34): every label is written for the
 * exact tool or skill version the demo servers and agents declare. Each pin is worked out again here, offline, from
 * the saved declarations through the very projections the gateway uses when it connects, and must equal the pack's.
 * A tool that changes upstream changes its pin, and its label then needs a person's review instead of the automatic
 * development approval.
 */
class FinancePackPinsTest {

    /** Where each owner's saved declaration is kept. */
    private static final Map<String, String> SAVED = Map.of(
            "alphavantage", "intent/packs/finance/alphavantage-tools.json",
            "broker", "capability/pin/broker-tools.json",
            "advisor", "capability/pin/card-advisor.json",
            "market-data", "capability/pin/card-market-data.json",
            "fundamentals", "capability/pin/card-fundamentals.json",
            "news", "capability/pin/card-news.json");

    private static String read(String path) throws IOException {
        try (InputStream in = new ClassPathResource(path).getInputStream()) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    @Test
    @DisplayName("every pin in the pack is the pin the gateway works out for that tool or skill, under the same name")
    void packPinsMatchTheDeclarations() throws IOException {
        LabelPack pack = LabelPack.load(LabelPack.FINANCE);
        Map<String, DeclaredCapability> byKey = new HashMap<>();
        for (Map.Entry<String, String> e : SAVED.entrySet()) {
            for (DeclaredCapability d : OfflinePins.pinsOf(e.getKey(), read(e.getValue())).items()) {
                byKey.put(e.getKey() + "\u0000" + d.kind() + "\u0000" + d.upstreamKey(), d);
            }
        }
        for (LabelPack.PackLabel p : pack.labels()) {
            DeclaredCapability d = byKey.get(p.owner() + "\u0000" + p.type().name() + "\u0000" + p.key());
            assertThat(d).as("a saved declaration for %s", p.label().name()).isNotNull();
            assertThat(d.pin()).as("pin of %s", p.label().name()).isEqualTo(p.pin());
            assertThat(d.format().tag()).as("format of %s", p.label().name()).isEqualTo(p.pinFormat());
            assertThat(d.publishedName()).as("name of %s", p.label().name()).isEqualTo(p.label().name());
        }
    }

    @Test
    @DisplayName("the saved Alpha Vantage tool list holds only declarations, never a key")
    void savedListHasNoKey() throws IOException {
        String text = read(SAVED.get("alphavantage"));
        assertThat(text.toLowerCase()).doesNotContain("apikey=").doesNotContain("\"apikey\":\"");
        assertThat(OfflinePins.pinsOf("alphavantage", text).items()).extracting(DeclaredCapability::upstreamKey)
                .containsExactlyInAnyOrderElementsOf(List.of("BALANCE_SHEET", "COMPANY_OVERVIEW", "EARNINGS",
                        "GLOBAL_QUOTE", "NEWS_SENTIMENT", "TIME_SERIES_DAILY", "TIME_SERIES_INTRADAY",
                        "TOP_GAINERS_LOSERS"));
    }

    @Test
    @DisplayName("a tool whose declaration changes gets another pin, so its pack label no longer matches it")
    void changedDeclarationMovesThePin() throws IOException {
        String saved = read(SAVED.get("broker"));
        String changed = saved.replaceFirst("\"description\"\\s*:\\s*\"", "\"description\":\"Changed. ");
        assertThat(changed).isNotEqualTo(saved);
        Map<String, String> before = new HashMap<>();
        OfflinePins.pinsOf("broker", saved).items().forEach(d -> before.put(d.upstreamKey(), d.pin()));
        long moved = OfflinePins.pinsOf("broker", changed).items().stream()
                .filter(d -> !d.pin().equals(before.get(d.upstreamKey()))).count();
        assertThat(moved).isEqualTo(1);
    }

    @Test
    @DisplayName("every input of every finance tool has a role (build order step 83), so a call that uses all of "
            + "them is never asked about an input")
    void everyInputHasARole() throws IOException {
        LabelPack pack = LabelPack.load(LabelPack.FINANCE);
        ObjectMapper json = new ObjectMapper();
        int inputs = 0;
        for (LabelPack.PackLabel p : pack.labels()) {
            if (p.type() != CapabilityType.TOOL) {
                assertThat(p.label().inputs()).as("a skill gives no input roles").isEmpty();
                continue;
            }
            JsonNode tool = null;
            for (JsonNode t : json.readTree(read(SAVED.get(p.owner()))).path("tools")) {
                if (p.key().equals(t.path("name").asText())) {
                    tool = t;
                }
            }
            assertThat(tool).as("a saved declaration for %s", p.label().name()).isNotNull();
            ToolLabel label = p.label();
            Map<String, Object> everything = new HashMap<>();
            for (Iterator<String> it = tool.path("inputSchema").path("properties").fieldNames(); it.hasNext(); ) {
                String input = it.next();
                assertThat(label.role(input)).as("the role of %s's input %s", label.name(), input).isNotNull();
                // A scope input takes a value an admin approved for it (build order step 84).
                com.ws.wsAgenticSecurityGateway.intent.model.ScopeSet set = label.scopes().get(input);
                everything.put(input, set != null && !set.any() ? set.values().get(0) : "x");
                inputs++;
            }
            assertThat(label.uncovered(everything)).as("inputs of %s nobody reviewed", label.name()).isEmpty();
            assertThat(label.notAllowed(everything)).as("inputs of %s not allowed", label.name()).isEmpty();
            assertThat(label.inputs().keySet()).as("roles of %s for inputs it has", label.name())
                    .isSubsetOf(everything.keySet());
        }
        assertThat(inputs).isEqualTo(44);
    }
}
