package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.DeclaredCapability;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.Projection;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.capability.pin.McpDefinitions;
import io.modelcontextprotocol.spec.McpSchema;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The released formats are a contract: every sample's pins must equal golden-pins.tsv. A projection change that
 * moves any of them needs a new format tag (for example mcp.tool/2), never an edit to this file's expectations.
 * To print the rows for a new sample, run with -Dpins.print=true.
 */
class CapabilityPinContractTest {

    private static final Path DIR = Path.of("src/test/resources/capability/pin");
    private static final ObjectMapper JSON = JsonMapper.builder()
            .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES).build();
    private static final List<String> SAVED = List.of("mcp-tools-sample.json", "broker-tools.json", "card-advisor.json",
            "card-market-data.json", "card-fundamentals.json", "card-news.json", "card-signed.json", "card-v03-security.json");

    private static String raw(String file) throws Exception {
        return Files.readString(DIR.resolve(file), StandardCharsets.UTF_8);
    }

    static List<String> rows() throws Exception {
        List<String> rows = new ArrayList<>();
        for (String file : SAVED) {
            add(rows, file, OfflinePins.pinsOf("owner", raw(file)));
        }
        add(rows, "mcp-prompt.json", McpDefinitions.prompts("owner",
                JSON.readValue(raw("mcp-prompt.json"), McpSchema.ListPromptsResult.class).prompts()));
        add(rows, "mcp-resource.json", McpDefinitions.resources("owner",
                JSON.readValue(raw("mcp-resource.json"), McpSchema.ListResourcesResult.class).resources()));
        add(rows, "mcp-template.json", McpDefinitions.templates("owner", JSON.readValue(raw("mcp-template.json"),
                McpSchema.ListResourceTemplatesResult.class).resourceTemplates(), List.of()));
        McpSchema.InitializeResult init = JSON.readValue(raw("mcp-server.json"), McpSchema.InitializeResult.class);
        add(rows, "mcp-server.json", McpDefinitions.server(init.serverInfo(), init.instructions()));
        return rows;
    }

    private static void add(List<String> rows, String file, Projection p) {
        assertThat(p.skipped()).as(file).isEmpty();
        for (DeclaredCapability c : p.items()) {
            rows.add(String.join("\t", file, c.format().tag(), c.upstreamKey(), c.pin(), c.declaredS256()));
        }
    }

    @Test
    void everySamplesPinsMatchTheReleasedOnes() throws Exception {
        List<String> actual = rows();
        if (Boolean.getBoolean("pins.print")) {
            actual.forEach(System.out::println);
        }
        List<String> golden = Files.readAllLines(DIR.resolve("golden-pins.tsv"), StandardCharsets.UTF_8).stream()
                .filter(l -> !l.isBlank() && !l.startsWith("#")).toList();
        assertThat(actual).containsExactlyElementsOf(golden);
    }
}
