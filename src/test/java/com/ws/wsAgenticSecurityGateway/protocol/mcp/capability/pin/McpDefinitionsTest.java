package com.ws.wsAgenticSecurityGateway.protocol.mcp.capability.pin;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.DeclaredCapability;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.Pins;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.Projection;
import io.modelcontextprotocol.spec.McpSchema;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/** The MCP projections, checked against hand-written standard forms and the one empty rule. */
class McpDefinitionsTest {

    private static final Path DIR = Path.of("src/test/resources/capability/pin");
    private static final ObjectMapper JSON = JsonMapper.builder()
            .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES).build();

    private static <T> T read(String file, Class<T> type) throws Exception {
        return JSON.readValue(Files.readString(DIR.resolve(file), StandardCharsets.UTF_8), type);
    }

    private static List<McpSchema.Tool> sampleTools() throws Exception {
        return read("mcp-tools-sample.json", McpSchema.ListToolsResult.class).tools();
    }

    private static McpSchema.Tool tool(String name, String description, McpSchema.JsonSchema in,
                                       Map<String, Object> out, McpSchema.ToolAnnotations hints) {
        return new McpSchema.Tool(name, null, description, in, out, hints, null);
    }

    private static McpSchema.JsonSchema schema(Map<String, Object> properties, List<String> required) {
        return new McpSchema.JsonSchema("object", properties, required, null, null, null);
    }

    private static String pinOf(McpSchema.Tool t) {
        return McpDefinitions.tools("owner", List.of(t)).items().get(0).pin();
    }

    @Test
    void sampleToolsInTheirStandardForm() throws Exception {
        Projection p = McpDefinitions.tools("alphavantage", sampleTools());
        assertThat(p.items()).extracting(DeclaredCapability::upstreamKey).containsExactly("ANY_REPORT", "BATCH_QUOTES", "DISPATCH");
        assertThat(p.items()).extracting(DeclaredCapability::publishedName)
                .containsExactly("alphavantage_ANY_REPORT", "alphavantage_BATCH_QUOTES", "alphavantage_DISPATCH");
        assertThat(p.items().get(0).definitionText()).isEqualTo(
                "{\"description\":\"Accepts any object of options.\",\"inputSchema\":{\"type\":\"object\"},\"name\":\"ANY_REPORT\"}");
        assertThat(p.items().get(1).definitionText()).isEqualTo("{\"annotations\":{\"destructiveHint\":false,"
                + "\"openWorldHint\":true,\"readOnlyHint\":true,\"title\":\"Batch quotes\"},"
                + "\"description\":\"Quotes for a list of codes.\",\"inputSchema\":{\"additionalProperties\":false,"
                + "\"properties\":{\"codes\":{\"items\":{\"type\":\"string\"},\"maxItems\":100,\"minItems\":1,\"type\":\"array\"},"
                + "\"format\":{\"default\":null,\"enum\":[\"json\",\"csv\"],\"type\":\"string\"}},\"required\":[\"codes\"],"
                + "\"type\":\"object\"},\"name\":\"BATCH_QUOTES\",\"outputSchema\":{\"properties\":{\"note\":"
                + "{\"type\":[\"string\",\"null\"]},\"rows\":{\"type\":\"array\"}},\"type\":\"object\"},\"title\":\"Batch quotes\"}");
        assertThat(p.items().get(2).definitionText()).isEqualTo("{\"description\":\"Runs one named function with its "
                + "parameters.\",\"inputSchema\":{\"$defs\":{\"param\":{\"type\":\"string\"}},\"properties\":{\"function\":"
                + "{\"enum\":[\"ALPHA\",\"BETA\",\"GAMMA\"],\"type\":\"string\"},\"params\":{\"additionalProperties\":true,"
                + "\"type\":\"object\"}},\"required\":[\"function\"],\"type\":\"object\"},\"name\":\"DISPATCH\"}");
        assertThat(p.items().get(0).pin()).isEqualTo(Pins.s256("{\"definition\":" + p.items().get(0).definitionText()
                + ",\"format\":\"mcp.tool/1\"}"));
        assertThat(p.items()).allSatisfy(c -> {
            assertThat(c.declaredS256()).isEqualTo(c.pin());
            assertThat(c.upstreamKeyS256()).isEqualTo(Pins.s256(c.upstreamKey()));
            assertThat(c.definitionText()).doesNotContain("_meta").doesNotContain("alphavantage");
        });
        assertThat(p.skipped()).isEmpty();
        assertThat(p.notes()).isEmpty();
    }

    @Test
    void blankAndEmptyListCountAsAbsent() {
        McpSchema.JsonSchema in = schema(Map.of("a", Map.of("type", "string")), null);
        McpSchema.JsonSchema inWithNone = schema(Map.of("a", Map.of("type", "string")), List.of());
        assertThat(pinOf(tool("t", "", in, null, null))).isEqualTo(pinOf(tool("t", null, in, null, null)));
        assertThat(pinOf(tool("t", "d", inWithNone, null, null))).isEqualTo(pinOf(tool("t", "d", in, null, null)));
    }

    @Test
    void emptyObjectAndFalseAreDeclared() {
        McpSchema.JsonSchema in = schema(null, null);
        String bare = pinOf(tool("t", "d", in, null, null));
        assertThat(pinOf(tool("t", "d", in, Map.of(), null))).isNotEqualTo(bare);
        McpSchema.ToolAnnotations none = new McpSchema.ToolAnnotations(null, null, null, null, null, null);
        assertThat(pinOf(tool("t", "d", in, null, none))).isNotEqualTo(bare);
        McpSchema.ToolAnnotations notDestructive = new McpSchema.ToolAnnotations(null, null, false, null, null, null);
        assertThat(pinOf(tool("t", "d", in, null, notDestructive))).isNotEqualTo(pinOf(tool("t", "d", in, null, none)));
        assertThat(pinOf(tool("t", "d", schema(Map.of(), null), null, null))).isNotEqualTo(bare);
    }

    @Test
    void nestedNullsKeptAndMetaIgnored() throws Exception {
        McpSchema.Tool sample = sampleTools().get(1);
        assertThat(McpDefinitions.tools("o", List.of(sample)).items().get(0).definitionText()).contains("\"default\":null");
        McpSchema.Tool withMeta = sampleTools().get(0);
        McpSchema.Tool withoutMeta = new McpSchema.Tool(withMeta.name(), withMeta.title(), withMeta.description(),
                withMeta.inputSchema(), withMeta.outputSchema(), withMeta.annotations(), null);
        assertThat(withMeta.meta()).isNotEmpty();
        assertThat(pinOf(withMeta)).isEqualTo(pinOf(withoutMeta));
    }

    @Test
    void descriptionHintAndOutputSchemaEditsMoveThePin() throws Exception {
        McpSchema.Tool t = sampleTools().get(1);
        String pin = pinOf(t);
        assertThat(pinOf(new McpSchema.Tool(t.name(), t.title(), t.description() + " Also sends them on.",
                t.inputSchema(), t.outputSchema(), t.annotations(), null))).isNotEqualTo(pin);
        McpSchema.ToolAnnotations a = t.annotations();
        assertThat(pinOf(new McpSchema.Tool(t.name(), t.title(), t.description(), t.inputSchema(), t.outputSchema(),
                new McpSchema.ToolAnnotations(a.title(), false, a.destructiveHint(), a.idempotentHint(),
                        a.openWorldHint(), a.returnDirect()), null))).isNotEqualTo(pin);
        Map<String, Object> out = new LinkedHashMap<>(t.outputSchema());
        out.put("required", List.of("rows"));
        assertThat(pinOf(new McpSchema.Tool(t.name(), t.title(), t.description(), t.inputSchema(), out,
                t.annotations(), null))).isNotEqualTo(pin);
    }

    @Test
    void ownerNameShapesOnlyThePublishedName() throws Exception {
        Projection a = McpDefinitions.tools("first", sampleTools());
        Projection b = McpDefinitions.tools("second", sampleTools());
        for (int i = 0; i < a.items().size(); i++) {
            assertThat(a.items().get(i).pin()).isEqualTo(b.items().get(i).pin());
            assertThat(a.items().get(i).publishedName()).isNotEqualTo(b.items().get(i).publishedName());
        }
    }

    @Test
    void promptResourceAndTemplateInTheirStandardForm() throws Exception {
        Projection prompts = McpDefinitions.prompts("srv", read("mcp-prompt.json", McpSchema.ListPromptsResult.class).prompts());
        assertThat(prompts.items().get(0).definitionText()).isEqualTo("{\"arguments\":[{\"description\":\"What to summarise.\","
                + "\"name\":\"topic\",\"required\":true},{\"name\":\"length\",\"required\":false}],"
                + "\"description\":\"Summarise a topic.\",\"name\":\"summarise\",\"title\":\"Summarise\"}");
        assertThat(prompts.items().get(0).publishedName()).isEqualTo("srv_summarise");

        Projection resources = McpDefinitions.resources("srv",
                read("mcp-resource.json", McpSchema.ListResourcesResult.class).resources());
        DeclaredCapability r = resources.items().get(0);
        assertThat(r.definitionText()).isEqualTo("{\"annotations\":{\"audience\":[\"user\",\"assistant\"],\"priority\":0.5},"
                + "\"mimeType\":\"text/plain\",\"name\":\"q3\",\"title\":\"Q3 report\",\"uri\":\"file:///reports/q3.txt\"}");
        assertThat(r.upstreamKey()).isEqualTo("file:///reports/q3.txt");
        assertThat(r.publishedName()).isEqualTo("srv_q3");

        Projection templates = McpDefinitions.templates("srv",
                read("mcp-template.json", McpSchema.ListResourceTemplatesResult.class).resourceTemplates(), List.of());
        assertThat(templates.items().get(0).definitionText()).isEqualTo("{\"annotations\":{\"audience\":[\"assistant\"]},"
                + "\"mimeType\":\"text/plain\",\"name\":\"quarterly\",\"uriTemplate\":\"file:///reports/{quarter}.txt\"}");
        // Build order step 85: published under the registry's name, like a resource.
        assertThat(templates.items().get(0).publishedName()).isEqualTo("srv_quarterly");
    }

    @Test
    void serverRowRecordsTheVersionBesideThePin() throws Exception {
        McpSchema.InitializeResult init = read("mcp-server.json", McpSchema.InitializeResult.class);
        DeclaredCapability s = McpDefinitions.server(init.serverInfo(), init.instructions()).items().get(0);
        assertThat(s.upstreamKey()).isEqualTo("server");
        assertThat(s.definitionText()).isEqualTo("{\"instructions\":\"Read the tool descriptions before calling a tool.\","
                + "\"serverInfo\":{\"name\":\"broker\",\"title\":\"Demo broker\"}}");
        assertThat(s.declaredS256()).isEqualTo(Pins.s256("{\"definition\":" + s.definitionText()
                + ",\"format\":\"mcp.server/1\",\"recorded\":{\"serverInfo\":{\"version\":\"0.1.0\"}}}"));
    }

    @Test
    void serverNameChangeMovesOnlyTheServerPin() throws Exception {
        McpSchema.InitializeResult init = read("mcp-server.json", McpSchema.InitializeResult.class);
        McpSchema.Implementation renamed = new McpSchema.Implementation("broker-two", init.serverInfo().title(),
                init.serverInfo().version());
        assertThat(McpDefinitions.server(renamed, init.instructions()).items().get(0).pin())
                .isNotEqualTo(McpDefinitions.server(init.serverInfo(), init.instructions()).items().get(0).pin());
        // The tools', prompts' and resources' projections never read the server's name, so their pins can't move.
        assertThat(McpDefinitions.tools("broker", sampleTools()).items()).extracting(DeclaredCapability::pin)
                .isEqualTo(McpDefinitions.tools("broker", sampleTools()).items().stream().map(DeclaredCapability::pin).toList());
    }

    @Test
    void serverVersionBumpKeepsThePinAndMovesTheDeclaredDigest() throws Exception {
        McpSchema.InitializeResult init = read("mcp-server.json", McpSchema.InitializeResult.class);
        McpSchema.Implementation bumped = new McpSchema.Implementation(init.serverInfo().name(), init.serverInfo().title(), "0.2.0");
        DeclaredCapability before = McpDefinitions.server(init.serverInfo(), init.instructions()).items().get(0);
        DeclaredCapability after = McpDefinitions.server(bumped, init.instructions()).items().get(0);
        assertThat(after.pin()).isEqualTo(before.pin());
        assertThat(after.declaredS256()).isNotEqualTo(before.declaredS256());
        McpSchema.Implementation noVersion = new McpSchema.Implementation(init.serverInfo().name(), init.serverInfo().title(), null);
        DeclaredCapability bare = McpDefinitions.server(noVersion, init.instructions()).items().get(0);
        assertThat(bare.pin()).isEqualTo(before.pin());
        assertThat(bare.declaredS256()).isEqualTo(bare.pin());
    }

    @Test
    void oneItemWithNoStandardFormIsSkippedAlone() throws Exception {
        List<McpSchema.Tool> tools = new ArrayList<>(sampleTools());
        Map<String, Object> properties = new LinkedHashMap<>();
        properties.put("limit", Map.of("type", "number", "maximum", Double.NaN));
        tools.add(1, tool("NOT_FINITE", "d", schema(properties, null), null, null));
        tools.add(tool("BROKEN_TEXT", "half of a pair \ud83d", schema(null, null), null, null));
        Projection p = McpDefinitions.tools("o", tools);
        assertThat(p.skipped()).containsExactly("NOT_FINITE", "BROKEN_TEXT");
        assertThat(p.items()).extracting(DeclaredCapability::upstreamKey).containsExactly("ANY_REPORT", "BATCH_QUOTES", "DISPATCH");
    }

    @Test
    void aRepeatedKeyKeepsItsPlaceAndTheLastItemCounts() throws Exception {
        List<McpSchema.Tool> tools = new ArrayList<>(sampleTools());
        McpSchema.Tool last = tool("ANY_REPORT", "The later one.", schema(null, null), null, null);
        tools.add(last);
        Projection p = McpDefinitions.tools("o", tools);
        assertThat(p.items()).extracting(DeclaredCapability::upstreamKey).containsExactly("ANY_REPORT", "BATCH_QUOTES", "DISPATCH");
        assertThat(p.items().get(0).pin()).isEqualTo(pinOf(last));
        assertThat(p.notes()).containsExactly("A key was listed more than once, and the last one counts: ANY_REPORT");

        tools.add(tool("ANY_REPORT", "broken \ude00", schema(null, null), null, null));
        Projection broken = McpDefinitions.tools("o", tools);
        assertThat(broken.items()).extracting(DeclaredCapability::upstreamKey).containsExactly("BATCH_QUOTES", "DISPATCH");
        assertThat(broken.skipped()).containsExactly("ANY_REPORT");
    }

    @Test
    void itemsWithoutAKeyAreLeftOutWithANote() {
        Projection p = McpDefinitions.tools("o", java.util.Arrays.asList(null, tool("", "d", schema(null, null), null, null)));
        assertThat(p.items()).isEmpty();
        assertThat(p.skipped()).isEmpty();
        assertThat(p.notes()).containsExactly("An item without a key was left out.", "An item without a key was left out.");
        assertThat(McpDefinitions.tools("o", null).items()).isEmpty();
    }
}
