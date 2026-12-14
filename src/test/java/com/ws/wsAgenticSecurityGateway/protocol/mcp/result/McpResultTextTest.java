package com.ws.wsAgenticSecurityGateway.protocol.mcp.result;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.modelcontextprotocol.spec.McpSchema;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The one reading of a tool's answer (M2 Stage 6, Decision 12): blocks in order, then the structured part only when
 * no text block carries it; images, audio and binary resources skipped. The demo agents read answers by the same rule.
 */
class McpResultTextTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    private static McpSchema.TextContent text(String t) {
        return new McpSchema.TextContent(t);
    }

    private static JsonNode json(String s) throws Exception {
        return JSON.readTree(s);
    }

    @Test
    @DisplayName("text blocks are joined by a line break; empty ones add nothing")
    void textBlocks() {
        assertThat(McpResultText.live(List.of(text("Price 101.5"), text(""), text("Volume 9")), null))
                .isEqualTo("Price 101.5\nVolume 9");
        assertThat(McpResultText.live(List.of(), null)).isEmpty();
        assertThat(McpResultText.live(null, null)).isEmpty();
    }

    @Test
    @DisplayName("an embedded resource gives its text; a binary one, an image and audio give nothing")
    void embeddedAndBinary() {
        McpSchema.EmbeddedResource doc = new McpSchema.EmbeddedResource(null,
                new McpSchema.TextResourceContents("file:///note.txt", "text/plain", "Quarterly note"));
        McpSchema.EmbeddedResource blob = new McpSchema.EmbeddedResource(null,
                new McpSchema.BlobResourceContents("file:///a.bin", "application/octet-stream", "AAEC"));
        McpSchema.ImageContent image = new McpSchema.ImageContent(null, "iVBORw0KGgo=", "image/png");
        McpSchema.AudioContent audio = new McpSchema.AudioContent(null, "UklGRg==", "audio/wav");
        assertThat(McpResultText.live(List.of(text("Header"), image, doc, blob, audio, text("Footer")), null))
                .isEqualTo("Header\nQuarterly note\nFooter");
    }

    @Test
    @DisplayName("a resource link reads as its name and address, in its place among the blocks, and is never fetched")
    void resourceLink() {
        McpSchema.ResourceLink link = McpSchema.ResourceLink.builder()
                .name("report.pdf").uri("https://files.example/report.pdf").mimeType("application/pdf").build();
        assertThat(McpResultText.live(List.of(text("See"), link, text("Done")), null))
                .isEqualTo("See\nreport.pdf https://files.example/report.pdf\nDone");
    }

    @Test
    @DisplayName("a structured part no text block carries comes last, in its standard form (keys sorted, no spaces)")
    void uncarriedStructured() {
        Map<String, Object> structured = new LinkedHashMap<>();
        structured.put("symbol", "ACME");
        structured.put("price", 101.50);
        structured.put("note", "naïve");
        assertThat(McpResultText.live(List.of(text("Quote ready")), structured))
                .isEqualTo("Quote ready\n{\"note\":\"naïve\",\"price\":101.5,\"symbol\":\"ACME\"}");
        assertThat(McpResultText.live(List.of(), Map.of("echo", "x"))).as("a structured-only answer")
                .isEqualTo("{\"echo\":\"x\"}");
    }

    @Test
    @DisplayName("a text block that is the same JSON carries it: key order, spacing and 101.5 vs 101.50 don't matter")
    void carriedAsSameJson() {
        Map<String, Object> structured = new LinkedHashMap<>();
        structured.put("price", 101.5);
        structured.put("symbol", "ACME");
        String sameJson = "{ \"symbol\": \"ACME\", \"price\": 101.50 }";
        assertThat(McpResultText.live(List.of(text(sameJson)), structured)).isEqualTo(sameJson);
    }

    @Test
    @DisplayName("the single string of a one-member object that equals a text block is carried (a generic wrapper)")
    void carriedAsWrapper() {
        assertThat(McpResultText.live(List.of(text("All good")), Map.of("result", "All good"))).isEqualTo("All good");
        assertThat(McpResultText.live(List.of(text("All good")), Map.of("result", "All good", "extra", 1)))
                .as("two members: not a wrapper")
                .isEqualTo("All good\n{\"extra\":1,\"result\":\"All good\"}");
    }

    @Test
    @DisplayName("true is never 1, a different number isn't the same, and an embedded text never carries it")
    void notCarried() throws Exception {
        assertThat(McpResultText.carried(json("[{\"type\":\"text\",\"text\":\"{\\\"ok\\\":1}\"}]"), json("{\"ok\":true}")))
                .isFalse();
        assertThat(McpResultText.carried(json("[{\"type\":\"text\",\"text\":\"{\\\"n\\\":2}\"}]"), json("{\"n\":2.5}")))
                .isFalse();
        assertThat(McpResultText.carried(
                json("[{\"type\":\"resource\",\"resource\":{\"uri\":\"u\",\"text\":\"{\\\"n\\\":2}\"}}]"),
                json("{\"n\":2}"))).isFalse();
        assertThat(McpResultText.carried(json("[{\"type\":\"text\",\"text\":\"{\\\"n\\\":2} trailing\"}]"),
                json("{\"n\":2}"))).as("one JSON value only").isFalse();
        assertThat(McpResultText.carried(json("[]"), null)).isFalse();
    }

    @Test
    @DisplayName("content blocks are written with their kind, as the protocol writes them")
    void contentJsonKeepsKinds() {
        McpSchema.ResourceLink link = McpSchema.ResourceLink.builder().name("r").uri("https://x/r").build();
        JsonNode blocks = McpResultText.contentJson(List.of(text("a"),
                new McpSchema.ImageContent(null, "AA==", "image/png"), link));
        assertThat(blocks.get(0).get("type").asText()).isEqualTo("text");
        assertThat(blocks.get(1).get("type").asText()).isEqualTo("image");
        assertThat(blocks.get(2).get("type").asText()).isEqualTo("resource_link");
        assertThat(McpResultText.contentJson(null).isArray()).isTrue();
        assertThat(McpResultText.contentJson(null).size()).isZero();
    }

    @Test
    @DisplayName("blocks stored before they kept their kind are read by their shape")
    void typelessBlocks() throws Exception {
        JsonNode legacy = json("[{\"text\":\"Price 1\"},{\"data\":\"AA==\",\"mimeType\":\"image/png\"},"
                + "{\"resource\":{\"uri\":\"u\",\"text\":\"Doc\"}},{\"name\":\"r\",\"uri\":\"https://x/r\"}]");
        assertThat(McpResultText.of(legacy, null)).isEqualTo("Price 1\nDoc\nr https://x/r");
        assertThat(McpResultText.of(json("\"[]\""), null)).as("an old empty record").isEmpty();
    }

    @Test
    @DisplayName("live and from JSON give the same text for the same answer")
    void liveEqualsJson() {
        List<McpSchema.Content> content = List.of(text("Header"), McpSchema.ResourceLink.builder()
                .name("r").uri("https://x/r").build());
        Map<String, Object> structured = Map.of("rows", List.of(1, 2, 3));
        assertThat(McpResultText.of(McpResultText.contentJson(content), McpResultText.structuredJson(structured)))
                .isEqualTo(McpResultText.live(content, structured))
                .isEqualTo("Header\nr https://x/r\n{\"rows\":[1,2,3]}");
    }
}
