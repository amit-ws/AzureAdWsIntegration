package com.ws.wsAgenticSecurityGateway.intent.result;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import io.modelcontextprotocol.spec.McpSchema;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * A tool's whole answer as it is kept for finishing the answer (build order step 71): every content block, the
 * structured part and the tool's own error flag, exactly as the approved call got them, so the agent that finishes the
 * answer gets the same answer it would have got had the call run then. Upstream {@code _meta} isn't kept (the gateway
 * never passes it on). {@link #toString()} never shows the answer.
 *
 * @param content    the answer's content blocks
 * @param toolError  whether the tool marked its answer as its own failure
 * @param structured the tool's structured part, or null
 */
public record KeptAnswer(List<McpSchema.Content> content, boolean toolError, Map<String, Object> structured) {

    static final int FORMAT = 1;

    private static final ObjectMapper JSON = new ObjectMapper()
            .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false)
            .setSerializationInclusion(JsonInclude.Include.NON_NULL);

    public KeptAnswer {
        content = content == null ? List.of() : List.copyOf(content);
        structured = structured == null ? null : Map.copyOf(structured);
    }

    /** The answer as the MCP door hands it back: its blocks, its structured part and its error flag. */
    public McpSchema.CallToolResult toolResult() {
        return new McpSchema.CallToolResult(content, toolError, structured, null);
    }

    /** The stored form: canonical-order JSON with a format number. */
    String toJson() {
        try {
            ObjectNode root = JSON.createObjectNode();
            root.put("v", FORMAT);
            ArrayNode blocks = root.putArray("content");
            for (McpSchema.Content c : content) {
                blocks.add(JSON.valueToTree(c));
            }
            root.put("isError", toolError);
            if (structured != null) {
                root.set("structuredContent", JSON.valueToTree(structured));
            }
            return JSON.writeValueAsString(root);
        } catch (Exception e) {
            throw new IllegalArgumentException("This answer can't be kept");
        }
    }

    /** Reads the stored form strictly: its format, every block a content block, the flag a boolean. */
    static KeptAnswer fromJson(String json) {
        try {
            JsonNode root = JSON.readTree(json);
            if (root == null || !root.isObject() || root.path("v").asInt(-1) != FORMAT
                    || !root.path("content").isArray() || !root.path("isError").isBoolean()) {
                throw new IllegalArgumentException("Not a kept answer");
            }
            List<McpSchema.Content> blocks = new ArrayList<>();
            for (JsonNode b : root.get("content")) {
                McpSchema.Content c = JSON.treeToValue(b, McpSchema.Content.class);
                if (c == null) {
                    throw new IllegalArgumentException("Not a kept answer");
                }
                blocks.add(c);
            }
            JsonNode s = root.get("structuredContent");
            Map<String, Object> structured = s != null && s.isObject()
                    ? JSON.convertValue(s, new TypeReference<Map<String, Object>>() { }) : null;
            return new KeptAnswer(blocks, root.get("isError").booleanValue(), structured);
        } catch (IllegalArgumentException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalArgumentException("Not a kept answer");
        }
    }

    @Override
    public String toString() {
        return "KeptAnswer[" + content.size() + " block(s), toolError=" + toolError + "]";
    }
}
