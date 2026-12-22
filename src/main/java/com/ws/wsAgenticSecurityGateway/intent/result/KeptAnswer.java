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
 * A step's whole answer as it is kept for finishing the answer: a tool's (build order step 71) with every content
 * block, the structured part and the tool's own error flag, exactly as the approved call got them; and since build
 * order step 88 a prompt's (its description and messages) or a resource read's (its contents); and since build order
 * step 89 work handed to another agent's: that agent's whole reply (its task or its message). The agent that finishes
 * the answer gets the same answer it would have got had the step run then: a tool's upstream {@code _meta} isn't kept
 * (the gateway never passes it on), and a prompt's, read's or reply's answer is kept whole, as the door hands it on.
 * {@link #toString()} never shows the answer.
 *
 * @param kind       {@link #TOOL}, {@link #PROMPT}, {@link #RESOURCE} or {@link #SKILL}: which step kept it
 * @param content    a tool's answer: its content blocks (empty for the other kinds)
 * @param toolError  whether the tool marked its answer as its own failure (false for the other kinds)
 * @param structured the tool's structured part, or null
 * @param prompt     a prompt's answer, or null
 * @param contents   a resource read's contents, or null
 * @param reply      the other agent's reply to work handed to it, or null
 */
public record KeptAnswer(String kind, List<McpSchema.Content> content, boolean toolError,
                         Map<String, Object> structured, McpSchema.GetPromptResult prompt,
                         List<McpSchema.ResourceContents> contents, JsonNode reply) {

    public static final String TOOL = "TOOL";
    public static final String PROMPT = "PROMPT";
    public static final String RESOURCE = "RESOURCE";
    /** Build order step 89: work handed to another agent. */
    public static final String SKILL = "SKILL";

    /** A tool's answer, stored as it has been since build order step 71. */
    static final int FORMAT = 1;
    /**
     * Build order step 88: a prompt's or a resource read's answer, which names its kind; since build order step 89 the
     * other agent's reply to work handed to it too.
     */
    static final int READ_FORMAT = 2;

    private static final ObjectMapper JSON = new ObjectMapper()
            .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false)
            .setSerializationInclusion(JsonInclude.Include.NON_NULL);

    public KeptAnswer {
        kind = PROMPT.equals(kind) || RESOURCE.equals(kind) || SKILL.equals(kind) ? kind : TOOL;
        content = content == null ? List.of() : List.copyOf(content);
        structured = structured == null ? null : Map.copyOf(structured);
        contents = contents == null ? null : List.copyOf(contents);
        reply = reply == null ? null : reply.deepCopy();
        if (PROMPT.equals(kind) && prompt == null || RESOURCE.equals(kind) && contents == null
                || SKILL.equals(kind) && (reply == null || !reply.isObject())) {
            throw new IllegalArgumentException("A kept answer needs its step's answer");
        }
    }

    /** The other agent's reply, a copy each time: the kept answer itself never changes. */
    @Override
    public JsonNode reply() {
        return reply == null ? null : reply.deepCopy();
    }

    /** A tool's answer: its blocks, its error flag and its structured part. */
    public KeptAnswer(List<McpSchema.Content> content, boolean toolError, Map<String, Object> structured) {
        this(TOOL, content, toolError, structured, null, null, null);
    }

    /** Build order step 88: a prompt's answer, as the approved fetch got it. */
    public static KeptAnswer ofPrompt(McpSchema.GetPromptResult prompt) {
        return new KeptAnswer(PROMPT, null, false, null, prompt, null, null);
    }

    /** Build order step 88: a resource read's contents, as the approved read got them. */
    public static KeptAnswer ofResource(List<McpSchema.ResourceContents> contents) {
        return new KeptAnswer(RESOURCE, null, false, null, null, contents, null);
    }

    /**
     * Build order step 89: the other agent's reply to work handed to it (its task or its message), as the approved
     * handover got it.
     */
    public static KeptAnswer ofSkill(JsonNode reply) {
        return new KeptAnswer(SKILL, null, false, null, null, null, reply);
    }

    /** The answer as the MCP door hands a tool's back: its blocks, its structured part and its error flag. */
    public McpSchema.CallToolResult toolResult() {
        return new McpSchema.CallToolResult(content, toolError, structured, null);
    }

    /** The stored form: canonical-order JSON with a format number. */
    String toJson() {
        try {
            ObjectNode root = JSON.createObjectNode();
            if (PROMPT.equals(kind) || RESOURCE.equals(kind) || SKILL.equals(kind)) {
                root.put("v", READ_FORMAT);
                root.put("kind", kind);
                if (PROMPT.equals(kind)) {
                    root.set("prompt", JSON.valueToTree(prompt));
                } else if (SKILL.equals(kind)) {
                    root.set("reply", reply.deepCopy());
                } else {
                    ArrayNode items = root.putArray("contents");
                    for (McpSchema.ResourceContents c : contents) {
                        items.add(JSON.valueToTree(c));
                    }
                }
                return JSON.writeValueAsString(root);
            }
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

    /**
     * Reads the stored form strictly: a tool's (format 1: every block a content block, the flag a boolean), or a
     * prompt's, a resource read's or another agent's reply (format 2: its kind, then a prompt answer, every item a
     * resource's contents, or the reply as an object).
     */
    static KeptAnswer fromJson(String json) {
        try {
            JsonNode root = JSON.readTree(json);
            if (root == null || !root.isObject()) {
                throw new IllegalArgumentException("Not a kept answer");
            }
            if (root.path("v").asInt(-1) == READ_FORMAT) {
                return readFromJson(root);
            }
            if (root.path("v").asInt(-1) != FORMAT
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

    private static KeptAnswer readFromJson(JsonNode root) throws Exception {
        String kind = root.path("kind").asText("");
        if (PROMPT.equals(kind) && root.path("prompt").isObject()) {
            McpSchema.GetPromptResult prompt = JSON.treeToValue(root.get("prompt"), McpSchema.GetPromptResult.class);
            if (prompt == null || prompt.messages() == null) {
                throw new IllegalArgumentException("Not a kept answer");
            }
            return ofPrompt(prompt);
        }
        if (RESOURCE.equals(kind) && root.path("contents").isArray()) {
            List<McpSchema.ResourceContents> items = new ArrayList<>();
            for (JsonNode c : root.get("contents")) {
                McpSchema.ResourceContents item = JSON.treeToValue(c, McpSchema.ResourceContents.class);
                if (item == null) {
                    throw new IllegalArgumentException("Not a kept answer");
                }
                items.add(item);
            }
            return ofResource(items);
        }
        if (SKILL.equals(kind) && root.path("reply").isObject()) {
            return ofSkill(root.get("reply"));
        }
        throw new IllegalArgumentException("Not a kept answer");
    }

    @Override
    public String toString() {
        if (PROMPT.equals(kind)) {
            return "KeptAnswer[prompt, " + (prompt.messages() != null ? prompt.messages().size() : 0) + " message(s)]";
        }
        if (RESOURCE.equals(kind)) {
            return "KeptAnswer[resource, " + contents.size() + " item(s)]";
        }
        if (SKILL.equals(kind)) {
            return "KeptAnswer[reply]";
        }
        return "KeptAnswer[" + content.size() + " block(s), toolError=" + toolError + "]";
    }
}
