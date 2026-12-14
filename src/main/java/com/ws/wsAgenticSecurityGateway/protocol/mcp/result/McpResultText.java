package com.ws.wsAgenticSecurityGateway.protocol.mcp.result;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.ObjectReader;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.util.TokenBuffer;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.Rfc8785;
import io.modelcontextprotocol.spec.McpSchema;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * The text of an MCP tool's answer, as the gateway reads it for the egress check, live and when a stored record is
 * read again (design Decision 12). One function over the answer's JSON, so both read the same parts in the same order:
 *
 * <ul>
 *   <li>in the order the blocks come: a text block's text; an embedded resource's text; a resource link as its name
 *       and address (never fetched);</li>
 *   <li>then the structured part, in its standard form (RFC 8785), unless a text block already carries it: a text that
 *       is the same JSON, or the one string of a single-member object (a generic wrapper around the text);</li>
 *   <li>joined by a line break. Images, audio and binary resources are skipped.</li>
 * </ul>
 *
 * <p>The demo agents read an answer by the same rule (a2a-sample-agents, mcp_tools.py {@code _result_text}). The text
 * is never sent anywhere: the egress check masks it before it classifies or measures it.
 */
public final class McpResultText {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final TypeReference<List<McpSchema.Content>> CONTENT_LIST = new TypeReference<>() {
    };
    private static final ObjectReader STRICT = MAPPER.readerFor(JsonNode.class)
            .with(DeserializationFeature.FAIL_ON_TRAILING_TOKENS);

    private McpResultText() {
    }

    /** The text of an answer the gateway just received. */
    public static String live(List<McpSchema.Content> content, Map<String, Object> structured) {
        return of(contentJson(content), structuredJson(structured));
    }

    /**
     * The content blocks as the protocol writes them, each with its {@code type}, so a stored record keeps what kind
     * each block was. An empty array for no blocks.
     */
    public static JsonNode contentJson(List<McpSchema.Content> content) {
        if (content == null || content.isEmpty()) {
            return JsonNodeFactory.instance.arrayNode();
        }
        try (TokenBuffer buffer = new TokenBuffer(MAPPER, false)) {
            MAPPER.writerFor(CONTENT_LIST).writeValue(buffer, content);
            return MAPPER.readTree(buffer.asParser());
        } catch (Exception e) {
            throw new IllegalStateException("A tool answer's content couldn't be read", e);
        }
    }

    /** The structured part as JSON; null when there is none. */
    public static JsonNode structuredJson(Map<String, Object> structured) {
        return structured == null ? null : MAPPER.valueToTree(structured);
    }

    /**
     * The text of an answer's JSON: its content array and its structured part (null or missing when there is none).
     * A block without a {@code type} (records stored before blocks kept their kind) is read by its shape.
     */
    public static String of(JsonNode content, JsonNode structured) {
        List<String> parts = new ArrayList<>();
        List<String> texts = textBlocks(content);
        if (content != null && content.isArray()) {
            for (JsonNode block : content) {
                String part = switch (kindOf(block)) {
                    case "text" -> nonEmpty(block.get("text"));
                    case "resource" -> nonEmpty(block.path("resource").get("text"));
                    case "resource_link" -> link(block);
                    default -> null; // images, audio, and anything this reading doesn't know
                };
                if (part != null) {
                    parts.add(part);
                }
            }
        }
        if (present(structured) && !carried(texts, structured)) {
            parts.add(standard(structured));
        }
        return String.join("\n", parts);
    }

    /** Whether the answer's text blocks already carry its structured part, so it isn't read (or stored) twice. */
    public static boolean carried(JsonNode content, JsonNode structured) {
        return present(structured) && carried(textBlocks(content), structured);
    }

    private static boolean carried(List<String> texts, JsonNode structured) {
        String wanted = canonical(structured);
        for (String t : texts) {
            if (wanted != null && wanted.equals(canonical(parse(t)))) {
                return true;
            }
        }
        if (structured.isObject() && structured.size() == 1) {
            JsonNode only = structured.elements().next();
            return only.isTextual() && texts.contains(only.textValue());
        }
        return false;
    }

    /** The non-empty texts of the text blocks, in order. */
    private static List<String> textBlocks(JsonNode content) {
        List<String> texts = new ArrayList<>();
        if (content != null && content.isArray()) {
            for (JsonNode block : content) {
                if ("text".equals(kindOf(block))) {
                    String t = nonEmpty(block.get("text"));
                    if (t != null) {
                        texts.add(t);
                    }
                }
            }
        }
        return texts;
    }

    /** A block's kind: its {@code type}, or for a block stored without one, what its shape says. */
    private static String kindOf(JsonNode block) {
        if (block == null || !block.isObject()) {
            return "";
        }
        JsonNode type = block.get("type");
        if (type != null && type.isTextual()) {
            return type.textValue();
        }
        if (block.path("text").isTextual()) {
            return "text";
        }
        if (block.path("resource").isObject()) {
            return "resource";
        }
        if (block.path("uri").isTextual() && block.has("name") && !block.has("data")) {
            return "resource_link";
        }
        return "";
    }

    private static String link(JsonNode block) {
        List<String> words = new ArrayList<>(2);
        String name = nonEmpty(block.get("name"));
        String uri = nonEmpty(block.get("uri"));
        if (name != null) {
            words.add(name);
        }
        if (uri != null) {
            words.add(uri);
        }
        return words.isEmpty() ? null : String.join(" ", words);
    }

    private static String nonEmpty(JsonNode node) {
        return node != null && node.isTextual() && !node.textValue().isEmpty() ? node.textValue() : null;
    }

    private static boolean present(JsonNode node) {
        return node != null && !node.isNull() && !node.isMissingNode();
    }

    /** The structured part in its standard form; a value the standard can't write is read as plain JSON. */
    private static String standard(JsonNode structured) {
        String s = canonical(structured);
        return s != null ? s : structured.toString();
    }

    private static String canonical(JsonNode node) {
        if (node == null) {
            return null;
        }
        try {
            return Rfc8785.text(node);
        } catch (RuntimeException e) {
            return null;
        }
    }

    /** A text block read as JSON; null when it isn't one JSON value. */
    private static JsonNode parse(String text) {
        String t = text.strip();
        if (t.isEmpty()) {
            return null;
        }
        char first = t.charAt(0);
        if (first != '{' && first != '[' && first != '"' && first != '-' && !Character.isDigit(first)
                && !t.equals("true") && !t.equals("false") && !t.equals("null")) {
            return null; // plain words: never JSON, so skip the parse
        }
        try {
            return STRICT.readValue(t);
        } catch (Exception e) {
            return null;
        }
    }
}
