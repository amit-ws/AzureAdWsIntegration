package com.ws.wsAgenticSecurityGateway.postprocessor.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.result.McpResultText;

/**
 * The text of a stored capability record, read the way the live egress check read the answer when it arrived (design
 * Decision 12), so re-running the check gives the same findings and volume as the live check did:
 *
 * <ul>
 *   <li>a tool-call record goes through McpResultText (its blocks, then its structured part when stored);</li>
 *   <li>a resource-read record gives the texts of its text contents, as the adapter joins them;</li>
 *   <li>the orchestration record of a skill or a prompt gives the content string it keeps, already the live text.</li>
 * </ul>
 */
public final class RecordText {

    private RecordText() {
    }

    /** The record's text; null when it holds no answer to read. */
    public static String of(AuditEventType event, JsonNode payload) {
        if (event == null || payload == null || payload.isNull() || payload.isMissingNode()) {
            return null;
        }
        return switch (event) {
            case CLIENT_TOOL_INVOCATION -> McpResultText.of(payload.get("content"), payload.get("structuredContent"));
            case CLIENT_RESOURCE_READ -> resourceText(payload.get("content"));
            case ORCHESTRATION_RESPONSE_RETURNED -> {
                JsonNode content = payload.get("content");
                yield content != null && content.isTextual() ? content.textValue() : null;
            }
            default -> null;
        };
    }

    /** The text contents, joined as McpAdapter joins a resource's (a binary content has no text). */
    private static String resourceText(JsonNode contents) {
        if (contents == null || !contents.isArray()) {
            return null;
        }
        StringBuilder sb = new StringBuilder();
        for (JsonNode c : contents) {
            JsonNode text = c.get("text");
            if (text != null && text.isTextual()) {
                if (sb.length() > 0) {
                    sb.append("\n");
                }
                sb.append(text.textValue());
            }
        }
        return sb.toString();
    }
}
