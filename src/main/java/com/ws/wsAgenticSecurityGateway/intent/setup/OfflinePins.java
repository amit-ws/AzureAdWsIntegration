package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.Projection;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.pin.A2aDefinitions;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.capability.pin.McpDefinitions;
import io.modelcontextprotocol.spec.McpSchema;

/**
 * Pins computed away from any running server: from a saved tools/list answer or a saved agent card, through the very
 * projections the gateway uses when it connects, so a reference set of pins (a business's config pack, a test) can be
 * prepared and checked offline.
 */
public final class OfflinePins {

    private static final ObjectMapper JSON = JsonMapper.builder()
            .disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .build();

    private OfflinePins() {
    }

    /**
     * The pins of a saved declaration: a tools/list answer (bare, or inside a JSON-RPC reply's result) gives the
     * owner's tools; anything else is read as an agent card and gives its CARD and SKILL rows.
     *
     * @param owner the server's or agent's name in the gateway (it shapes only the published names, never a pin)
     * @param saved the saved JSON text
     */
    public static Projection pinsOf(String owner, String saved) {
        JsonNode root;
        try {
            root = JSON.readTree(saved);
        } catch (JsonProcessingException e) {
            throw new IllegalArgumentException("The saved declaration couldn't be read.");
        }
        JsonNode listing = toolListing(root);
        if (listing != null) {
            try {
                McpSchema.ListToolsResult result = JSON.treeToValue(listing, McpSchema.ListToolsResult.class);
                return McpDefinitions.tools(owner, result.tools());
            } catch (JsonProcessingException | IllegalArgumentException e) {
                throw new IllegalArgumentException("The saved tool list couldn't be read.");
            }
        }
        return A2aDefinitions.of(owner, saved);
    }

    private static JsonNode toolListing(JsonNode root) {
        if (root == null || !root.isObject()) {
            return null;
        }
        if (root.path("tools").isArray()) {
            return root;
        }
        JsonNode result = root.get("result");
        return result != null && result.path("tools").isArray() ? result : null;
    }
}
