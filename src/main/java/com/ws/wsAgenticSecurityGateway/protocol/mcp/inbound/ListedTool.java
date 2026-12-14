package com.ws.wsAgenticSecurityGateway.protocol.mcp.inbound;

import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import io.modelcontextprotocol.spec.McpSchema;

/**
 * What every MCP door (HTTP, stateless, stdio) lists for a tool: its public name, description and input schema.
 *
 * <p>No output schema reaches agents before M5 (M2 design Decision 11, O7). The library wraps a tool's call handler
 * to require a structured result only when the listed tool has an output schema, and that wrapper turns a text-only
 * answer into an error. So a tool that declares an output schema upstream but answers with text reaches agents as that
 * text. The registry keeps no output schema for a tool, so no door can list one by mistake.
 */
final class ListedTool {

    private ListedTool() {
    }

    static McpSchema.Tool of(CapabilityDescriptor descriptor) {
        return McpSchema.Tool.builder()
                .name(descriptor.getPublicName())
                .description(descriptor.getDescription())
                .inputSchema(descriptor.getInputSchema())
                .build();
    }
}
