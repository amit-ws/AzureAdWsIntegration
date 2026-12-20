package com.ws.wsAgenticSecurityGateway.protocol.mcp.inbound;

import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;
import io.modelcontextprotocol.spec.McpSchema;

/**
 * What every MCP door (HTTP, stateless, stdio) lists for a tool: its public name and what its {@link ToolListing}
 * shows (engine plan, build order step 41).
 *
 * <p>The library wraps a tool's call handler to require a structured result only when the listed tool has an output
 * schema, and that wrapper turns a text-only answer into an error. So an output schema is listed only where the
 * listing says (an approved version whose answers matched it); otherwise a tool that declares one upstream but answers
 * with text reaches agents as that text.
 */
final class ListedTool {

    private ListedTool() {
    }

    /** The tool as a door lists it, with the description and input schema it declares, as before. */
    static McpSchema.Tool of(CapabilityDescriptor descriptor) {
        return of(descriptor, ToolListing.plain(descriptor));
    }

    /** The tool as a door lists it: its public name and what the listing shows. */
    static McpSchema.Tool of(CapabilityDescriptor descriptor, ToolListing.View view) {
        ToolListing.View v = view == null ? ToolListing.plain(descriptor) : view;
        McpSchema.Tool.Builder b = McpSchema.Tool.builder()
                .name(descriptor.getPublicName())
                .description(v.description())
                .inputSchema(v.inputSchema());
        if (v.title() != null) {
            b.title(v.title());
        }
        if (v.outputSchema() != null) {
            b.outputSchema(v.outputSchema());
        }
        return b.build();
    }

    /** What the listing shows for a tool: never throws (a listing that fails shows the tool as before). */
    static ToolListing.View view(ToolListing listing, CapabilityDescriptor descriptor) {
        if (listing == null) {
            return ToolListing.plain(descriptor);
        }
        try {
            ToolListing.View v = listing.view(descriptor);
            return v != null ? v : ToolListing.plain(descriptor);
        } catch (RuntimeException e) {
            return ToolListing.plain(descriptor);
        }
    }
}
