package com.ws.wsAgenticSecurityGateway.protocol.mcp.inbound;

import com.ws.wsAgenticSecurityGateway.capabilityRegistry.model.CapabilityDescriptor;

/**
 * What every MCP door (HTTP, stateless, stdio) shows agents for a tool: its description, input schema and, only where
 * an admin approved them, its title and output schema (engine plan, build order step 41). The gateway's own
 * implementation shows a reviewed tool with the wording that was approved for it, so a tool server can't change what
 * agents read without an admin seeing it first. Without one, every door shows what the tool declares, with no title
 * and no output schema, as before.
 */
public interface ToolListing {

    /** What agents are shown for this tool now. Never null; never throws. */
    View view(CapabilityDescriptor descriptor);

    /** The listing every door used before (and uses when nothing else is set): no title and no output schema. */
    ToolListing PLAIN = ToolListing::plain;

    /** A tool as it declares itself, without its title or output schema. */
    static View plain(CapabilityDescriptor d) {
        return d == null ? new View(null, null, null, null) : new View(null, d.getDescription(), d.getInputSchema(), null);
    }

    /**
     * What agents are shown.
     *
     * <p>No output schema reaches agents unless an admin approved the tool's version and every answer checked so far
     * matched it: the library wraps a tool's call handler to require a structured result only when the listed tool has
     * an output schema, and that wrapper turns a text-only answer into an error.
     *
     * @param title        the display title, or null for none
     * @param description  the description, or null for none
     * @param inputSchema  the input schema as JSON text, or null
     * @param outputSchema the output schema as JSON text, or null for none
     */
    record View(String title, String description, String inputSchema, String outputSchema) {

        /**
         * What a door compares to tell whether a listed tool changed (the published name first). Each part is written
         * with its length, so no text in one part can pass for another, and a missing part differs from an empty one.
         */
        public String signature(String publicName) {
            StringBuilder b = new StringBuilder();
            for (String part : new String[]{publicName, title, description, inputSchema, outputSchema}) {
                if (part == null) {
                    b.append("-;");
                } else {
                    b.append(part.length()).append(':').append(part).append(';');
                }
            }
            return b.toString();
        }
    }
}
