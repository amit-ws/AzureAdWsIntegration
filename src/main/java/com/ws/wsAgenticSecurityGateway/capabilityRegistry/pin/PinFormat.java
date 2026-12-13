package com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin;

/**
 * The released projection formats. Each pin carries its format's tag, and a tag is a contract: a change to what a
 * format projects gets a new tag (for example mcp.tool/2), never a silent change, and a tag never names a library
 * version, so a library upgrade alone never re-pins anything.
 */
public enum PinFormat {
    MCP_TOOL("mcp.tool/1", "MCP", "TOOL"),
    MCP_PROMPT("mcp.prompt/1", "MCP", "PROMPT"),
    MCP_RESOURCE("mcp.resource/1", "MCP", "RESOURCE"),
    MCP_RESOURCE_TEMPLATE("mcp.resource-template/1", "MCP", "RESOURCE_TEMPLATE"),
    MCP_SERVER("mcp.server/1", "MCP", "SERVER"),
    A2A_SKILL("a2a.skill/1", "A2A", "SKILL"),
    A2A_CARD("a2a.card/1", "A2A", "CARD");

    private final String tag;
    private final String protocol;
    private final String kind;

    PinFormat(String tag, String protocol, String kind) {
        this.tag = tag;
        this.protocol = protocol;
        this.kind = kind;
    }

    /** The tag hashed with every definition, such as "mcp.tool/1". */
    public String tag() {
        return tag;
    }

    /** MCP or A2A. */
    public String protocol() {
        return protocol;
    }

    /** TOOL, PROMPT, RESOURCE, RESOURCE_TEMPLATE, SERVER, SKILL or CARD. */
    public String kind() {
        return kind;
    }

    /** The format with this tag, or null when the tag isn't a released one. */
    public static PinFormat ofTag(String tag) {
        for (PinFormat f : values()) {
            if (f.tag.equals(tag)) {
                return f;
            }
        }
        return null;
    }
}
