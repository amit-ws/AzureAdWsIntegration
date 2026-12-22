package com.ws.wsAgenticSecurityGateway.protocol.mcp.capability.pin;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.BooleanNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.fasterxml.jackson.databind.node.TextNode;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.DeclaredCapability;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.PinFormat;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.Pins;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.Projection;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.capability.service.McpCapabilityRegistrar;
import io.modelcontextprotocol.spec.McpSchema;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Set;
import java.util.HashSet;
import java.util.Map;
import java.util.function.Function;

/**
 * What a tool server declares, as the gateway reads it: the MCP library's own records (the same ones the gateway
 * registers and passes on), projected member by member into the released formats, each with its pin.
 *
 * <ul>
 *   <li><b>mcp.tool/1:</b> name, title, description, inputSchema {type, properties, required, additionalProperties,
 *       $defs, definitions}, outputSchema (whole), annotations {title, readOnlyHint, destructiveHint, idempotentHint,
 *       openWorldHint, returnDirect}.</li>
 *   <li><b>mcp.prompt/1:</b> name, title, description, arguments [{name, title, description, required}].</li>
 *   <li><b>mcp.resource/1:</b> uri, name, title, description, mimeType, annotations {audience, priority}; size is
 *       left out (it moves with the content).</li>
 *   <li><b>mcp.resource-template/1:</b> uriTemplate, name, title, description, mimeType, annotations.</li>
 *   <li><b>mcp.server/1:</b> serverInfo {name, title} and instructions; serverInfo.version is recorded beside the
 *       pin, so a version bump alone never moves it.</li>
 * </ul>
 *
 * <p>At every member a format names, null, absent, "" and [] count as not declared; an object counts whenever it's
 * there, even {}; everything below a named member is kept exactly as parsed. _meta, the owner's name and the address
 * are never part of a definition. One item with no standard form is skipped and its key listed; the others go on.
 */
public final class McpDefinitions {

    /** Plain Jackson, so nulls inside a declared value are kept as nulls. */
    private static final ObjectMapper JSON = JsonMapper.builder().build();
    private static final JsonNodeFactory NODES = JsonNodeFactory.instance;

    /** The owner row's fixed key. */
    public static final String SERVER_KEY = "server";

    private McpDefinitions() {
    }

    /** A server's tools, published as owner_tool. */
    public static Projection tools(String owner, List<McpSchema.Tool> tools) {
        return project(tools, PinFormat.MCP_TOOL, McpSchema.Tool::name,
                name -> McpCapabilityRegistrar.buildPublicName(owner, name), McpDefinitions::tool);
    }

    /**
     * One tool as a listing would keep it, with the same key digest and pin, so what is recorded about its answers
     * lines up with its kept declaration. Throws IllegalArgumentException when the tool has no name or no standard
     * form (a listing skips such a tool too).
     */
    public static DeclaredCapability tool(String owner, McpSchema.Tool tool) {
        if (tool == null || tool.name() == null || tool.name().isEmpty()) {
            throw new IllegalArgumentException("A tool without a name has no record");
        }
        return DeclaredCapability.of(PinFormat.MCP_TOOL, tool.name(),
                McpCapabilityRegistrar.buildPublicName(owner, tool.name()), tool(tool), null);
    }

    /** A server's prompts, published under the registry's name. */
    public static Projection prompts(String owner, List<McpSchema.Prompt> prompts) {
        return project(prompts, PinFormat.MCP_PROMPT, McpSchema.Prompt::name,
                name -> McpCapabilityRegistrar.buildPublicName(owner, name), McpDefinitions::prompt);
    }

    /** A server's resources, keyed by uri and published under the registry's name (built from the resource's name). */
    public static Projection resources(String owner, List<McpSchema.Resource> resources) {
        Map<String, String> names = new LinkedHashMap<>();
        if (resources != null) {
            for (McpSchema.Resource r : resources) {
                if (r != null && r.uri() != null) {
                    names.put(r.uri(), r.name() == null ? null : McpCapabilityRegistrar.buildPublicName(owner, r.name()));
                }
            }
        }
        return project(resources, PinFormat.MCP_RESOURCE, McpSchema.Resource::uri, names::get, McpDefinitions::resource);
    }

    /**
     * A server's resource templates, keyed by uriTemplate and published under the registry's name, built from the
     * template's name (build order step 85). One the gateway leaves out (no name, not a template, too long, or a name
     * one of the server's resources already has) is kept with no published name, as the registry publishes none.
     */
    public static Projection templates(String owner, List<McpSchema.ResourceTemplate> templates,
                                       List<McpSchema.Resource> resources) {
        Set<String> taken = new HashSet<>();
        if (resources != null) {
            for (McpSchema.Resource r : resources) {
                if (r != null && r.uri() != null && r.name() != null) {
                    taken.add(McpCapabilityRegistrar.buildPublicName(owner, r.name()));
                }
            }
        }
        Map<String, String> names = new LinkedHashMap<>();
        if (templates != null) {
            for (McpSchema.ResourceTemplate t : templates) {
                if (t == null || t.uriTemplate() == null) {
                    continue;
                }
                String name = McpCapabilityRegistrar.publishedTemplateName(owner, t);
                names.put(t.uriTemplate(), name != null && taken.add(name) ? name : null);
            }
        }
        return project(templates, PinFormat.MCP_RESOURCE_TEMPLATE, McpSchema.ResourceTemplate::uriTemplate,
                names::get, McpDefinitions::template);
    }

    /** The server's own row: serverInfo {name, title} and instructions, with serverInfo.version recorded beside. */
    public static Projection server(McpSchema.Implementation serverInfo, String instructions) {
        ObjectNode d = NODES.objectNode();
        ObjectNode recorded = null;
        if (serverInfo != null) {
            ObjectNode info = NODES.objectNode();
            Pins.member(info, "name", text(serverInfo.name()));
            Pins.member(info, "title", text(serverInfo.title()));
            d.set("serverInfo", info);
            if (Pins.isDeclared(text(serverInfo.version()))) {
                recorded = NODES.objectNode();
                ObjectNode version = NODES.objectNode();
                version.set("version", text(serverInfo.version()));
                recorded.set("serverInfo", version);
            }
        }
        Pins.member(d, "instructions", text(instructions));
        try {
            return new Projection(List.of(DeclaredCapability.of(PinFormat.MCP_SERVER, SERVER_KEY, null, d, recorded)),
                    List.of(), List.of());
        } catch (IllegalArgumentException e) {
            return new Projection(List.of(), List.of(SERVER_KEY), List.of());
        }
    }

    static ObjectNode tool(McpSchema.Tool t) {
        ObjectNode d = NODES.objectNode();
        Pins.member(d, "name", text(t.name()));
        Pins.member(d, "title", text(t.title()));
        Pins.member(d, "description", text(t.description()));
        McpSchema.JsonSchema s = t.inputSchema();
        if (s != null) {
            ObjectNode in = NODES.objectNode();
            Pins.member(in, "type", text(s.type()));
            Pins.member(in, "properties", tree(s.properties()));
            Pins.member(in, "required", tree(s.required()));
            Pins.member(in, "additionalProperties", flag(s.additionalProperties()));
            Pins.member(in, "$defs", tree(s.defs()));
            Pins.member(in, "definitions", tree(s.definitions()));
            d.set("inputSchema", in);
        }
        Pins.member(d, "outputSchema", tree(t.outputSchema()));
        McpSchema.ToolAnnotations a = t.annotations();
        if (a != null) {
            ObjectNode hints = NODES.objectNode();
            Pins.member(hints, "title", text(a.title()));
            Pins.member(hints, "readOnlyHint", flag(a.readOnlyHint()));
            Pins.member(hints, "destructiveHint", flag(a.destructiveHint()));
            Pins.member(hints, "idempotentHint", flag(a.idempotentHint()));
            Pins.member(hints, "openWorldHint", flag(a.openWorldHint()));
            Pins.member(hints, "returnDirect", flag(a.returnDirect()));
            d.set("annotations", hints);
        }
        return d;
    }

    static ObjectNode prompt(McpSchema.Prompt p) {
        ObjectNode d = NODES.objectNode();
        Pins.member(d, "name", text(p.name()));
        Pins.member(d, "title", text(p.title()));
        Pins.member(d, "description", text(p.description()));
        if (p.arguments() != null && !p.arguments().isEmpty()) {
            ArrayNode args = NODES.arrayNode();
            for (McpSchema.PromptArgument arg : p.arguments()) {
                if (arg == null) {
                    args.addNull();
                    continue;
                }
                ObjectNode a = NODES.objectNode();
                Pins.member(a, "name", text(arg.name()));
                Pins.member(a, "title", text(arg.title()));
                Pins.member(a, "description", text(arg.description()));
                Pins.member(a, "required", flag(arg.required()));
                args.add(a);
            }
            d.set("arguments", args);
        }
        return d;
    }

    static ObjectNode resource(McpSchema.Resource r) {
        ObjectNode d = NODES.objectNode();
        Pins.member(d, "uri", text(r.uri()));
        Pins.member(d, "name", text(r.name()));
        Pins.member(d, "title", text(r.title()));
        Pins.member(d, "description", text(r.description()));
        Pins.member(d, "mimeType", text(r.mimeType()));
        annotations(d, r.annotations());
        return d;
    }

    static ObjectNode template(McpSchema.ResourceTemplate t) {
        ObjectNode d = NODES.objectNode();
        Pins.member(d, "uriTemplate", text(t.uriTemplate()));
        Pins.member(d, "name", text(t.name()));
        Pins.member(d, "title", text(t.title()));
        Pins.member(d, "description", text(t.description()));
        Pins.member(d, "mimeType", text(t.mimeType()));
        annotations(d, t.annotations());
        return d;
    }

    private static void annotations(ObjectNode d, McpSchema.Annotations a) {
        if (a == null) {
            return;
        }
        ObjectNode notes = NODES.objectNode();
        Pins.member(notes, "audience", tree(a.audience())); // the roles as they're written on the wire
        Pins.member(notes, "priority", tree(a.priority()));
        d.set("annotations", notes);
    }

    /**
     * One listing, item by item: an item with no key is left out with a note; one with no standard form is skipped on
     * its own, its key listed; a key listed twice keeps its first place and the last item's content, with a note.
     */
    private static <T> Projection project(List<T> listing, PinFormat format, Function<T, String> key,
                                          Function<String, String> published, Function<T, ObjectNode> projection) {
        Listing out = new Listing();
        if (listing != null) {
            for (T item : listing) {
                String k = item == null ? null : key.apply(item);
                if (k == null || k.isEmpty()) {
                    out.notes.add("An item without a key was left out.");
                    continue;
                }
                out.add(k, () -> DeclaredCapability.of(format, k, published.apply(k), projection.apply(item), null));
            }
        }
        return out.projection();
    }

    /** Collects one listing's items under Decision 24's rule: the last item listed under a key counts. */
    public static final class Listing {
        private final Map<String, DeclaredCapability> items = new LinkedHashMap<>();
        private final List<String> skipped = new ArrayList<>();
        private final List<String> seen = new ArrayList<>();
        /** Plain notes; the only declared text they hold is an item's key. */
        public final List<String> notes = new ArrayList<>();

        /** Adds the item under its key; a build that throws (no standard form) skips it and lists the key. */
        public void add(String key, java.util.function.Supplier<DeclaredCapability> build) {
            if (seen.contains(key)) {
                notes.add("A key was listed more than once, and the last one counts: " + key);
            } else {
                seen.add(key);
            }
            try {
                items.put(key, build.get()); // a repeat keeps its first place
                skipped.remove(key);
            } catch (IllegalArgumentException e) {
                items.remove(key);
                if (!skipped.contains(key)) {
                    skipped.add(key);
                }
            }
        }

        public Projection projection() {
            return new Projection(new ArrayList<>(items.values()), skipped, notes);
        }
    }

    private static JsonNode text(String value) {
        return value == null ? null : TextNode.valueOf(value);
    }

    private static JsonNode flag(Boolean value) {
        return value == null ? null : BooleanNode.valueOf(value);
    }

    private static JsonNode tree(Object value) {
        return value == null ? null : JSON.valueToTree(value);
    }
}
