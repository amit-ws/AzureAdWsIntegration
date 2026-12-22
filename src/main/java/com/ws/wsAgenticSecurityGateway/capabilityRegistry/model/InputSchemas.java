package com.ws.wsAgenticSecurityGateway.capabilityRegistry.model;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.util.LinkedHashSet;
import java.util.Set;

/**
 * The inputs a prompt or resource takes, written the way a tool declares its inputs (an object schema's properties
 * and required list), so their labels and checks read them exactly as a tool's (build order step 85): a prompt's
 * arguments, and the variables of an address template. A plain resource takes none.
 */
public final class InputSchemas {

    private static final ObjectMapper JSON = new ObjectMapper();

    private InputSchemas() {
    }

    /** No inputs at all: a plain resource. */
    public static ObjectNode none() {
        ObjectNode schema = JSON.createObjectNode();
        schema.put("type", "object");
        schema.putObject("properties");
        return schema;
    }

    /**
     * A prompt's arguments ([{name, title, description, required}], as MCP declares them) as an input schema: each a
     * text input, with its description, required when the prompt says so. An argument with no name is left out, and so
     * is a second one with the same name.
     */
    public static ObjectNode forPrompt(JsonNode arguments) {
        ObjectNode schema = none();
        ObjectNode props = (ObjectNode) schema.get("properties");
        ArrayNode required = JSON.createArrayNode();
        if (arguments != null && arguments.isArray()) {
            for (JsonNode a : arguments) {
                JsonNode name = a == null ? null : a.get("name");
                if (name == null || !name.isTextual() || name.asText().isBlank() || props.has(name.asText())) {
                    continue;
                }
                ObjectNode p = props.putObject(name.asText());
                p.put("type", "string");
                JsonNode description = a.get("description");
                if (description != null && description.isTextual() && !description.asText().isBlank()) {
                    p.put("description", description.asText());
                }
                JsonNode title = a.get("title");
                if (title != null && title.isTextual() && !title.asText().isBlank()) {
                    p.put("title", title.asText());
                }
                if (a.path("required").asBoolean(false)) {
                    required.add(name.asText());
                }
            }
        }
        if (!required.isEmpty()) {
            schema.set("required", required);
        }
        return schema;
    }

    /** {@link #forPrompt(JsonNode)} from the arguments as the registry keeps them (a JSON list), or none. */
    public static String forPrompt(String argumentsJson) {
        JsonNode arguments = null;
        if (argumentsJson != null && !argumentsJson.isBlank()) {
            try {
                arguments = JSON.readTree(argumentsJson);
            } catch (Exception e) {
                arguments = null;
            }
        }
        return forPrompt(arguments).toString();
    }

    /**
     * The inputs form a step of this capability is checked against (build order step 85): a tool's or skill's own
     * registered input schema, a prompt's arguments, an address template's parts, and none for a plain resource. Null
     * for no capability, and for a tool or skill that registered no form.
     */
    public static String of(CapabilityDescriptor d) {
        if (d == null || d.getType() == null) {
            return null;
        }
        return switch (d.getType()) {
            case PROMPT -> forPrompt(d.getArguments());
            case RESOURCE -> (UriTemplates.isTemplate(d.getResourceUri()) ? forAddress(d.getResourceUri()) : none())
                    .toString();
            default -> d.getInputSchema();
        };
    }

    /**
     * The variables of an address template the gateway reads ({@link UriTemplates}), each a required text input, as
     * an address fits it only with a value for each. A template the gateway can't read declares none, and a plain
     * address none.
     */
    public static ObjectNode forAddress(String address) {
        ObjectNode schema = none();
        ObjectNode props = (ObjectNode) schema.get("properties");
        Set<String> names = new LinkedHashSet<>(UriTemplates.variables(address));
        if (!names.isEmpty()) {
            ArrayNode required = schema.putArray("required");
            for (String n : names) {
                props.putObject(n).put("type", "string");
                required.add(n);
            }
        }
        return schema;
    }
}
