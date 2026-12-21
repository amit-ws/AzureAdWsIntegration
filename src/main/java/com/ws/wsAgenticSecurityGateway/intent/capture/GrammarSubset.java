package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.fasterxml.jackson.databind.JsonNode;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * The part of JSON Schema a request form may use (build order step 77), so the reader's server turns every word of
 * the form into a grammar its model can't step outside. The server enforces some keywords and silently ignores others;
 * a form that leaned on an ignored one would look strict and constrain nothing. So a form may use only these, each
 * exactly as the server enforces it:
 * <ul>
 *   <li>an object: {@code type}, {@code properties}, {@code required} naming every property, and
 *       {@code additionalProperties: false};</li>
 *   <li>a list: {@code type}, {@code items} and {@code maxItems} (and {@code minItems});</li>
 *   <li>a text: {@code type} with {@code maxLength} (and {@code minLength}), or {@code enum} of up to 32 texts;</li>
 *   <li>a yes or no: {@code type: boolean};</li>
 *   <li>an optional object: {@code anyOf} of exactly {@code {"type": "null"}} and one object.</li>
 * </ul>
 * Every text and list is bounded, so every answer the form allows has an end; the form is at most {@value #MOST_DEPTH}
 * levels deep, with at most {@value #MOST_PROPERTIES} fields in all. Anything else is a problem, named in plain words.
 * The gateway checks the legacy form and every shipped pack's form at startup and refuses to start on a problem, and
 * checks every door's form before using it: a form with a problem isn't used, and requests at its door fall back.
 */
public final class GrammarSubset {

    /** The deepest a form may nest. */
    static final int MOST_DEPTH = 5;
    /** The most fields a form may have in all. */
    static final int MOST_PROPERTIES = 32;
    /** The most texts an enum may list, and the longest one. */
    static final int MOST_CHOICES = 32;
    static final int LONGEST_CHOICE = 32;
    /** The longest text a form may allow. */
    static final int LONGEST_TEXT = 1024;
    /** The most items a list may allow. */
    static final int MOST_ITEMS = 100;

    private static final Map<String, Set<String>> KEYWORDS = Map.of(
            "object", Set.of("type", "properties", "required", "additionalProperties"),
            "array", Set.of("type", "items", "maxItems", "minItems"),
            "string", Set.of("type", "minLength", "maxLength"),
            "boolean", Set.of("type"),
            "null", Set.of("type"));

    private GrammarSubset() {
    }

    /** What in this form the reader's server wouldn't enforce, in plain words; empty when there is nothing. */
    public static List<String> problems(JsonNode schema) {
        List<String> out = new ArrayList<>();
        if (schema == null || !schema.isObject() || !"object".equals(schema.path("type").asText(null))) {
            out.add("The form must be one object.");
            return out;
        }
        int[] fields = {0};
        node(schema, "the form", 1, fields, out);
        if (fields[0] > MOST_PROPERTIES) {
            out.add("The form has " + fields[0] + " fields; at most " + MOST_PROPERTIES + " are allowed.");
        }
        return out.stream().map(p -> Character.toUpperCase(p.charAt(0)) + p.substring(1)).toList();
    }

    private static void node(JsonNode n, String at, int depth, int[] fields, List<String> out) {
        if (depth > MOST_DEPTH) {
            out.add(at + " is nested deeper than " + MOST_DEPTH + " levels.");
            return;
        }
        if (!n.isObject()) {
            out.add(at + " isn't a field description.");
            return;
        }
        if (n.has("enum")) {
            choices(n, at, out);
            return;
        }
        if (n.has("anyOf")) {
            optional(n, at, depth, fields, out);
            return;
        }
        String type = n.path("type").isTextual() ? n.path("type").textValue() : null;
        Set<String> allowed = type == null ? null : KEYWORDS.get(type);
        if (allowed == null) {
            out.add(at + " has no type the reader's server enforces.");
            return;
        }
        for (Iterator<String> it = n.fieldNames(); it.hasNext(); ) {
            String k = it.next();
            if (!allowed.contains(k)) {
                out.add(at + " uses \"" + k + "\", which the reader's server wouldn't enforce.");
            }
        }
        switch (type) {
            case "object" -> object(n, at, depth, fields, out);
            case "array" -> list(n, at, depth, fields, out);
            case "string" -> text(n, at, out);
            default -> {
            }
        }
    }

    private static void object(JsonNode n, String at, int depth, int[] fields, List<String> out) {
        JsonNode props = n.path("properties");
        if (!props.isObject() || props.isEmpty()) {
            out.add(at + " has no fields.");
            return;
        }
        if (!n.has("additionalProperties") || !n.path("additionalProperties").isBoolean()
                || n.path("additionalProperties").booleanValue()) {
            out.add(at + " must refuse fields it doesn't list (additionalProperties false).");
        }
        Set<String> required = new HashSet<>();
        JsonNode req = n.path("required");
        if (req.isArray()) {
            req.forEach(r -> required.add(r.asText()));
        }
        for (Iterator<Map.Entry<String, JsonNode>> it = props.fields(); it.hasNext(); ) {
            Map.Entry<String, JsonNode> p = it.next();
            fields[0]++;
            if (!required.remove(p.getKey())) {
                out.add(at + " doesn't require its field \"" + p.getKey() + "\": every field must be filled in.");
            }
            node(p.getValue(), "the field \"" + p.getKey() + "\"", depth + 1, fields, out);
        }
        if (!required.isEmpty()) {
            out.add(at + " requires fields it doesn't have: " + required + ".");
        }
    }

    private static void list(JsonNode n, String at, int depth, int[] fields, List<String> out) {
        JsonNode most = n.path("maxItems");
        if (!most.isInt() || most.intValue() < 0 || most.intValue() > MOST_ITEMS) {
            out.add(at + " must say the most items it holds (0 to " + MOST_ITEMS + ").");
        }
        JsonNode least = n.get("minItems");
        if (least != null && (!least.isInt() || least.intValue() < 0
                || (most.isInt() && least.intValue() > most.intValue()))) {
            out.add(at + " has a least number of items that doesn't fit its most.");
        }
        if (!n.has("items")) {
            out.add(at + " doesn't describe its items.");
            return;
        }
        node(n.path("items"), "an item of " + at, depth + 1, fields, out);
    }

    private static void text(JsonNode n, String at, List<String> out) {
        JsonNode most = n.path("maxLength");
        if (!most.isInt() || most.intValue() < 1 || most.intValue() > LONGEST_TEXT) {
            out.add(at + " must say its longest text (1 to " + LONGEST_TEXT + " characters).");
        }
        JsonNode least = n.get("minLength");
        if (least != null && (!least.isInt() || least.intValue() < 0
                || (most.isInt() && least.intValue() > most.intValue()))) {
            out.add(at + " has a shortest text that doesn't fit its longest.");
        }
    }

    private static void choices(JsonNode n, String at, List<String> out) {
        for (Iterator<String> it = n.fieldNames(); it.hasNext(); ) {
            String k = it.next();
            if (!k.equals("enum")) {
                out.add(at + " lists its choices and also uses \"" + k + "\"; a choice needs nothing else.");
            }
        }
        JsonNode e = n.path("enum");
        if (!e.isArray() || e.isEmpty() || e.size() > MOST_CHOICES) {
            out.add(at + " must list 1 to " + MOST_CHOICES + " choices.");
            return;
        }
        Set<String> seen = new HashSet<>();
        for (JsonNode c : e) {
            if (!c.isTextual() || c.textValue().isEmpty() || c.textValue().length() > LONGEST_CHOICE
                    || !seen.add(c.textValue())) {
                out.add(at + " has a choice that isn't a short text of its own.");
                return;
            }
        }
    }

    private static void optional(JsonNode n, String at, int depth, int[] fields, List<String> out) {
        for (Iterator<String> it = n.fieldNames(); it.hasNext(); ) {
            String k = it.next();
            if (!k.equals("anyOf")) {
                out.add(at + " is optional and also uses \"" + k + "\".");
            }
        }
        JsonNode any = n.path("anyOf");
        boolean shaped = any.isArray() && any.size() == 2 && any.get(0).isObject() && any.get(0).size() == 1
                && "null".equals(any.get(0).path("type").asText(null))
                && "object".equals(any.get(1).path("type").asText(null));
        if (!shaped) {
            out.add(at + " may only be empty (null) or one object.");
            return;
        }
        node(any.get(1), at, depth + 1, fields, out);
    }
}
