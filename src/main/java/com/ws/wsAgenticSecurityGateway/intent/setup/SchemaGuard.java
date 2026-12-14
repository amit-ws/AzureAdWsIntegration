package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.databind.JsonNode;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.Rfc8785;

import java.util.Iterator;
import java.util.Map;
import java.util.Set;

/**
 * Decides whether a declared output shape can be checked here safely (engine M2, design 5.9 step 5; M17 reuses it to
 * enforce). It refuses a shape that is too large or too deeply nested, names a dialect the checking library doesn't
 * carry with it (any other would be fetched from the network), refers anywhere outside itself, gives a part of itself
 * its own address, or matches text against patterns (Java's patterns can take unbounded time on some inputs).
 * <p>
 * Only the places where a shape holds shapes are read as keywords: a field the shape describes may be called
 * "pattern" or "$ref", and a default or example value may hold anything.
 */
final class SchemaGuard {

    /** The largest standard form checked, in bytes. */
    static final int MAX_BYTES = 64 * 1024;

    /** The deepest nesting checked. */
    static final int MAX_DEPTH = 32;

    /** Why a shape isn't checked. */
    enum Refusal {
        NOT_AN_OBJECT, TOO_LARGE, TOO_DEEP, UNKNOWN_DIALECT, OUTSIDE_REFERENCE, NESTED_ID, PATTERN, NO_STANDARD_FORM
    }

    /** The five dialects the library carries, by address without scheme and without a trailing '#'. */
    static final Set<String> DIALECTS = Set.of("json-schema.org/draft-04/schema", "json-schema.org/draft-06/schema",
            "json-schema.org/draft-07/schema", "json-schema.org/draft/2019-09/schema",
            "json-schema.org/draft/2020-12/schema");

    private static final String DRAFT_04 = "json-schema.org/draft-04/schema";

    /** Keywords whose value is one shape (items may also be a list of shapes in older dialects). */
    private static final Set<String> ONE_SHAPE = Set.of("additionalProperties", "additionalItems", "unevaluatedItems",
            "unevaluatedProperties", "contains", "propertyNames", "not", "if", "then", "else", "contentSchema",
            "items");

    /** Keywords whose value is a list of shapes. */
    private static final Set<String> SHAPE_LIST = Set.of("allOf", "anyOf", "oneOf", "prefixItems");

    /** Keywords whose value maps names to shapes ("dependencies" maps names to a shape or to a list of names). */
    private static final Set<String> SHAPE_MAP = Set.of("properties", "$defs", "definitions", "dependentSchemas",
            "dependencies");

    private SchemaGuard() {
    }

    /** Null when the shape can be checked; otherwise why not. */
    static Refusal refusal(JsonNode schema) {
        if (schema == null || !schema.isObject()) {
            return Refusal.NOT_AN_OBJECT;
        }
        if (depth(schema, 1) > MAX_DEPTH) {
            return Refusal.TOO_DEEP;
        }
        try {
            if (Rfc8785.bytes(schema).length > MAX_BYTES) {
                return Refusal.TOO_LARGE;
            }
        } catch (IllegalArgumentException e) {
            return Refusal.NO_STANDARD_FORM;
        }
        JsonNode dialect = schema.get("$schema");
        boolean draft4 = dialect != null && dialect.isTextual() && DRAFT_04.equals(address(dialect.asText()));
        return walk(schema, true, draft4);
    }

    /** The nesting depth, stopping as soon as it passes the limit. */
    private static int depth(JsonNode node, int level) {
        if (level > MAX_DEPTH || !node.isContainerNode()) {
            return level;
        }
        int deepest = level;
        for (JsonNode child : node) {
            if (child.isContainerNode()) {
                deepest = Math.max(deepest, depth(child, level + 1));
                if (deepest > MAX_DEPTH) {
                    return deepest;
                }
            }
        }
        return deepest;
    }

    private static Refusal walk(JsonNode shape, boolean root, boolean draft4) {
        if (!shape.isObject()) {
            return null; // true, false or a value the library ignores: nothing to fetch or match
        }
        Iterator<Map.Entry<String, JsonNode>> fields = shape.fields();
        while (fields.hasNext()) {
            Map.Entry<String, JsonNode> f = fields.next();
            String k = f.getKey();
            JsonNode v = f.getValue();
            Refusal r = switch (k) {
                case "$schema" -> v.isTextual() && carried(v.asText()) ? null : Refusal.UNKNOWN_DIALECT;
                case "$ref", "$dynamicRef", "$recursiveRef" -> v.isTextual() && v.asText().startsWith("#") ? null
                        : Refusal.OUTSIDE_REFERENCE;
                case "$id" -> root ? null : Refusal.NESTED_ID;
                case "id" -> draft4 && !root && v.isTextual() ? Refusal.NESTED_ID : null;
                case "pattern", "patternProperties" -> Refusal.PATTERN;
                default -> inner(k, v, draft4);
            };
            if (r != null) {
                return r;
            }
        }
        return null;
    }

    private static Refusal inner(String keyword, JsonNode v, boolean draft4) {
        if (ONE_SHAPE.contains(keyword)) {
            return v.isArray() ? each(v, draft4) : walk(v, false, draft4);
        }
        if (SHAPE_LIST.contains(keyword)) {
            return v.isArray() ? each(v, draft4) : null;
        }
        if (SHAPE_MAP.contains(keyword) && v.isObject()) {
            return each(v, draft4);
        }
        return null; // a value, or a keyword the library ignores
    }

    private static Refusal each(JsonNode shapes, boolean draft4) {
        for (JsonNode s : shapes) {
            Refusal r = walk(s, false, draft4);
            if (r != null) {
                return r;
            }
        }
        return null;
    }

    /** True for one of the five dialects the library carries, written with http or https, with or without '#'. */
    static boolean carried(String dialect) {
        String a = address(dialect);
        return a != null && DIALECTS.contains(a);
    }

    /** "https://json-schema.org/draft-07/schema#" as "json-schema.org/draft-07/schema"; null when not http(s). */
    static String address(String dialect) {
        String rest;
        if (dialect.startsWith("https://")) {
            rest = dialect.substring("https://".length());
        } else if (dialect.startsWith("http://")) {
            rest = dialect.substring("http://".length());
        } else {
            return null;
        }
        return rest.endsWith("#") ? rest.substring(0, rest.length() - 1) : rest;
    }
}
