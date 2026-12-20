package com.ws.wsAgenticSecurityGateway.intent.report;

import com.fasterxml.jackson.databind.JsonNode;
import com.ws.wsAgenticSecurityGateway.audit.service.RecordInputs;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * What a step was called with, as a report line (intent engine M0b step 10): a tool's input names, a skill's message.
 * Since build order step 58 a report never shows a value: each one reads as hidden, with what it was (so many
 * characters, a number, a list of so many) and its match when the record has one, so an admin can tell two steps used
 * the same value without seeing it. The person sees the exact values on their own card. Records kept before step 58
 * still hold values; they're hidden here the same way.
 */
final class StepKeyValues {

    static final int MAX_PAIRS = 8;

    private static final Pattern ARG_NAME = Pattern.compile("[A-Za-z_][A-Za-z0-9_.-]{0,40}");
    private static final List<String> MESSAGE_FIELDS = List.of("input", "message", "text", "query", "prompt");

    static final String EMPTY = "(empty)";

    /** One input: its name, what its value was (in words), and its match (null when the record has none). */
    record KeyValue(String name, String value, String match) {
    }

    /** The inputs; how many more there were; for a skill, its message (one hidden input) and no excerpt. */
    record View(List<KeyValue> values, int more, String excerpt) {
        static final View NONE = new View(List.of(), 0, null);
    }

    private StepKeyValues() {
    }

    static View of(String kind, JsonNode args) {
        if (args == null || !args.isObject() || args.isEmpty()) {
            return View.NONE;
        }
        JsonNode inputs = RecordInputs.maskInputs(args, null, null); // a hidden record stays as it is
        if ("skill".equals(kind)) {
            for (String field : MESSAGE_FIELDS) {
                JsonNode v = inputs.get(field);
                if (v != null && !RecordInputs.EMPTY.equals(v.path(RecordInputs.HIDDEN).asText())) {
                    return new View(List.of(keyValue(field, v)), 0, null);
                }
            }
            return new View(List.of(), 0, null);
        }
        List<KeyValue> values = new ArrayList<>();
        int more = 0;
        Iterator<Map.Entry<String, JsonNode>> fields = inputs.fields();
        while (fields.hasNext()) {
            Map.Entry<String, JsonNode> f = fields.next();
            String name = f.getKey();
            if (values.size() >= MAX_PAIRS || name == null || !ARG_NAME.matcher(name).matches()) {
                more++;
                continue;
            }
            values.add(keyValue(name, f.getValue()));
        }
        return new View(values, more, null);
    }

    private static KeyValue keyValue(String name, JsonNode marker) {
        JsonNode match = marker.get(RecordInputs.MATCH);
        return new KeyValue(name, words(marker), match != null && match.isTextual() ? match.textValue() : null);
    }

    /** What a hidden value was, in words: "hidden (4 characters)", "hidden (a number)", ... */
    static String words(JsonNode marker) {
        String kind = marker.path(RecordInputs.HIDDEN).asText("");
        int size = marker.path(RecordInputs.SIZE).asInt(0);
        return switch (kind) {
            case RecordInputs.EMPTY -> EMPTY;
            case RecordInputs.NUMBER -> "hidden (a number)";
            case RecordInputs.TRUE_FALSE -> "hidden (true or false)";
            case RecordInputs.LIST -> size == 1 ? "hidden (a list of 1)" : "hidden (a list of " + size + ")";
            case RecordInputs.OBJECT -> size == 1 ? "hidden (1 detail)" : "hidden (" + size + " details)";
            default -> size == 1 ? "hidden (1 character)" : "hidden (" + size + " characters)";
        };
    }
}
