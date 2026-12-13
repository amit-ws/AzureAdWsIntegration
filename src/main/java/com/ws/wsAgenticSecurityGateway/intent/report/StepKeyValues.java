package com.ws.wsAgenticSecurityGateway.intent.report;

import com.fasterxml.jackson.databind.JsonNode;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * Intent engine M0b step 10: what a step was called with, short enough for a report line. A tool shows its argument
 * names with short values; a skill shows a 120-character excerpt of the message its agent sent. Values that look like
 * secrets are hidden by their argument's name, and addresses and tokens inside text are replaced, so a report never
 * carries them.
 */
final class StepKeyValues {

    static final int MAX_PAIRS = 8;
    static final int MAX_VALUE = 40;
    static final int EXCERPT = 120;

    private static final Pattern ARG_NAME = Pattern.compile("[A-Za-z_][A-Za-z0-9_.-]{0,40}");
    private static final Pattern SECRET_NAME = Pattern.compile(
            "(?i).*(key|token|secret|passw|pwd|auth|credential|cookie|session|bearer|signature|private).*");
    private static final Pattern EMAIL_LIKE = Pattern.compile(
            "[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\\.[A-Za-z0-9-]+)*");
    private static final Pattern TOKEN_LIKE = Pattern.compile("eyJ[A-Za-z0-9_-]{2,}\\.[A-Za-z0-9_-]{2,}\\.[A-Za-z0-9_-]*");
    private static final Pattern LONG_OPAQUE = Pattern.compile("[A-Za-z0-9+/_=-]{32,}");
    private static final List<String> MESSAGE_FIELDS = List.of("input", "message", "text", "query", "prompt");

    static final String HIDDEN = "(hidden)";

    record KeyValue(String name, String value) {
    }

    /** The key values; how many more arguments there were; for a skill, the excerpt instead. */
    record View(List<KeyValue> values, int more, String excerpt) {
        static final View NONE = new View(List.of(), 0, null);
    }

    private StepKeyValues() {
    }

    static View of(String kind, JsonNode args) {
        if (args == null || !args.isObject() || args.isEmpty()) {
            return View.NONE;
        }
        if ("skill".equals(kind)) {
            for (String field : MESSAGE_FIELDS) {
                JsonNode v = args.get(field);
                if (v != null && v.isTextual() && !v.asText().isBlank()) {
                    return new View(List.of(), 0, shorten(clean(v.asText()), EXCERPT));
                }
            }
            return new View(List.of(), 0, null);
        }
        List<KeyValue> values = new ArrayList<>();
        int more = 0;
        Iterator<Map.Entry<String, JsonNode>> fields = args.fields();
        while (fields.hasNext()) {
            Map.Entry<String, JsonNode> f = fields.next();
            String name = f.getKey();
            if (values.size() >= MAX_PAIRS || name == null || !ARG_NAME.matcher(name).matches()) {
                more++;
                continue;
            }
            values.add(new KeyValue(name, SECRET_NAME.matcher(name).matches() ? HIDDEN : value(f.getValue())));
        }
        return new View(values, more, null);
    }

    private static String value(JsonNode v) {
        if (v == null || v.isNull()) {
            return "(empty)";
        }
        if (v.isTextual()) {
            return shorten(clean(v.asText()), MAX_VALUE);
        }
        if (v.isNumber() || v.isBoolean()) {
            return shorten(v.asText(), MAX_VALUE);
        }
        if (v.isArray()) {
            return v.size() == 1 ? "(a list of 1)" : "(a list of " + v.size() + ")";
        }
        return "(details not shown)";
    }

    /** Text without control characters, addresses, tokens or long opaque strings, with spaces collapsed. */
    static String clean(String text) {
        StringBuilder sb = new StringBuilder(Math.min(text.length(), 4096));
        text.codePoints().limit(4096).forEach(c -> {
            int type = Character.getType(c);
            boolean unsafe = type == Character.CONTROL || type == Character.FORMAT || type == Character.SURROGATE
                    || type == Character.PRIVATE_USE || type == Character.LINE_SEPARATOR
                    || type == Character.PARAGRAPH_SEPARATOR;
            sb.appendCodePoint(unsafe || Character.isWhitespace(c) ? ' ' : c);
        });
        String out = TOKEN_LIKE.matcher(sb.toString()).replaceAll("(a token)");
        out = EMAIL_LIKE.matcher(out).replaceAll("(an address)");
        out = LONG_OPAQUE.matcher(out).replaceAll("(a long code)");
        return out.replaceAll(" {2,}", " ").strip();
    }

    static String shorten(String text, int max) {
        if (text.codePointCount(0, text.length()) <= max) {
            return text;
        }
        int end = text.offsetByCodePoints(0, max);
        return text.substring(0, end).stripTrailing() + "...";
    }
}
