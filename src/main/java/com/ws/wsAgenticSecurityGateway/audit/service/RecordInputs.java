package com.ws.wsAgenticSecurityGateway.audit.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.math.BigDecimal;
import java.nio.charset.StandardCharsets;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * A call's inputs are hidden in the records (build order step 58; NIST SP 800-53 AU-3(3), privacy by default). Every
 * input a step was called with (a tool's arguments, a prompt's, the message an agent sent another) is kept in a record
 * only as a marker: {@code {"hidden": kind, "size": n, "match": "<key id>:<fingerprint>"}}. The input's name stays,
 * since it comes from the tool's own description and an admin needs it; its value doesn't.
 *
 * <ul>
 *   <li>{@code hidden}: what the value was: {@value #TEXT}, {@value #NUMBER}, {@value #TRUE_FALSE}, {@value #LIST},
 *       {@value #OBJECT} or {@value #EMPTY};</li>
 *   <li>{@code size}: characters of a text, items of a list, members of an object; none for a number or true/false,
 *       whose digits would tell an amount's size;</li>
 *   <li>{@code match}: a keyed fingerprint of the value (HMAC-SHA256 under the record tenant's own key for this
 *       purpose), named by the key it was made with. Two inputs whose matches are equal held the same value; nothing
 *       else about the value can be read from it. None when the key couldn't be read, or for a record kept before
 *       step 58 and hidden only when an admin reads it.</li>
 * </ul>
 * Inputs are found by where they're kept, whatever the record: an {@code arguments} member at the top of a payload
 * (a tool call, a decision's policy request) or under {@code params} (a protocol request kept whole). A name that isn't
 * a plain one (letters, digits, {@code _ . -}, up to {@value #MAX_NAME} characters) is kept as "input N", so a value
 * can't be kept by sending it as a name. A marker is kept as it is, so hiding twice changes nothing.
 */
public final class RecordInputs {

    public static final String HIDDEN = "hidden";
    public static final String SIZE = "size";
    public static final String MATCH = "match";

    public static final String TEXT = "text";
    public static final String NUMBER = "number";
    public static final String TRUE_FALSE = "true-false";
    public static final String LIST = "list";
    public static final String OBJECT = "object";
    public static final String EMPTY = "empty";

    /** Where a payload keeps a call's inputs, and where a protocol request kept whole keeps its parameters. */
    static final String ARGUMENTS = "arguments";
    static final String PARAMS = "params";

    static final int MAX_NAME = 64;
    private static final Pattern PLAIN_NAME = Pattern.compile("[A-Za-z_][A-Za-z0-9_.-]{0," + (MAX_NAME - 1) + "}");

    private static final ObjectMapper CANONICAL = JsonMapper.builder()
            .enable(SerializationFeature.ORDER_MAP_ENTRIES_BY_KEYS)
            .build();

    /** Makes a value's match for a tenant: its fingerprint named by its key, or null when it can't be made. */
    @FunctionalInterface
    public interface Matcher {
        String match(String tenant, byte[] canonicalValue);
    }

    private RecordInputs() {
    }

    /**
     * The payload with every call input it keeps hidden: the same node when it keeps none (or none in plain), else a
     * copy. {@code matcher} null (or one that can't make a match) hides values without a match.
     */
    public static JsonNode mask(JsonNode payload, String tenant, Matcher matcher) {
        if (payload == null || !payload.isObject()) {
            return payload;
        }
        JsonNode args = payload.get(ARGUMENTS);
        JsonNode params = payload.get(PARAMS);
        JsonNode nestedArgs = params != null && params.isObject() ? params.get(ARGUMENTS) : null;
        boolean top = args != null && !hidden(args);
        boolean nested = nestedArgs != null && !hidden(nestedArgs);
        if (!top && !nested) {
            return payload;
        }
        ObjectNode copy = ((ObjectNode) payload).deepCopy();
        if (top) {
            copy.set(ARGUMENTS, maskInputs(args, tenant, matcher));
        }
        if (nested) {
            ((ObjectNode) copy.get(PARAMS)).set(ARGUMENTS, maskInputs(nestedArgs, tenant, matcher));
        }
        return copy;
    }

    /**
     * A call's inputs, hidden: each top-level input of an object becomes a marker under its name (or "input N"); any
     * other value becomes one marker.
     */
    public static JsonNode maskInputs(JsonNode args, String tenant, Matcher matcher) {
        if (args == null) {
            return null;
        }
        if (!args.isObject()) {
            return isMarker(args) ? args : marker(args, tenant, matcher);
        }
        ObjectNode out = JsonNodeFactory.instance.objectNode();
        int n = 0;
        Iterator<Map.Entry<String, JsonNode>> fields = args.fields();
        while (fields.hasNext()) {
            Map.Entry<String, JsonNode> f = fields.next();
            n++;
            String name = plainName(f.getKey()) ? f.getKey() : unusedName(args, out, n);
            JsonNode v = f.getValue();
            out.set(name, isMarker(v) ? v : marker(v, tenant, matcher));
        }
        return out;
    }

    /** Inputs held as Java values (a call running now), hidden the same way, without a match. */
    public static Map<String, Object> maskInputs(Map<String, ?> args) {
        if (args == null) {
            return null;
        }
        JsonNode masked = maskInputs(CANONICAL.valueToTree(args), null, null);
        Map<String, Object> out = new LinkedHashMap<>();
        masked.fields().forEachRemaining(f -> out.put(f.getKey(), CANONICAL.convertValue(f.getValue(), Map.class)));
        return out;
    }

    /** Whether a value is a marker this class wrote: {@code hidden} a kind, and nothing but a size or a match. */
    public static boolean isMarker(JsonNode node) {
        if (node == null || !node.isObject() || node.size() > 3) {
            return false;
        }
        JsonNode kind = node.get(HIDDEN);
        if (kind == null || !kind.isTextual() || !KINDS.contains(kind.textValue())) {
            return false;
        }
        Iterator<String> names = node.fieldNames();
        while (names.hasNext()) {
            String name = names.next();
            JsonNode v = node.get(name);
            boolean ok = switch (name) {
                case HIDDEN -> true;
                case SIZE -> v.isIntegralNumber();
                case MATCH -> v.isTextual() && MATCH_FORM.matcher(v.textValue()).matches();
                default -> false;
            };
            if (!ok) {
                return false;
            }
        }
        return true;
    }

    private static final java.util.Set<String> KINDS = java.util.Set.of(TEXT, NUMBER, TRUE_FALSE, LIST, OBJECT, EMPTY);
    /** A match as the gateway makes one: a key id, then 16 bytes in unpadded base64url. */
    static final Pattern MATCH_FORM = Pattern.compile("[A-Za-z0-9._-]{1,64}:[A-Za-z0-9_-]{22}");

    /** Whether inputs are already hidden: one marker, or an object whose every value is one. */
    static boolean hidden(JsonNode args) {
        if (isMarker(args)) {
            return true;
        }
        if (!args.isObject()) {
            return false;
        }
        Iterator<Map.Entry<String, JsonNode>> fields = args.fields();
        while (fields.hasNext()) {
            Map.Entry<String, JsonNode> f = fields.next();
            if (!plainName(f.getKey()) || !isMarker(f.getValue())) {
                return false;
            }
        }
        return true;
    }

    static boolean plainName(String name) {
        return name != null && PLAIN_NAME.matcher(name).matches();
    }

    /** "input N" (or "input N (2)", ...) when the input's own name can't be kept. */
    private static String unusedName(JsonNode args, ObjectNode out, int n) {
        String name = "input " + n;
        for (int i = 2; args.has(name) || out.has(name); i++) {
            name = "input " + n + " (" + i + ")";
        }
        return name;
    }

    /** One value's marker. */
    static ObjectNode marker(JsonNode v, String tenant, Matcher matcher) {
        ObjectNode m = JsonNodeFactory.instance.objectNode();
        if (v == null || v.isNull() || v.isMissingNode()) {
            m.put(HIDDEN, EMPTY);
            return m;
        }
        if (v.isTextual()) {
            String t = v.textValue();
            m.put(HIDDEN, TEXT);
            m.put(SIZE, t.codePointCount(0, t.length()));
        } else if (v.isNumber()) {
            m.put(HIDDEN, NUMBER);
        } else if (v.isBoolean()) {
            m.put(HIDDEN, TRUE_FALSE);
        } else if (v.isArray()) {
            m.put(HIDDEN, LIST);
            m.put(SIZE, v.size());
        } else if (v.isObject()) {
            m.put(HIDDEN, OBJECT);
            m.put(SIZE, v.size());
        } else {
            m.put(HIDDEN, TEXT); // a binary value: kept as text by the protocol
            m.put(SIZE, v.asText().length());
        }
        String match = matcher != null && tenant != null ? safely(matcher, tenant, canonical(v)) : null;
        if (match != null) {
            m.put(MATCH, match);
        }
        return m;
    }

    private static String safely(Matcher matcher, String tenant, byte[] value) {
        try {
            return matcher.match(tenant, value);
        } catch (RuntimeException e) {
            return null; // hidden all the same; only the match is left out
        }
    }

    /**
     * The bytes a value's match is made from: a text as it is, a number in its plainest form (10, 10.0 and 1E1 are
     * one value), true or false as the words, a list or an object as JSON with sorted names. So "10" and 10 match, as
     * a person would read them.
     */
    static byte[] canonical(JsonNode v) {
        String s;
        try {
            if (v.isTextual()) {
                s = v.textValue();
            } else if (v.isNumber()) {
                BigDecimal d = v.decimalValue();
                s = d.signum() == 0 ? "0" : d.stripTrailingZeros().toPlainString();
            } else if (v.isBoolean()) {
                s = v.booleanValue() ? "true" : "false";
            } else {
                Object plain = CANONICAL.treeToValue(v, Object.class);
                return CANONICAL.writeValueAsBytes(plain);
            }
        } catch (Exception e) {
            s = v.toString(); // a number JSON can't hold exactly (NaN, say), or a tree that can't be read back
        }
        return s.getBytes(StandardCharsets.UTF_8);
    }
}
