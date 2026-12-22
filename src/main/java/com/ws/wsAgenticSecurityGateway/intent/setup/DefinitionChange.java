package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * How what a tool or skill declares now differs from the version its label was approved for (engine plan, build order
 * step 41). Basis: an updated browser extension that wants new permissions stays off until it is accepted again, and
 * MCP-Scan pins tool definitions against rug pulls. One answer per comparison:
 *
 * <ul>
 *   <li><b>SAME</b>: nothing it declares differs.</li>
 *   <li><b>FORMAT</b>: the gateway keeps it in another format now (a pin format with a new tag), and nothing the
 *       approved version's format keeps differs. The approval carries over; what the newer format keeps besides is
 *       named, never reviewed by this answer.</li>
 *   <li><b>WORDING</b>: only its wording differs: texts an agent reads, never what it takes, returns, claims or needs.
 *       It keeps working, and agents get the approved wording until someone approves the new text.</li>
 *   <li><b>INPUT_ADDED</b> (build order step 83): a tool only gained optional inputs, perhaps with new wording: inputs
 *       a call may leave out, with no default the server would apply to calls that leave them out, and nothing else
 *       about its inputs changed. It keeps working for the calls that leave them out; its label gives the new inputs no
 *       role, so a call that uses one asks the person (rule 45) until someone approves the tool again.</li>
 *   <li><b>CHANGED</b>: anything else differs (inputs, output shape, hints, modes, security, signers). It counts as
 *       unknown, a change and a send, until someone approves it again.</li>
 *   <li><b>UNCLEAR</b>: either version can't be read, or its format isn't one this gateway knows: the stricter answer,
 *       as CHANGED.</li>
 * </ul>
 *
 * <p>Wording is, for a tool: its description and title, the title among its hints, and the {@code title},
 * {@code description}, {@code examples} and {@code $comment} keywords anywhere in its input and output schemas (read as
 * JSON Schema, so a property named "description" is an input, not wording). For a skill: its name, description,
 * examples and tags. Anything else, and any keyword this reader doesn't know, counts as a change.
 */
public final class DefinitionChange {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final JsonNodeFactory NODES = JsonNodeFactory.instance;

    /** The kinds of answer, strictest last. */
    public enum Kind {
        SAME, FORMAT, WORDING, INPUT_ADDED, CHANGED, UNCLEAR;

        /** Whether a label approved for the other version still decides for this one. */
        public boolean labelDecides() {
            return this == SAME || this == FORMAT || this == WORDING || this == INPUT_ADDED;
        }

        /** The kind as stored beside a stale label: only the kinds a stale label can have. */
        public static Kind stored(String value) {
            if (value == null) {
                return null;
            }
            for (Kind k : values()) {
                if (k.name().equals(value)) {
                    return k;
                }
            }
            return null;
        }
    }

    /**
     * One comparison's answer.
     *
     * @param kind      what differs
     * @param parts     the members that differ, as the definitions name them: for WORDING the wording members, in name
     *                  order; for CHANGED every member that differs, those beyond wording first (why it is unknown
     *                  again), then the wording ones, each group in name order, so a new description that came with
     *                  the change is named too; empty for SAME, FORMAT and UNCLEAR
     * @param newlyKept for FORMAT, the members the newer format keeps that the approved version's format didn't
     * @param addedInputs for INPUT_ADDED, the optional inputs the tool gained, in name order; empty otherwise
     */
    public record Result(Kind kind, List<String> parts, List<String> newlyKept, List<String> addedInputs) {

        public Result {
            parts = parts == null ? List.of() : List.copyOf(parts);
            newlyKept = newlyKept == null ? List.of() : List.copyOf(newlyKept);
            addedInputs = addedInputs == null ? List.of() : List.copyOf(addedInputs);
        }

        public Result(Kind kind, List<String> parts, List<String> newlyKept) {
            this(kind, parts, newlyKept, List.of());
        }

        static Result of(Kind kind) {
            return new Result(kind, List.of(), List.of());
        }

        /** The parts that differ, comma-separated, or null when none are named. */
        public String partsText() {
            return parts.isEmpty() ? null : String.join(",", parts);
        }
    }

    /** JSON Schema keywords that hold wording only. */
    static final Set<String> WORDING_KEYWORDS = Set.of("title", "description", "examples", "$comment");
    /** Keywords whose value is a map of names to schemas. */
    private static final Set<String> SCHEMA_MAPS = Set.of("properties", "patternProperties", "$defs", "definitions",
            "dependentSchemas", "dependencies");
    /** Keywords whose value is a list of schemas. */
    private static final Set<String> SCHEMA_LISTS = Set.of("allOf", "anyOf", "oneOf", "prefixItems");
    /** Keywords whose value is one schema ("items" may also be a list, in the older drafts). */
    private static final Set<String> SCHEMA_ONE = Set.of("not", "if", "then", "else", "additionalProperties",
            "contains", "propertyNames", "unevaluatedProperties", "unevaluatedItems", "additionalItems", "items");

    /** The top-level members that are wording, by kind. */
    private static final Map<String, Set<String>> WORDING_MEMBERS = Map.of(
            "TOOL", Set.of("description", "title"),
            "SKILL", Set.of("name", "description", "examples", "tags"),
            // Build order step 85: a resource's or template's name sets the name it is published under, so it is
            // more than wording; a prompt's name is its key.
            "PROMPT", Set.of("description", "title"),
            "RESOURCE", Set.of("description", "title"),
            "RESOURCE_TEMPLATE", Set.of("description", "title"));
    /** The members that hold a JSON Schema, by kind. */
    private static final Map<String, Set<String>> SCHEMA_MEMBERS = Map.of(
            "TOOL", Set.of("inputSchema", "outputSchema"),
            "SKILL", Set.of());

    /**
     * What each released format keeps, for reading a definition kept in a newer format as the older one would have
     * kept it: the top-level members, and for a member that is an object whose keys the format picks, those keys. A
     * format a later gateway adds gets its own entry; a definition in a format with no entry can't be read across
     * formats (UNCLEAR).
     */
    private static final Map<String, Map<String, Set<String>>> FORMAT_MEMBERS = Map.of(
            "mcp.tool/1", members(
                    "name", null, "title", null, "description", null,
                    "inputSchema", Set.of("type", "properties", "required", "additionalProperties", "$defs",
                            "definitions"),
                    "outputSchema", null,
                    "annotations", Set.of("title", "readOnlyHint", "destructiveHint", "idempotentHint",
                            "openWorldHint", "returnDirect")),
            "a2a.skill/1", members(
                    "id", null, "name", null, "description", null, "tags", null, "examples", null,
                    "inputModes", null, "outputModes", null, "security", null, "signedBy", null),
            "mcp.prompt/1", members(
                    "name", null, "title", null, "description", null, "arguments", null),
            "mcp.resource/1", members(
                    "uri", null, "name", null, "title", null, "description", null, "mimeType", null,
                    "annotations", Set.of("audience", "priority")),
            "mcp.resource-template/1", members(
                    "uriTemplate", null, "name", null, "title", null, "description", null, "mimeType", null,
                    "annotations", Set.of("audience", "priority")));

    private DefinitionChange() {
    }

    /**
     * Compares the version a label was approved for with the version declared now.
     *
     * @param kind           TOOL, SKILL, PROMPT, RESOURCE or RESOURCE_TEMPLATE (any other kind: every difference is a
     *                       change)
     * @param approvedFormat the approved version's pin format tag
     * @param approvedText   the approved version's definition, in its standard form
     * @param nowFormat      the current version's pin format tag
     * @param nowText        the current version's definition, in its standard form
     */
    public static Result classify(String kind, String approvedFormat, String approvedText, String nowFormat,
                                  String nowText) {
        JsonNode approved = object(approvedText);
        JsonNode now = object(nowText);
        if (approved == null || now == null || approvedFormat == null || nowFormat == null) {
            return Result.of(Kind.UNCLEAR);
        }
        List<String> newlyKept = List.of();
        boolean sameFormat = approvedFormat.equals(nowFormat);
        if (!sameFormat) {
            Map<String, Set<String>> older = FORMAT_MEMBERS.get(approvedFormat);
            if (older == null) {
                return Result.of(Kind.UNCLEAR);
            }
            newlyKept = outside(now, older);
            approved = project(approved, older);
            now = project(now, older);
        }
        if (approved.equals(now)) {
            return new Result(sameFormat ? Kind.SAME : Kind.FORMAT, List.of(), sameFormat ? List.of() : newlyKept);
        }
        Set<String> wordingMembers = WORDING_MEMBERS.getOrDefault(kind, Set.of());
        Set<String> schemaMembers = SCHEMA_MEMBERS.getOrDefault(kind, Set.of());
        List<String> wording = new ArrayList<>();
        List<String> changed = new ArrayList<>();
        List<String> grew = new ArrayList<>();
        List<String> added = new ArrayList<>();
        for (String name : names(approved, now)) {
            JsonNode a = approved.get(name);
            JsonNode b = now.get(name);
            if (a == null ? b == null : a.equals(b)) {
                continue;
            }
            if (wordingMembers.contains(name)) {
                wording.add(name);
            } else if (schemaMembers.contains(name)) {
                JsonNode sa = stripSchema(a);
                JsonNode sb = stripSchema(b);
                List<String> gained = "TOOL".equals(kind) && "inputSchema".equals(name) ? optionalAdded(sa, sb) : null;
                if (equalOrBothMissing(sa, sb)) {
                    wording.add(name);
                } else if (gained != null) {
                    grew.add(name);
                    added.addAll(gained);
                } else {
                    changed.add(name);
                }
            } else if ("PROMPT".equals(kind) && "arguments".equals(name)) {
                // Build order step 85: an argument's title and description are wording; one it may leave out, added,
                // is an input added; anything else about them is a change.
                Map<String, JsonNode> had = arguments(a);
                Map<String, JsonNode> has = arguments(b);
                List<String> gained = had == null || has == null ? null : optionalArgumentsAdded(had, has);
                if (had != null && had.equals(has)) {
                    wording.add(name);
                } else if (gained != null) {
                    grew.add(name);
                    added.addAll(gained);
                } else {
                    changed.add(name);
                }
            } else if ("TOOL".equals(kind) && "annotations".equals(name)) {
                if (equalOrBothMissing(hints(a), hints(b))) {
                    wording.add(name);
                } else {
                    changed.add(name);
                }
            } else {
                changed.add(name);
            }
        }
        if (!changed.isEmpty()) {
            List<String> all = new ArrayList<>(changed);
            all.addAll(grew);
            all.addAll(wording);
            return new Result(Kind.CHANGED, all, List.of());
        }
        if (!grew.isEmpty()) {
            List<String> all = new ArrayList<>(grew);
            all.addAll(wording);
            return new Result(Kind.INPUT_ADDED, all, List.of(), new TreeSet<>(added).stream().toList());
        }
        return new Result(Kind.WORDING, wording, List.of());
    }

    /** Plain words for the parts of a definition (any other part is named as the gateway keeps it). */
    static final Map<String, String> PART_WORDS = Map.ofEntries(
            Map.entry("description", "description"), Map.entry("title", "title"), Map.entry("name", "name"),
            Map.entry("inputSchema", "inputs"), Map.entry("outputSchema", "output shape"),
            Map.entry("annotations", "hints"), Map.entry("examples", "examples"), Map.entry("tags", "tags"),
            Map.entry("inputModes", "input types"), Map.entry("outputModes", "output types"),
            Map.entry("security", "security"), Map.entry("signedBy", "signers"), Map.entry("id", "id"),
            Map.entry("arguments", "arguments"), Map.entry("mimeType", "content type"), Map.entry("uri", "address"),
            Map.entry("uriTemplate", "address template"));

    /** The parts in plain words, each once, in the order given. */
    public static List<String> words(List<String> parts) {
        List<String> out = new ArrayList<>();
        if (parts != null) {
            for (String p : parts) {
                String w = PART_WORDS.getOrDefault(p, p);
                if (w != null && !w.isBlank() && !out.contains(w)) {
                    out.add(w);
                }
            }
        }
        return out;
    }

    /**
     * What a newer format keeps besides, in plain words, each once: a part by its word, and a key inside a part as
     * "word (key)", e.g. "inputs (description)".
     */
    public static List<String> keptWords(List<String> kept) {
        List<String> out = new ArrayList<>();
        if (kept != null) {
            for (String k : kept) {
                if (k == null || k.isBlank()) {
                    continue;
                }
                int dot = k.indexOf('.');
                String w = dot < 0 ? PART_WORDS.getOrDefault(k, k)
                        : PART_WORDS.getOrDefault(k.substring(0, dot), k.substring(0, dot)) + " ("
                        + k.substring(dot + 1) + ")";
                if (!out.contains(w)) {
                    out.add(w);
                }
            }
        }
        return out;
    }

    /** {@link #words} of parts kept comma-separated (as beside a Stale label). */
    public static List<String> wordsOf(String partsText) {
        if (partsText == null || partsText.isBlank()) {
            return List.of();
        }
        List<String> parts = new ArrayList<>();
        for (String p : partsText.split(",")) {
            if (!p.isBlank()) {
                parts.add(p.trim());
            }
        }
        return words(parts);
    }

    // ── Wording inside a schema ──────────────────────────────────────────────────────────────────────

    /** A schema with its wording keywords left out everywhere, for telling wording from structure. */
    public static JsonNode stripSchema(JsonNode schema) {
        if (schema == null || !schema.isObject()) {
            return schema;
        }
        ObjectNode out = NODES.objectNode();
        for (Iterator<Map.Entry<String, JsonNode>> it = schema.fields(); it.hasNext(); ) {
            Map.Entry<String, JsonNode> e = it.next();
            String key = e.getKey();
            JsonNode value = e.getValue();
            if (WORDING_KEYWORDS.contains(key)) {
                continue;
            }
            out.set(key, walk(key, value, null, false));
        }
        return out;
    }

    /**
     * The schema an agent is shown: the current schema, with every wording keyword taken from the approved schema at
     * the same place (left out where the approved schema has none there). Where both have the same structure, as in a
     * wording-only change, this is the approved schema itself.
     */
    public static JsonNode overlaySchema(JsonNode current, JsonNode approved) {
        if (current == null || !current.isObject()) {
            return current;
        }
        JsonNode a = approved != null && approved.isObject() ? approved : null;
        ObjectNode out = NODES.objectNode();
        for (Iterator<Map.Entry<String, JsonNode>> it = current.fields(); it.hasNext(); ) {
            Map.Entry<String, JsonNode> e = it.next();
            String key = e.getKey();
            if (WORDING_KEYWORDS.contains(key)) {
                continue;
            }
            out.set(key, walk(key, e.getValue(), a != null ? a.get(key) : null, true));
        }
        if (a != null) {
            for (String key : new TreeSet<>(WORDING_KEYWORDS)) {
                if (a.has(key)) {
                    out.set(key, a.get(key));
                }
            }
        }
        return out;
    }

    /** One keyword's value: schemas inside it stripped or overlaid, anything else as it is. */
    private static JsonNode walk(String key, JsonNode value, JsonNode approvedValue, boolean overlay) {
        if (SCHEMA_MAPS.contains(key) && value.isObject()) {
            ObjectNode map = NODES.objectNode();
            for (Iterator<Map.Entry<String, JsonNode>> it = value.fields(); it.hasNext(); ) {
                Map.Entry<String, JsonNode> e = it.next();
                JsonNode inner = e.getValue();
                if (!inner.isObject()) {
                    map.set(e.getKey(), inner); // a list of names (older "dependencies"), or a boolean schema
                    continue;
                }
                JsonNode match = approvedValue != null && approvedValue.isObject() ? approvedValue.get(e.getKey())
                        : null;
                map.set(e.getKey(), overlay ? overlaySchema(inner, match) : stripSchema(inner));
            }
            return map;
        }
        if ((SCHEMA_LISTS.contains(key) || "items".equals(key)) && value.isArray()) {
            ArrayNode list = NODES.arrayNode();
            for (int i = 0; i < value.size(); i++) {
                JsonNode inner = value.get(i);
                JsonNode match = approvedValue != null && approvedValue.isArray() && i < approvedValue.size()
                        ? approvedValue.get(i) : null;
                list.add(inner.isObject() ? (overlay ? overlaySchema(inner, match) : stripSchema(inner)) : inner);
            }
            return list;
        }
        if (SCHEMA_ONE.contains(key) && value.isObject()) {
            return overlay ? overlaySchema(value, approvedValue) : stripSchema(value);
        }
        return value;
    }

    // ── Formats ──────────────────────────────────────────────────────────────────────────────────────

    /** A definition as a format keeps it: its own members only, and of a picked object only the picked keys. */
    private static JsonNode project(JsonNode definition, Map<String, Set<String>> format) {
        ObjectNode out = NODES.objectNode();
        for (Map.Entry<String, Set<String>> m : format.entrySet()) {
            JsonNode value = definition.get(m.getKey());
            if (value == null) {
                continue;
            }
            if (m.getValue() != null && value.isObject()) {
                ObjectNode picked = NODES.objectNode();
                for (String k : m.getValue()) {
                    if (value.has(k)) {
                        picked.set(k, value.get(k));
                    }
                }
                out.set(m.getKey(), picked);
            } else {
                out.set(m.getKey(), value);
            }
        }
        return sorted(out);
    }

    /** What a definition holds that a format doesn't keep, as "member" or "member.key", in name order. */
    private static List<String> outside(JsonNode definition, Map<String, Set<String>> format) {
        Set<String> out = new TreeSet<>();
        for (Iterator<Map.Entry<String, JsonNode>> it = definition.fields(); it.hasNext(); ) {
            Map.Entry<String, JsonNode> e = it.next();
            if (!format.containsKey(e.getKey())) {
                out.add(e.getKey());
                continue;
            }
            Set<String> picked = format.get(e.getKey());
            if (picked != null && e.getValue().isObject()) {
                for (Iterator<String> k = e.getValue().fieldNames(); k.hasNext(); ) {
                    String key = k.next();
                    if (!picked.contains(key)) {
                        out.add(e.getKey() + "." + key);
                    }
                }
            }
        }
        return new ArrayList<>(out);
    }

    private static Map<String, Set<String>> members(Object... pairs) {
        Map<String, Set<String>> m = new LinkedHashMap<>();
        for (int i = 0; i < pairs.length; i += 2) {
            @SuppressWarnings("unchecked")
            Set<String> picked = (Set<String>) pairs[i + 1];
            m.put((String) pairs[i], picked);
        }
        return m;
    }

    // ── Helpers ──────────────────────────────────────────────────────────────────────────────────────

    /** The members either has, in name order. */
    private static Set<String> names(JsonNode a, JsonNode b) {
        Set<String> names = new TreeSet<>();
        a.fieldNames().forEachRemaining(names::add);
        b.fieldNames().forEachRemaining(names::add);
        return names;
    }

    /**
     * Build order step 83: the inputs an input shape gained, when that is all that changed (wording already left out):
     * every input it had is there unchanged, each new one may be left out (not required) and declares no default the
     * server would apply when a call leaves it out, and the rest of the shape (what it requires, its type, any rule
     * about extra inputs) is the same. Null otherwise, and when nothing was added.
     */
    /**
     * A prompt's arguments by name, each without its wording (title, description) and with a {@code required} of
     * false left out, as not saying it; empty for none; null when the list can't be read, one has no name, or two share
     * one (build order step 85).
     */
    static Map<String, JsonNode> arguments(JsonNode list) {
        Map<String, JsonNode> out = new TreeMap<>();
        if (list == null || list.isNull()) {
            return out;
        }
        if (!list.isArray()) {
            return null;
        }
        for (JsonNode arg : list) {
            if (arg == null || !arg.isObject() || arg.get("name") == null || !arg.get("name").isTextual()) {
                return null;
            }
            ObjectNode bare = ((ObjectNode) arg).deepCopy();
            bare.remove("title");
            bare.remove("description");
            if (bare.has("required") && bare.get("required").isBoolean() && !bare.get("required").asBoolean()) {
                bare.remove("required");
            }
            if (out.put(arg.get("name").asText(), bare) != null) {
                return null;
            }
        }
        return out;
    }

    /**
     * The arguments a prompt gained that a request may leave out, in name order, when that is all that changed about
     * its arguments; null otherwise (build order step 85).
     */
    static List<String> optionalArgumentsAdded(Map<String, JsonNode> had, Map<String, JsonNode> has) {
        for (Map.Entry<String, JsonNode> e : had.entrySet()) {
            if (!e.getValue().equals(has.get(e.getKey()))) {
                return null;
            }
        }
        List<String> added = new ArrayList<>();
        for (Map.Entry<String, JsonNode> e : has.entrySet()) {
            if (had.containsKey(e.getKey())) {
                continue;
            }
            ObjectNode extra = ((ObjectNode) e.getValue()).deepCopy();
            extra.remove("name");
            if (extra.size() > 0) {
                return null; // required, or something this reader doesn't know
            }
            added.add(e.getKey());
        }
        return added.isEmpty() ? null : added;
    }

    static List<String> optionalAdded(JsonNode approved, JsonNode now) {
        if (approved == null || now == null || !approved.isObject() || !now.isObject()) {
            return null;
        }
        JsonNode had = approved.has("properties") ? approved.get("properties") : NODES.objectNode();
        JsonNode has = now.get("properties");
        if (!had.isObject() || has == null || !has.isObject()) {
            return null;
        }
        for (Iterator<String> it = had.fieldNames(); it.hasNext(); ) {
            String input = it.next();
            if (!had.get(input).equals(has.get(input))) {
                return null;
            }
        }
        ObjectNode restBefore = ((ObjectNode) approved).deepCopy();
        restBefore.remove("properties");
        ObjectNode restNow = ((ObjectNode) now).deepCopy();
        restNow.remove("properties");
        if (!restBefore.equals(restNow)) {
            return null;
        }
        Set<String> required = new TreeSet<>();
        JsonNode req = now.get("required");
        if (req != null && req.isArray()) {
            req.forEach(r -> required.add(r.asText()));
        }
        List<String> added = new ArrayList<>();
        for (Iterator<Map.Entry<String, JsonNode>> it = has.fields(); it.hasNext(); ) {
            Map.Entry<String, JsonNode> e = it.next();
            if (had.has(e.getKey())) {
                continue;
            }
            if (required.contains(e.getKey()) || mentionsDefault(e.getValue())) {
                return null;
            }
            added.add(e.getKey());
        }
        return added.isEmpty() ? null : added;
    }

    /**
     * Whether a new input's schema has a "default" anywhere in it, which a server may apply to calls that leave the
     * input out. Read strictly: a member of that name at any depth counts, even an inner input called "default".
     */
    private static boolean mentionsDefault(JsonNode schema) {
        if (schema == null) {
            return false;
        }
        if (schema.isObject()) {
            for (Iterator<Map.Entry<String, JsonNode>> it = schema.fields(); it.hasNext(); ) {
                Map.Entry<String, JsonNode> e = it.next();
                if ("default".equals(e.getKey()) || mentionsDefault(e.getValue())) {
                    return true;
                }
            }
        } else if (schema.isArray()) {
            for (JsonNode item : schema) {
                if (mentionsDefault(item)) {
                    return true;
                }
            }
        }
        return false;
    }

    private static boolean equalOrBothMissing(JsonNode a, JsonNode b) {
        return a == null ? b == null : a.equals(b);
    }

    /**
     * A tool's hints without its display title; none when nothing else is there (no hints and an empty set of hints
     * mean the same: every hint at its default).
     */
    private static JsonNode hints(JsonNode annotations) {
        JsonNode h = without(annotations, "title");
        return h != null && h.isObject() && h.isEmpty() ? null : h;
    }

    /** An object without one member, or the value as it is when it isn't an object. */
    private static JsonNode without(JsonNode value, String member) {
        if (value == null || !value.isObject()) {
            return value;
        }
        ObjectNode copy = ((ObjectNode) value).deepCopy();
        copy.remove(member);
        return copy;
    }

    /** An object with its members in name order (two projections compare equal whatever order they were built in). */
    private static ObjectNode sorted(ObjectNode node) {
        ObjectNode out = NODES.objectNode();
        new TreeSet<>(iterable(node.fieldNames())).forEach(k -> out.set(k, node.get(k)));
        return out;
    }

    private static List<String> iterable(Iterator<String> it) {
        List<String> out = new ArrayList<>();
        it.forEachRemaining(out::add);
        return out;
    }

    /** A definition text as a JSON object, or null when it isn't one. */
    public static JsonNode object(String text) {
        if (text == null) {
            return null;
        }
        try {
            JsonNode node = JSON.readTree(text);
            return node != null && node.isObject() ? node : null;
        } catch (Exception e) {
            return null;
        }
    }
}
