package com.ws.wsAgenticSecurityGateway.intent.pack;

import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueAliases;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueKind;
import com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson;

import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * One config pack file (build order step 45): a business's setup for a door, as data. It is read and checked here;
 * any mistake refuses the whole file with a plain message naming the item. The checks are the file's own structure
 * and its references (a form's action and kinds, an approval's action, a relation's kind must be in the same pack);
 * what a pack may mean is checked when it is approved (build order step 46).
 *
 * <p>Format 1:
 * <pre>
 * { "version": 1, "pack": "name", "packVersion": 1, "about": "...",
 *   "items": [ { "section": "KIND", "key": "...", "title": "...", "body": { ... },
 *                "needs": [ { "protocol": "MCP", "owner": "...", "key": "...", "pinFormat": "...", "pin": "..." } ] } ] }
 * </pre>
 * {@code needs} lists the labels an item relies on, with the version of each tool the file was written for; the
 * item binds to each label as it decides when an admin approves the item.
 */
public final class PackFile {

    /** The one format this version reads. */
    public static final int FORMAT = 1;
    /** The most items one pack may hold. */
    public static final int MAX_ITEMS = 200;
    /** The most canonical bytes one item's body may hold. */
    public static final int MAX_BODY_BYTES = 8192;
    /** The most labels one item may rely on. */
    public static final int MAX_NEEDS = 10;
    /** The most suggestions a pack may have (build order step 75): an app shows a few under its message box. */
    public static final int MAX_SUGGESTIONS = 6;
    /** The longest suggestion, in characters: one short message. */
    public static final int MAX_SUGGESTION_TEXT = 300;
    /** The highest place in the list a suggestion may name (build order step 75). */
    public static final int MAX_SUGGESTION_PLACE = 99;
    /** The most example requests a pack may have (build order step 77): the request reader is shown every one. */
    public static final int MAX_EXAMPLES = 16;
    /** The longest example request, in characters: one short message. */
    public static final int MAX_EXAMPLE_WORDS = 300;
    /** The most values one example's reading may name. */
    public static final int MAX_EXAMPLE_VALUES = 12;
    /** The most plans a pack may have (build order step 114). */
    public static final int MAX_PLANS = 12;
    /** The longest text of a plan's step, in characters: one line of the plan's card. */
    public static final int MAX_STEP_TEXT = 80;
    /** The longest name of a part of a request on a plan's card (build order step 114). */
    public static final int MAX_LABEL = 40;
    /** The longest quote of an example's words in its reading: the request reader's own limit on a quote. */
    public static final int MAX_EXAMPLE_QUOTE = 64;
    /** How an example request reads (build order step 77): it only reads, it asks for a change, or it can't be told. */
    public static final Set<String> EXAMPLE_MODES = Set.of("read", "change", "unclear");

    /** The parts of a request today's reader writes: what it reads, a change it makes, a send. */
    public static final Set<String> PARTS = Set.of("read", "change", "send");
    /** The most words a request form's open phrase may have between its first word and its last. */
    public static final int OPEN_PHRASE_BETWEEN_MOST = 3;
    /** What an action does. */
    public static final Set<String> EFFECTS = Set.of("READ", "CHANGE", "SEND");
    /** How a request form holds a value to what the person typed. */
    public static final Set<String> RULES = Set.of("is", "exactly", "as typed", "at most");
    /** The formats a kind may have instead of a shape (build order step 61 added all but number and email). */
    public static final Set<String> FORMATS = ValueKind.Format.wires();
    /** The fields only a kind with a shape (a code) may have. */
    static final Set<String> CODE_FIELDS = Set.of("capitals", "separators", "zeroPadding", "nameMayBeRead",
            "valueName", "types");
    /** The most types a kind may tell its values apart by, and what names one (build order step 113). */
    static final int TYPES_MOST = 20;
    static final Pattern TYPE_WORD = Pattern.compile("[a-z](?:[a-z -]{0,28}[a-z])?");
    /** The most choices a kind may have, and the most other words for one choice. */
    static final int CHOICES_MOST = 50;
    static final int CHOICE_WORDS_MOST = 20;

    public static final Pattern NAME = Pattern.compile("[a-z][a-z0-9-]{0,31}");
    public static final Pattern KEY = Pattern.compile("[a-z][a-z0-9-]{0,47}");
    static final Pattern OWNER = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._:-]{0,127}");
    static final Pattern TOOL_KEY = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}");
    static final Pattern PIN_FORMAT = Pattern.compile("[a-z0-9.]{1,24}/[0-9]{1,4}");
    static final Pattern PIN = Pattern.compile("[A-Za-z0-9_-]{16,128}");
    static final Pattern ROLE = Pattern.compile("[a-z][a-z-]{0,31}");
    private static final Pattern CONTROL = Pattern.compile("[\\p{Cntrl}]");

    private static final ObjectMapper STRICT = JsonMapper.builder()
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .build();

    /**
     * One label an item relies on, with the version of its tool the file was written for.
     *
     * @param protocol  MCP (a tool) or A2A (a skill)
     * @param owner     the server's or agent's name
     * @param key       the tool's or skill's own name there
     * @param pinFormat the format of {@code pin}
     * @param pin       the fingerprint of the tool version the item was written for
     */
    public record Need(String protocol, String owner, String key, String pinFormat, String pin) {

        /** The tool this need names, as one string: protocol, owner and key. */
        public String tool() {
            return protocol + ":" + owner + ":" + key;
        }
    }

    /**
     * One item.
     *
     * @param section   its section
     * @param key       its key, unique in its section
     * @param title     its name for people
     * @param body      what it says (an object)
     * @param bodyS256  the fingerprint of the body's canonical bytes
     * @param needs     the labels it relies on
     */
    public record Item(PackSection section, String key, String title, ObjectNode body, String bodyS256,
                       List<Need> needs) {

        /** The canonical body, as stored. */
        public String bodyJson() {
            return new String(CanonicalJson.bytes(body), java.nio.charset.StandardCharsets.UTF_8);
        }
    }

    private final String name;
    private final int packVersion;
    private final String about;
    private final List<Item> items;

    private PackFile(String name, int packVersion, String about, List<Item> items) {
        this.name = name;
        this.packVersion = packVersion;
        this.about = about;
        this.items = Collections.unmodifiableList(items);
    }

    public String name() {
        return name;
    }

    public int packVersion() {
        return packVersion;
    }

    public String about() {
        return about;
    }

    public List<Item> items() {
        return items;
    }

    /** Where it comes from, as items record it: {@code pack:<name>/<version>}. */
    public String source() {
        return "pack:" + name + "/" + packVersion;
    }

    /**
     * Reads and checks a pack file.
     *
     * @throws IllegalArgumentException with a plain message for the first mistake found
     */
    public static PackFile read(String json) {
        if (json == null || json.isBlank()) {
            throw new IllegalArgumentException("The pack file is empty.");
        }
        JsonNode root;
        try {
            root = STRICT.readTree(json);
        } catch (Exception e) {
            throw new IllegalArgumentException("The pack file isn't valid JSON (or repeats a key).");
        }
        if (root == null || !root.isObject()) {
            throw new IllegalArgumentException("The pack file isn't a JSON object.");
        }
        onlyFields(root, "The pack file", Set.of("version", "pack", "packVersion", "about", "items"));
        if (!root.path("version").isInt() || root.path("version").intValue() != FORMAT) {
            throw new IllegalArgumentException("The pack file's format must be version " + FORMAT + ".");
        }
        String name = text(root, "pack");
        if (name == null || !NAME.matcher(name).matches()) {
            throw new IllegalArgumentException("The pack's name must be 1 to 32 lower-case letters, digits or dashes, "
                    + "starting with a letter.");
        }
        JsonNode pv = root.path("packVersion");
        if (!pv.isInt() || pv.intValue() < 1 || pv.intValue() > 1_000_000) {
            throw new IllegalArgumentException("The pack's version must be a whole number from 1.");
        }
        String about = text(root, "about");
        if (about == null || about.isBlank() || about.length() > 1000 || CONTROL.matcher(about).find()) {
            throw new IllegalArgumentException("The pack needs an \"about\" of 1 to 1000 characters on one line.");
        }
        JsonNode list = root.path("items");
        if (!list.isArray() || list.isEmpty()) {
            throw new IllegalArgumentException("The pack has no items.");
        }
        if (list.size() > MAX_ITEMS) {
            throw new IllegalArgumentException("The pack has more than " + MAX_ITEMS + " items.");
        }
        List<Item> items = new ArrayList<>();
        Map<PackSection, Set<String>> keys = new EnumMap<>(PackSection.class);
        for (int i = 0; i < list.size(); i++) {
            Item item = item(list.get(i), i + 1);
            if (!keys.computeIfAbsent(item.section(), s -> new HashSet<>()).add(item.key())) {
                throw new IllegalArgumentException("Item " + where(item) + " appears twice.");
            }
            items.add(item);
        }
        if (keys.getOrDefault(PackSection.SUGGESTION, Set.of()).size() > MAX_SUGGESTIONS) {
            throw new IllegalArgumentException("The pack has more than " + MAX_SUGGESTIONS + " suggestions.");
        }
        if (keys.getOrDefault(PackSection.EXAMPLE, Set.of()).size() > MAX_EXAMPLES) {
            throw new IllegalArgumentException("The pack has more than " + MAX_EXAMPLES + " example requests.");
        }
        if (keys.getOrDefault(PackSection.PLAN, Set.of()).size() > MAX_PLANS) {
            throw new IllegalArgumentException("The pack has more than " + MAX_PLANS + " plans.");
        }
        checkReferences(items, keys);
        return new PackFile(name, pv.intValue(), about, items);
    }

    // ── Items ────────────────────────────────────────────────────────────────────────────────────────

    private static Item item(JsonNode n, int position) {
        String at = "Item " + position;
        if (n == null || !n.isObject()) {
            throw new IllegalArgumentException(at + " isn't an object.");
        }
        onlyFields(n, at, Set.of("section", "key", "title", "body", "needs"));
        PackSection section = PackSection.of(text(n, "section"));
        if (section == null) {
            throw new IllegalArgumentException(at + " has no section, or one this version doesn't know.");
        }
        String key = text(n, "key");
        if (key == null || !KEY.matcher(key).matches()) {
            throw new IllegalArgumentException(at + " needs a key of 1 to 48 lower-case letters, digits or dashes, "
                    + "starting with a letter.");
        }
        at = "Item " + section.name() + " " + key;
        String title = text(n, "title");
        if (title == null || title.isBlank() || title.length() > 80 || CONTROL.matcher(title).find()) {
            throw new IllegalArgumentException(at + " needs a title of 1 to 80 characters on one line.");
        }
        JsonNode body = n.get("body");
        if (body == null || !body.isObject()) {
            throw new IllegalArgumentException(at + " needs a body that is an object.");
        }
        byte[] canonical = CanonicalJson.bytes(body);
        if (canonical.length > MAX_BODY_BYTES) {
            throw new IllegalArgumentException(at + " has a body over " + MAX_BODY_BYTES + " bytes.");
        }
        List<Need> needs = needs(n.get("needs"), at);
        ObjectNode copy = ((ObjectNode) body).deepCopy();
        Item item = new Item(section, key, title.strip(), copy, CanonicalJson.s256(canonical), needs);
        checkBody(item, at);
        return item;
    }

    private static List<Need> needs(JsonNode list, String at) {
        if (list == null || list.isNull()) {
            return List.of();
        }
        if (!list.isArray()) {
            throw new IllegalArgumentException(at + ": \"needs\" must be a list.");
        }
        if (list.size() > MAX_NEEDS) {
            throw new IllegalArgumentException(at + " relies on more than " + MAX_NEEDS + " labels.");
        }
        List<Need> out = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        for (JsonNode n : list) {
            if (n == null || !n.isObject()) {
                throw new IllegalArgumentException(at + ": each label it needs must be an object.");
            }
            onlyFields(n, at + "'s label", Set.of("protocol", "owner", "key", "pinFormat", "pin"));
            String protocol = text(n, "protocol");
            if (!"MCP".equals(protocol) && !"A2A".equals(protocol)) {
                throw new IllegalArgumentException(at + ": a label it needs must be for MCP or A2A.");
            }
            String owner = text(n, "owner");
            String key = text(n, "key");
            if (owner == null || !OWNER.matcher(owner).matches() || key == null || !TOOL_KEY.matcher(key).matches()) {
                throw new IllegalArgumentException(at + ": a label it needs must name its server or agent and tool "
                        + "or skill.");
            }
            String pinFormat = text(n, "pinFormat");
            String pin = text(n, "pin");
            if (pinFormat == null || !PIN_FORMAT.matcher(pinFormat).matches() || pin == null
                    || !PIN.matcher(pin).matches()) {
                throw new IllegalArgumentException(at + ": a label it needs must give the tool version it was written "
                        + "for (pinFormat and pin).");
            }
            Need need = new Need(protocol, owner, key, pinFormat, pin);
            if (!seen.add(need.tool())) {
                throw new IllegalArgumentException(at + " names the same label twice.");
            }
            out.add(need);
        }
        return List.copyOf(out);
    }

    // ── Bodies, by section ───────────────────────────────────────────────────────────────────────────

    private static void checkBody(Item item, String at) {
        ObjectNode b = item.body();
        switch (item.section()) {
            case KIND -> {
                onlyFields(b, at, Set.of("plural", "shape", "format", "capitals", "separators", "zeroPadding",
                        "nameMayBeRead", "valueName", "digitsBeforePointMost", "currency", "choices", "selfWords",
                        "words", "types"));
                line(b, "plural", at, 80, true);
                // Build order step 77: what a value of a code is called, for the request reader ("the order number").
                line(b, "valueName", at, 60, false);
                String shape = text(b, "shape");
                String format = text(b, "format");
                if ((shape == null) == (format == null)) {
                    throw new IllegalArgumentException(at + " needs either a shape or a format.");
                }
                if (shape != null) {
                    if (shape.length() > 200 || !shape.startsWith("^") || !shape.endsWith("$")) {
                        throw new IllegalArgumentException(at + ": its shape must be a pattern from ^ to $, up to 200 "
                                + "characters.");
                    }
                    try {
                        Pattern.compile(shape);
                    } catch (PatternSyntaxException e) {
                        throw new IllegalArgumentException(at + ": its shape isn't a valid pattern.");
                    }
                }
                if (format != null && !FORMATS.contains(format)) {
                    throw new IllegalArgumentException(at + ": its format must be one of " + FORMATS + ".");
                }
                flag(b, "capitals", at);
                flag(b, "zeroPadding", at);
                flag(b, "nameMayBeRead", at);
                whole(b, "digitsBeforePointMost", at, 1, 30, false);
                words(b, "selfWords", at, false);
                words(b, "words", at, false); // words people put next to a value of this kind (step 46)
                kindFields(b, at, format);
            }
            case ACTION -> {
                String effect = text(b, "effect");
                if (effect == null || !EFFECTS.contains(effect)) {
                    throw new IllegalArgumentException(at + ": its effect must be one of " + EFFECTS + ".");
                }
                for (Iterator<Map.Entry<String, JsonNode>> it = b.fields(); it.hasNext(); ) {
                    Map.Entry<String, JsonNode> f = it.next();
                    if (f.getKey().equals("effect")) {
                        continue;
                    }
                    if (f.getKey().equals("money")) {
                        flag(b, "money", at); // the action moves money (step 46)
                        continue;
                    }
                    JsonNode v = f.getValue();
                    if (v.isArray()) {
                        words(b, f.getKey(), at, true);
                    } else if (v.isObject()) {
                        for (Iterator<String> names = v.fieldNames(); names.hasNext(); ) {
                            String value = names.next();
                            if (!value.matches("[A-Z][A-Z0-9_]{0,31}")) {
                                throw new IllegalArgumentException(at + ": the values in \"" + f.getKey() + "\" must "
                                        + "be capitals, digits or underscores.");
                            }
                            words((ObjectNode) v, value, at, true);
                        }
                    } else {
                        throw new IllegalArgumentException(at + ": \"" + f.getKey() + "\" must be a list of words or "
                                + "lists of words by value.");
                    }
                }
            }
            case FORM -> {
                onlyFields(b, at, Set.of("part", "action", "slots", "openWords", "openPhrases", "wideWords"));
                String part = text(b, "part");
                if (part == null || !PARTS.contains(part)) {
                    throw new IllegalArgumentException(at + ": its part must be one of " + PARTS + ".");
                }
                if (text(b, "action") == null) {
                    throw new IllegalArgumentException(at + " needs the action it is for.");
                }
                JsonNode slots = b.get("slots");
                if (slots == null || !slots.isArray() || slots.isEmpty() || slots.size() > 10) {
                    throw new IllegalArgumentException(at + " needs 1 to 10 slots.");
                }
                Set<String> roles = new HashSet<>();
                for (JsonNode s : slots) {
                    if (!s.isObject()) {
                        throw new IllegalArgumentException(at + ": each slot must be an object.");
                    }
                    onlyFields(s, at + "'s slot", Set.of("role", "kind", "rule", "most", "label", "type"));
                    String role = text(s, "role");
                    if (role == null || !ROLE.matcher(role).matches() || !roles.add(role)) {
                        throw new IllegalArgumentException(at + ": each slot needs its own role of lower-case letters "
                                + "or dashes.");
                    }
                    String rule = text(s, "rule");
                    if (rule == null || !RULES.contains(rule)) {
                        throw new IllegalArgumentException(at + ": a slot's rule must be one of " + RULES + ".");
                    }
                    if (s.has("kind") && (text(s, "kind") == null || !KEY.matcher(text(s, "kind")).matches())) {
                        throw new IllegalArgumentException(at + ": a slot's kind must be a kind's key.");
                    }
                    whole((ObjectNode) s, "most", at, 1, 1000, false);
                    // Build order step 114: what a plan's card calls this part, and which of its kind's types it asks
                    // for there.
                    line((ObjectNode) s, "label", at, MAX_LABEL, false);
                    line((ObjectNode) s, "type", at, MAX_LABEL, false);
                }
                words(b, "openWords", at, false);
                words(b, "wideWords", at, false); // build order step 86
                JsonNode phrases = b.get("openPhrases");
                if (phrases != null) {
                    if (!phrases.isArray() || phrases.size() > 20) {
                        throw new IllegalArgumentException(at + ": \"openPhrases\" must be a list of up to 20.");
                    }
                    for (JsonNode p : phrases) {
                        if (!p.isObject()) {
                            throw new IllegalArgumentException(at + ": each open phrase must be an object.");
                        }
                        onlyFields(p, at + "'s open phrase", Set.of("first", "wordsBetweenMost", "last"));
                        line((ObjectNode) p, "first", at, 40, true);
                        whole((ObjectNode) p, "wordsBetweenMost", at, 0, OPEN_PHRASE_BETWEEN_MOST, true);
                        words((ObjectNode) p, "last", at, true);
                    }
                }
            }
            case WORDING -> {
                onlyFields(b, at, Set.of("text", "textOne"));
                line(b, "text", at, 300, true);
                line(b, "textOne", at, 300, false); // the wording when the number it names is one
            }
            case LIMIT -> {
                onlyFields(b, at, Set.of("value", "unit"));
                whole(b, "value", at, 1, 1_000_000, true);
                line(b, "unit", at, 32, true);
            }
            case APPROVAL -> {
                onlyFields(b, at, Set.of("action", "asks", "waitMinutes"));
                if (text(b, "action") == null) {
                    throw new IllegalArgumentException(at + " needs the action it is for.");
                }
                if (!"every time".equals(text(b, "asks"))) {
                    throw new IllegalArgumentException(at + ": \"asks\" must be \"every time\".");
                }
                whole(b, "waitMinutes", at, 1, 1440, false);
            }
            case RELATION -> {
                onlyFields(b, at, Set.of("tool", "returns", "field"));
                JsonNode tool = b.get("tool");
                if (tool == null || !tool.isObject()) {
                    throw new IllegalArgumentException(at + " needs the tool it is about.");
                }
                onlyFields(tool, at + "'s tool", Set.of("protocol", "owner", "key"));
                String protocol = text(tool, "protocol");
                String owner = text(tool, "owner");
                String key = text(tool, "key");
                if ((!"MCP".equals(protocol) && !"A2A".equals(protocol)) || owner == null
                        || !OWNER.matcher(owner).matches() || key == null || !TOOL_KEY.matcher(key).matches()) {
                    throw new IllegalArgumentException(at + ": its tool must give a protocol (MCP or A2A), its server "
                            + "or agent and its name.");
                }
                if (text(b, "returns") == null) {
                    throw new IllegalArgumentException(at + " needs the kind of value the tool returns.");
                }
                line(b, "field", at, 128, true);
            }
            case SUGGESTION -> {
                // Build order step 75: the message it fills in, on one line, an optional short line under its title,
                // and an optional place in the list (lowest first; those without one come after, by key).
                onlyFields(b, at, Set.of("text", "note", "place"));
                line(b, "text", at, MAX_SUGGESTION_TEXT, true);
                if (!b.get("text").textValue().equals(b.get("text").textValue().strip())) {
                    throw new IllegalArgumentException(at + ": \"text\" must not start or end with a space.");
                }
                line(b, "note", at, 80, false);
                whole(b, "place", at, 1, MAX_SUGGESTION_PLACE, false);
            }
            case EXAMPLE -> example(b, at);
            case ALIAS -> {
                // Build order step 78: one value of a kind and the names people use for it.
                onlyFields(b, at, Set.of("kind", "value", "names"));
                line(b, "kind", at, 48, true);
                line(b, "value", at, ValueAliases.MAX_LENGTH, true);
                JsonNode names = b.get("names");
                if (names == null || !names.isArray() || names.isEmpty() || names.size() > ValueAliases.MAX_NAMES) {
                    throw new IllegalArgumentException(at + " needs 1 to " + ValueAliases.MAX_NAMES + " names people "
                            + "use for its value.");
                }
                Set<String> seen = new HashSet<>();
                for (JsonNode n : names) {
                    if (!n.isTextual() || !ValueAliases.NAME.matcher(n.textValue()).matches()) {
                        throw new IllegalArgumentException(at + ": each name is 1 to " + ValueAliases.MAX_LENGTH
                                + " characters of letters, digits, spaces, dots, ampersands, apostrophes or dashes, "
                                + "starting with a letter or digit and ending with one or a dot.");
                    }
                    if (!seen.add(ValueAliases.name(n.textValue()))) {
                        throw new IllegalArgumentException(at + " lists the name \"" + n.textValue() + "\" twice.");
                    }
                }
            }
            case PLAN -> plan(b, at);
        }
    }

    /**
     * A plan (build order step 114): the phrases that ask for it, and its steps in the order its card shows them, each
     * one a request form of the pack with the text of its line. A step may be left out by the person only when the pack
     * says so ("optional"); at least one step is always done.
     */
    private static void plan(ObjectNode b, String at) {
        onlyFields(b, at, Set.of("words", "steps"));
        words(b, "words", at, true);
        JsonNode steps = b.get("steps");
        if (steps == null || !steps.isArray() || steps.isEmpty() || steps.size() > PARTS.size()) {
            throw new IllegalArgumentException(at + " needs 1 to " + PARTS.size() + " steps.");
        }
        Set<String> forms = new HashSet<>();
        boolean always = false;
        for (JsonNode s : steps) {
            if (!s.isObject()) {
                throw new IllegalArgumentException(at + ": each step must be an object.");
            }
            onlyFields(s, at + "'s step", Set.of("form", "text", "optional"));
            line((ObjectNode) s, "form", at, 48, true);
            line((ObjectNode) s, "text", at, MAX_STEP_TEXT, true);
            flag((ObjectNode) s, "optional", at);
            if (!forms.add(text(s, "form"))) {
                throw new IllegalArgumentException(at + " uses the request form \"" + text(s, "form") + "\" twice.");
            }
            always |= !s.path("optional").asBoolean(false);
        }
        if (!always) {
            throw new IllegalArgumentException(at + " needs at least one step that isn't optional.");
        }
    }

    /**
     * An example request and how it reads (build order step 77): its words, on one line, and its reading: whether it
     * only reads, asks for a change or can't be told; the values it names, each by the part of a request it fills
     * ("role"), the words of the request that name it ("quote", whole words of the request) and, for a value the
     * reader writes in its own form (a code, or a way a change goes), that value; whether it refers to values it
     * doesn't name ("unnamed"); and whether it asks for something to be sent ("send"). Whether its parts are ones the
     * pack's request forms read is checked with the pack ({@link PackValidator}).
     */
    private static void example(ObjectNode b, String at) {
        onlyFields(b, at, Set.of("words", "reading"));
        line(b, "words", at, MAX_EXAMPLE_WORDS, true);
        String words = b.get("words").textValue();
        if (!words.equals(words.strip())) {
            throw new IllegalArgumentException(at + ": \"words\" must not start or end with a space.");
        }
        JsonNode r = b.get("reading");
        if (r == null || !r.isObject()) {
            throw new IllegalArgumentException(at + " needs \"reading\": how the request reads.");
        }
        onlyFields(r, at + "'s reading", Set.of("mode", "values", "unnamed", "send"));
        String mode = text(r, "mode");
        if (mode == null || !EXAMPLE_MODES.contains(mode)) {
            throw new IllegalArgumentException(at + ": its reading's mode must be one of "
                    + new java.util.TreeSet<>(EXAMPLE_MODES) + ".");
        }
        flag((ObjectNode) r, "unnamed", at);
        flag((ObjectNode) r, "send", at);
        JsonNode values = r.get("values");
        if (values != null && (!values.isArray() || values.size() > MAX_EXAMPLE_VALUES)) {
            throw new IllegalArgumentException(at + ": its reading's \"values\" must be a list of up to "
                    + MAX_EXAMPLE_VALUES + ".");
        }
        if (values != null) {
            for (JsonNode v : values) {
                if (!v.isObject()) {
                    throw new IllegalArgumentException(at + ": each value of its reading must be an object.");
                }
                onlyFields(v, at + "'s value", Set.of("role", "quote", "value"));
                String role = text(v, "role");
                if (role == null || !ROLE.matcher(role).matches()) {
                    throw new IllegalArgumentException(at + ": each value of its reading needs the part of a request "
                            + "it fills (\"role\"), in lower-case letters or dashes.");
                }
                line((ObjectNode) v, "quote", at, MAX_EXAMPLE_QUOTE, true);
                line((ObjectNode) v, "value", at, MAX_EXAMPLE_QUOTE, false);
                String quote = text(v, "quote");
                if (!quotedIn(words, quote)) {
                    throw new IllegalArgumentException(at + ": the quote \"" + quote + "\" isn't in its words as "
                            + "whole words, exactly as written.");
                }
            }
        }
        boolean names = values != null && !values.isEmpty();
        if ("unclear".equals(mode) && (names || r.path("unnamed").asBoolean(false)
                || r.path("send").asBoolean(false))) {
            throw new IllegalArgumentException(at + ": a request that can't be told names no values and asks for "
                    + "nothing.");
        }
    }

    /** Whether a quote is in the words exactly, as whole words: no letter or digit right before or after it. */
    static boolean quotedIn(String words, String quote) {
        if (words == null || quote == null || quote.isEmpty()) {
            return false;
        }
        for (int at = words.indexOf(quote); at >= 0; at = words.indexOf(quote, at + 1)) {
            int end = at + quote.length();
            boolean before = at == 0 || !Character.isLetterOrDigit(words.codePointBefore(at));
            boolean after = end == words.length() || !Character.isLetterOrDigit(words.codePointAt(end));
            if (before && after) {
                return true;
            }
        }
        return false;
    }

    /** A form's action, an approval's action, and every kind a form or relation names must be in the same pack. */
    private static void checkReferences(List<Item> items, Map<PackSection, Set<String>> keys) {
        Set<String> kinds = keys.getOrDefault(PackSection.KIND, Set.of());
        Set<String> actions = keys.getOrDefault(PackSection.ACTION, Set.of());
        Set<String> forms = keys.getOrDefault(PackSection.FORM, Set.of());
        Map<String, String> effects = new HashMap<>();
        Map<String, JsonNode> types = new HashMap<>();
        for (Item i : items) {
            if (i.section() == PackSection.ACTION) {
                effects.put(i.key(), text(i.body(), "effect"));
            }
            if (i.section() == PackSection.KIND) {
                types.put(i.key(), i.body().path("types"));
            }
        }
        Set<String> parts = new LinkedHashSet<>();
        for (Item i : items) {
            String at = "Item " + where(i);
            switch (i.section()) {
                case FORM -> {
                    String action = text(i.body(), "action");
                    if (!actions.contains(action)) {
                        throw new IllegalArgumentException(at + ": its action \"" + action + "\" isn't an action of "
                                + "this pack.");
                    }
                    String part = text(i.body(), "part");
                    String want = switch (part) {
                        case "read" -> "READ";
                        case "change" -> "CHANGE";
                        default -> "SEND";
                    };
                    if (!want.equals(effects.get(action))) {
                        throw new IllegalArgumentException(at + ": a form for the \"" + part + "\" part needs an action "
                                + "whose effect is " + want + ".");
                    }
                    if (!parts.add(part)) {
                        throw new IllegalArgumentException(at + ": the pack already has a form for the \"" + part
                                + "\" part.");
                    }
                    for (JsonNode s : i.body().get("slots")) {
                        String kind = text(s, "kind");
                        if (kind != null && !kinds.contains(kind)) {
                            throw new IllegalArgumentException(at + ": its slot \"" + text(s, "role") + "\" names the "
                                    + "kind \"" + kind + "\", which isn't a kind of this pack.");
                        }
                        String type = text(s, "type");
                        if (type != null && (kind == null || !types.get(kind).has(type))) {
                            throw new IllegalArgumentException(at + ": its slot \"" + text(s, "role") + "\" asks for "
                                    + "the type \"" + type + "\", which its kind doesn't have.");
                        }
                    }
                }
                case APPROVAL -> {
                    String action = text(i.body(), "action");
                    if (!actions.contains(action)) {
                        throw new IllegalArgumentException(at + ": its action \"" + action + "\" isn't an action of "
                                + "this pack.");
                    }
                }
                case PLAN -> {
                    for (JsonNode s : i.body().get("steps")) {
                        if (!forms.contains(text(s, "form"))) {
                            throw new IllegalArgumentException(at + ": its step's form \"" + text(s, "form")
                                    + "\" isn't a request form of this pack.");
                        }
                    }
                }
                case ALIAS -> {
                    String kind = text(i.body(), "kind");
                    if (!kinds.contains(kind)) {
                        throw new IllegalArgumentException(at + ": the kind \"" + kind + "\" isn't a kind of this "
                                + "pack.");
                    }
                }
                case RELATION -> {
                    String kind = text(i.body(), "returns");
                    if (!kinds.contains(kind)) {
                        throw new IllegalArgumentException(at + ": the kind \"" + kind + "\" isn't a kind of this "
                                + "pack.");
                    }
                }
                default -> {
                }
            }
        }
    }

    // ── Helpers ──────────────────────────────────────────────────────────────────────────────────────

    static String where(Item i) {
        return i.section().name() + " " + i.key();
    }

    private static String text(JsonNode n, String field) {
        JsonNode v = n == null ? null : n.get(field);
        return v != null && v.isTextual() ? v.textValue() : null;
    }

    /**
     * The fields that belong to one format only (build order step 61): what makes a code (capitals, separators, zero
     * padding, names read as codes), the digits of a number, whole number or amount, an amount's currency, a choice's
     * choices and an email address's words for the person.
     */
    private static void kindFields(ObjectNode b, String at, String format) {
        if (format != null) {
            for (String f : CODE_FIELDS) {
                if (b.has(f)) {
                    throw new IllegalArgumentException(at + ": \"" + f + "\" belongs to a kind with a shape, not one "
                            + "with a format.");
                }
            }
        }
        JsonNode sep = b.get("separators");
        if (sep != null) {
            String v = sep.isTextual() ? sep.textValue() : null;
            boolean ok = v != null && !v.isEmpty() && v.length() <= 5;
            Set<Character> seen = new HashSet<>();
            for (int i = 0; ok && i < v.length(); i++) {
                ok = ValueKind.SEPARATOR_CHARS.indexOf(v.charAt(i)) >= 0 && seen.add(v.charAt(i));
            }
            if (!ok) {
                throw new IllegalArgumentException(at + ": \"separators\" must be 1 to 5 different characters from "
                        + "space, dash, dot, slash, underscore and colon (\"" + ValueKind.SEPARATOR_CHARS + "\").");
            }
        }
        if (b.has("types")) {
            types(b.get("types"), b, at);
        }
        if (b.has("digitsBeforePointMost") && !Set.of("number", "integer", "money").contains(format)) {
            throw new IllegalArgumentException(at + ": \"digitsBeforePointMost\" belongs to a number, a whole number "
                    + "or an amount of money.");
        }
        boolean money = "money".equals(format);
        if (money != b.has("currency")) {
            throw new IllegalArgumentException(at + (money ? " is an amount of money, so it needs its \"currency\"."
                    : ": \"currency\" belongs to an amount of money."));
        }
        if (money && !ValueKind.knownCurrency(text(b, "currency"))) {
            throw new IllegalArgumentException(at + ": its currency must be a three-letter ISO 4217 code in capitals "
                    + "that the gateway knows, with its minor unit (for example USD, EUR or JPY).");
        }
        boolean choice = "choice".equals(format);
        if (choice != b.has("choices")) {
            throw new IllegalArgumentException(at + (choice ? " is a choice, so it needs its \"choices\"."
                    : ": \"choices\" belongs to a choice."));
        }
        if (choice) {
            choices(b.get("choices"), at);
        }
        if (b.has("selfWords") && !"email".equals(format)) {
            throw new IllegalArgumentException(at + ": \"selfWords\" belongs to an email address.");
        }
    }

    /**
     * A kind's types (build order step 113): 1 to 20 plain words, each with how the values of that type begin, written
     * as the kind reads them (in capitals when it reads capitals, without the separators it leaves out).
     */
    private static void types(JsonNode t, ObjectNode b, String at) {
        if (!t.isObject() || t.isEmpty() || t.size() > TYPES_MOST) {
            throw new IllegalArgumentException(at + ": \"types\" must name 1 to " + TYPES_MOST + " types, each with "
                    + "how its values begin.");
        }
        boolean capitals = b.path("capitals").asBoolean(false);
        String separators = text(b, "separators") == null ? "" : text(b, "separators");
        Set<String> seen = new HashSet<>();
        for (Iterator<Map.Entry<String, JsonNode>> it = t.fields(); it.hasNext(); ) {
            Map.Entry<String, JsonNode> e = it.next();
            if (!TYPE_WORD.matcher(e.getKey()).matches()) {
                throw new IllegalArgumentException(at + ": a type is named by 1 to 30 small letters, spaces or dashes "
                        + "(\"" + e.getKey() + "\" isn't).");
            }
            String begins = e.getValue().isTextual() ? e.getValue().textValue() : "";
            boolean ok = !begins.isEmpty() && begins.length() <= 20;
            for (int i = 0; ok && i < begins.length(); i++) {
                char c = begins.charAt(i);
                ok = c > ' ' && c < 127 && separators.indexOf(c) < 0 && !(capitals && c >= 'a' && c <= 'z');
            }
            if (!ok) {
                throw new IllegalArgumentException(at + ": the type \"" + e.getKey() + "\" needs how its values begin: "
                        + "1 to 20 characters, written as the kind reads them.");
            }
            if (!seen.add(begins)) {
                throw new IllegalArgumentException(at + ": two types begin with \"" + begins + "\".");
            }
        }
    }

    /** A choice's choices: 1 to 50 names, each with up to 20 other words; no word twice, in any case. */
    private static void choices(JsonNode c, String at) {
        if (!c.isObject() || c.isEmpty() || c.size() > CHOICES_MOST) {
            throw new IllegalArgumentException(at + ": \"choices\" must name 1 to " + CHOICES_MOST + " choices, each "
                    + "with a list of the other words people use for it.");
        }
        Set<String> seen = new HashSet<>();
        for (Iterator<Map.Entry<String, JsonNode>> it = c.fields(); it.hasNext(); ) {
            Map.Entry<String, JsonNode> e = it.next();
            List<String> all = new ArrayList<>();
            all.add(e.getKey());
            JsonNode words = e.getValue();
            if (!words.isArray() || words.size() > CHOICE_WORDS_MOST) {
                throw new IllegalArgumentException(at + ": the choice \"" + e.getKey() + "\" needs a list of up to "
                        + CHOICE_WORDS_MOST + " other words (it may be empty).");
            }
            words.forEach(w -> all.add(w.isTextual() ? w.textValue() : ""));
            for (String w : all) {
                if (!ValueKind.CHOICE_WORD.matcher(w).matches()) {
                    throw new IllegalArgumentException(at + ": a choice and its words must be 1 to 40 letters, digits, "
                            + "spaces, dashes or apostrophes, starting and ending with a letter or digit (\"" + w
                            + "\" isn't).");
                }
                if (!seen.add(w.toLowerCase(java.util.Locale.ROOT))) {
                    throw new IllegalArgumentException(at + ": \"" + w + "\" is listed twice among its choices.");
                }
            }
        }
    }

    private static void onlyFields(JsonNode n, String at, Set<String> allowed) {
        for (Iterator<String> it = n.fieldNames(); it.hasNext(); ) {
            String f = it.next();
            if (!allowed.contains(f)) {
                throw new IllegalArgumentException(at + " has a field this version doesn't know: \"" + f + "\".");
            }
        }
    }

    private static void line(ObjectNode b, String field, String at, int max, boolean required) {
        JsonNode v = b.get(field);
        if (v == null) {
            if (required) {
                throw new IllegalArgumentException(at + " needs \"" + field + "\".");
            }
            return;
        }
        if (!v.isTextual() || v.textValue().isBlank() || v.textValue().length() > max
                || CONTROL.matcher(v.textValue()).find()) {
            throw new IllegalArgumentException(at + ": \"" + field + "\" must be 1 to " + max + " characters on one "
                    + "line.");
        }
    }

    private static void flag(ObjectNode b, String field, String at) {
        JsonNode v = b.get(field);
        if (v != null && !v.isBoolean()) {
            throw new IllegalArgumentException(at + ": \"" + field + "\" must be true or false.");
        }
    }

    private static void whole(ObjectNode b, String field, String at, int min, int max, boolean required) {
        JsonNode v = b.get(field);
        if (v == null) {
            if (required) {
                throw new IllegalArgumentException(at + " needs \"" + field + "\".");
            }
            return;
        }
        if (!v.isInt() || v.intValue() < min || v.intValue() > max) {
            throw new IllegalArgumentException(at + ": \"" + field + "\" must be a whole number from " + min + " to "
                    + max + ".");
        }
    }

    private static void words(ObjectNode b, String field, String at, boolean required) {
        JsonNode v = b.get(field);
        if (v == null) {
            if (required) {
                throw new IllegalArgumentException(at + " needs \"" + field + "\".");
            }
            return;
        }
        if (!v.isArray() || v.isEmpty() || v.size() > 100) {
            throw new IllegalArgumentException(at + ": \"" + field + "\" must be a list of 1 to 100 words.");
        }
        Set<String> seen = new HashSet<>();
        for (JsonNode w : v) {
            if (!w.isTextual() || w.textValue().isBlank() || w.textValue().length() > 40
                    || !w.textValue().equals(w.textValue().strip()) || CONTROL.matcher(w.textValue()).find()) {
                throw new IllegalArgumentException(at + ": each word in \"" + field + "\" must be 1 to 40 characters "
                        + "with no spaces around it.");
            }
            if (!seen.add(w.textValue().toLowerCase(java.util.Locale.ROOT))) {
                throw new IllegalArgumentException(at + ": \"" + field + "\" lists \"" + w.textValue() + "\" twice.");
            }
        }
    }
}
