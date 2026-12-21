package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.StreamReadFeature;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.json.JsonMapper;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * One request form (build order step 77): what the request reader is told and the output form its answer must fit,
 * with the time and the words it may take, and how its answer is read. A door's form is generated from its config
 * pack ({@link CaptureFormGenerator}); the hand-written form the gateway read every door with before (the legacy form)
 * is one too, kept until the generated forms have passed their gate.
 *
 * <p>Its version is its fingerprint: the same instructions, output form and budget always give the same version, and
 * any change gives another. Every request read with it records the version, and the fingerprint of the form a request
 * is read with is sealed into the request.
 *
 * <p>Its answer is read strictly: one object with exactly the form's fields, no field twice, each of the type the form
 * says; anything else doesn't fit. Each of the form's fields fills one part of the reading ({@link CaptureOutput}), by
 * the names the form gives them.
 */
public final class CaptureForm {

    /** Where a form came from. */
    public enum Source {
        /** Generated from a door's config pack. */
        GENERATED,
        /** The hand-written form every door was read with before build order step 77. */
        LEGACY
    }

    /** The parts of a reading a form's fields fill (the keys of {@link #fieldOf}). */
    public static final String MODE = "mode";
    public static final String TARGETS = "targets";
    public static final String UNNAMED = "unnamed";
    public static final String DIRECTION = "direction";
    public static final String QUANTITY = "quantity";
    public static final String SEND = "send";
    public static final String RECIPIENT = "recipient";
    /** Every part, in the order a reading lists them. */
    public static final List<String> PARTS = List.of(MODE, TARGETS, UNNAMED, DIRECTION, QUANTITY, SEND, RECIPIENT);

    /** The longest value the reader may write for what a request is about, as the gateway's checks bound it. */
    public static final int VALUE_MOST = 16;
    /** The longest words that name such a value. */
    public static final int QUOTE_MOST = 64;
    /** The longest word for the way a change goes. */
    public static final int PICK_QUOTE_MOST = 32;
    /** The longest quantity, as written. */
    public static final int COUNT_QUOTE_MOST = 24;
    /** The longest recipient, as written (the longest email address). */
    public static final int RECIPIENT_QUOTE_MOST = 254;

    /**
     * One field of the form, for an admin: its name in the form, what it holds, and the pack items it comes from.
     *
     * @param name  the field's name in the output form
     * @param holds what it holds, in plain words
     * @param from  the titles of the pack items it is built from
     */
    public record Field(String name, String holds, List<String> from) {
    }

    /**
     * A part a request form at the door reads that the reader isn't asked for, and why.
     *
     * @param part what the part is, in plain words
     * @param form the title of the request form that reads it
     * @param why  why the reader doesn't write it
     */
    public record NotAsked(String part, String form, String why) {
    }

    /**
     * An example request of the pack, as the form uses it.
     *
     * @param key   the example's key in the pack
     * @param title its title
     * @param words its words
     * @param why   why it was left out of the form; null when the form shows it to the reader
     */
    public record Example(String key, String title, String words, String why) {
    }

    /**
     * How long the reader may take on one message and how much it may write.
     *
     * @param timeout          the time allowed
     * @param tokens           the tokens allowed
     * @param secondsFromPack  whether the door's pack set the time (else the gateway's own applies)
     * @param tokensFromPack   whether the door's pack set the tokens
     * @param gatewayTimeout   the gateway's own time, which a pack may only lower
     * @param gatewayTokens    the gateway's own tokens
     */
    public record Budget(Duration timeout, int tokens, boolean secondsFromPack, boolean tokensFromPack,
                         Duration gatewayTimeout, int gatewayTokens) {
    }

    private static final ObjectMapper STRICT = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .build();

    private final Source source;
    private final String version;
    private final String prompt;
    private final String schemaJson;
    private final Budget budget;
    private final Map<String, String> fieldOf;
    private final Map<String, String> modeOf;
    private final List<String> problems;
    private final List<Field> fields;
    private final List<NotAsked> notAsked;
    private final List<Example> examples;

    CaptureForm(Source source, String version, String prompt, String schemaJson, Budget budget,
                Map<String, String> fieldOf, Map<String, String> modeOf, List<String> problems, List<Field> fields,
                List<NotAsked> notAsked, List<Example> examples) {
        this.source = source;
        this.version = version;
        this.prompt = prompt;
        this.schemaJson = schemaJson;
        this.budget = budget;
        this.fieldOf = Map.copyOf(fieldOf);
        this.modeOf = Map.copyOf(modeOf);
        this.problems = List.copyOf(problems);
        this.fields = List.copyOf(fields);
        this.notAsked = List.copyOf(notAsked);
        this.examples = List.copyOf(examples);
    }

    public Source source() {
        return source;
    }

    /** The form's version: its kind and its fingerprint ("form-v1/..."). */
    public String version() {
        return version;
    }

    /** What the reader is told. */
    public String prompt() {
        return prompt;
    }

    /** The output form its answer must fit (JSON Schema, in the part the reader's server enforces). */
    public String schemaJson() {
        return schemaJson;
    }

    public Budget budget() {
        return budget;
    }

    /** Why the form can't be used, in plain words; empty when it can. */
    public List<String> problems() {
        return problems;
    }

    public boolean usable() {
        return problems.isEmpty();
    }

    /** The form's fields, for an admin. */
    public List<Field> fields() {
        return fields;
    }

    /** The parts the door's request forms read that the reader isn't asked for. */
    public List<NotAsked> notAsked() {
        return notAsked;
    }

    /** The pack's example requests: those the form shows the reader, and those it left out with why. */
    public List<Example> examples() {
        return examples;
    }

    /** The name of the form's field for a part of a reading, or null when the form has none. */
    public String fieldOf(String part) {
        return fieldOf.get(part);
    }

    /** The form's word for a reading's mode, or null when it has none. */
    public String modeWord(String mode) {
        for (Map.Entry<String, String> e : modeOf.entrySet()) {
            if (e.getValue().equals(mode)) {
                return e.getKey();
            }
        }
        return null;
    }

    /**
     * The reader's answer, read into the parts of a reading by this form's names; null when it doesn't fit the form:
     * not one object, a field the form doesn't have or one it has missing, a field twice, or a field of another type.
     * A mode the form doesn't have reads as no mode, which the checks refuse.
     */
    public CaptureOutput read(String content) {
        JsonNode root;
        try (JsonParser p = STRICT.createParser(content == null ? "" : content)) {
            root = STRICT.readTree(p);
            if (p.nextToken() != null) {
                return null;
            }
        } catch (Exception e) {
            return null;
        }
        if (root == null || !root.isObject()) {
            return null;
        }
        Set<String> expected = new java.util.HashSet<>(fieldOf.values());
        for (Iterator<String> it = root.fieldNames(); it.hasNext(); ) {
            if (!expected.remove(it.next())) {
                return null;
            }
        }
        if (!expected.isEmpty()) {
            return null;
        }
        try {
            JsonNode mode = root.get(fieldOf.get(MODE));
            if (mode == null || !(mode.isTextual() || mode.isNull())) {
                return null;
            }
            String m = mode.isNull() ? null : modeOf.get(mode.textValue());
            List<CaptureOutput.Target> targets = fieldOf.containsKey(TARGETS)
                    ? targets(root.get(fieldOf.get(TARGETS))) : List.of();
            Boolean unnamed = fieldOf.containsKey(UNNAMED) ? yesNo(root.get(fieldOf.get(UNNAMED))) : Boolean.FALSE;
            CaptureOutput.Pick direction = null;
            if (fieldOf.containsKey(DIRECTION)) {
                JsonNode d = root.get(fieldOf.get(DIRECTION));
                if (!d.isNull()) {
                    only(d, Set.of("value", "quote"));
                    direction = new CaptureOutput.Pick(text(d.get("value")), text(d.get("quote")));
                }
            }
            CaptureOutput.Quote quantity = fieldOf.containsKey(QUANTITY) ? quote(root.get(fieldOf.get(QUANTITY)))
                    : null;
            Boolean send = yesNo(root.get(fieldOf.get(SEND)));
            CaptureOutput.Quote recipient = fieldOf.containsKey(RECIPIENT)
                    ? quote(root.get(fieldOf.get(RECIPIENT))) : null;
            return new CaptureOutput(m, targets, unnamed, direction, quantity, send, recipient);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static List<CaptureOutput.Target> targets(JsonNode n) {
        if (n.isNull()) {
            return null;
        }
        if (!n.isArray()) {
            throw new IllegalArgumentException();
        }
        List<CaptureOutput.Target> out = new ArrayList<>();
        for (JsonNode t : n) {
            only(t, Set.of("value", "quote"));
            out.add(new CaptureOutput.Target(text(t.get("value")), text(t.get("quote"))));
        }
        return out;
    }

    private static CaptureOutput.Quote quote(JsonNode n) {
        if (n.isNull()) {
            return null;
        }
        only(n, Set.of("quote"));
        return new CaptureOutput.Quote(text(n.get("quote")));
    }

    /** An object with exactly these fields. */
    private static void only(JsonNode n, Set<String> names) {
        if (n == null || !n.isObject() || n.size() != names.size()) {
            throw new IllegalArgumentException();
        }
        for (String name : names) {
            if (!n.has(name)) {
                throw new IllegalArgumentException();
            }
        }
    }

    private static String text(JsonNode n) {
        if (n.isNull()) {
            return null;
        }
        if (!n.isTextual()) {
            throw new IllegalArgumentException();
        }
        return n.textValue();
    }

    private static Boolean yesNo(JsonNode n) {
        if (n.isNull()) {
            return null;
        }
        if (!n.isBoolean()) {
            throw new IllegalArgumentException();
        }
        return n.booleanValue();
    }
}
