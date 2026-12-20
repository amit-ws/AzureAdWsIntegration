package com.ws.wsAgenticSecurityGateway.intent.wording;

import java.util.Collections;
import java.util.EnumMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The words one door uses (build order step 52): its config pack's wording in force, over the gateway's neutral
 * defaults. Every sentence people read about a step (its reason, the step list, holds and their cards, the
 * question about more calls) is worded through one of these, so a business's wording changes without code and a door
 * without the pack reads neutral sentences, never another business's.
 *
 * <p>Filling in is plain text replacement of {name} with the value the gateway gives; a pack text that uses a fill the
 * gateway didn't give (the validator refuses such texts, so only an old item could) falls back to the neutral
 * default, so people never read a brace. Never throws for any code or key.
 */
public final class Wording {

    /** The words of a door with no wording of its own in force. */
    public static final Wording NEUTRAL = new Wording(Map.of(), null, null);

    /** What {door} reads when the door's name isn't known (build order step 53). */
    public static final String NO_DOOR_NAME = "the app";

    private static final Pattern FILL = Pattern.compile("\\{([a-zA-Z-]+)}");

    /**
     * A pack's text for one key.
     *
     * @param text    the text, with {fills}
     * @param textOne the text when the count is one, or null
     */
    public record Text(String text, String textOne) {
    }

    private final Map<WordingKey, Text> texts;
    private final String pack;
    private final String door;

    private Wording(Map<WordingKey, Text> texts, String pack, String door) {
        this.texts = texts;
        this.pack = pack;
        this.door = door;
    }

    /**
     * A door's words.
     *
     * @param texts its pack's texts in force, by key (texts with no words are left out)
     * @param pack  the pack's name, or null
     */
    public static Wording of(Map<WordingKey, Text> texts, String pack) {
        if (texts == null || texts.isEmpty()) {
            return pack == null ? NEUTRAL : new Wording(Map.of(), pack, null);
        }
        Map<WordingKey, Text> copy = new EnumMap<>(WordingKey.class);
        texts.forEach((k, t) -> {
            if (k != null && t != null && t.text() != null && !t.text().isBlank()) {
                copy.put(k, new Text(t.text(), t.textOne() != null && !t.textOne().isBlank() ? t.textOne() : null));
            }
        });
        return new Wording(Collections.unmodifiableMap(copy), pack, null);
    }

    /**
     * These words, naming the door they belong to (build order step 53): its name fills {door}, so a sentence names
     * the app the person used instead of a fixed word. A blank name, or one longer than 80 characters, leaves the
     * neutral {@value #NO_DOOR_NAME}.
     *
     * @param name the door's display name
     */
    public Wording named(String name) {
        String n = name != null ? name.strip() : "";
        if (n.isEmpty() || n.length() > 80 || n.equals(door)) {
            return this;
        }
        return new Wording(texts, pack, n);
    }

    /** The door's name, or {@value #NO_DOOR_NAME} when it isn't known. */
    public String door() {
        return door != null ? door : NO_DOOR_NAME;
    }

    /** The pack these words come from, or null for the neutral defaults. */
    public String pack() {
        return pack;
    }

    /** Whether the door's pack words this key itself. */
    public boolean has(WordingKey key) {
        return texts.containsKey(key);
    }

    // ── Reasons ───────────────────────────────────────────────────────────────────────────────────────────

    /** A reason with no fills. */
    public Reason reason(ReasonCode code) {
        return reason(code, Map.of());
    }

    /** A reason, its fills filled in. */
    public Reason reason(ReasonCode code, Map<String, ?> fills) {
        return new Reason(code, say(code, fills, false));
    }

    /** A reason that counts something: its wording for one when {@code count} is one. */
    public Reason reason(ReasonCode code, long count, Map<String, ?> fills) {
        return new Reason(code, say(code, fills, count == 1));
    }

    private String say(ReasonCode code, Map<String, ?> fills, boolean one) {
        String neutral = one && code.textOne() != null ? code.textOne() : code.text();
        Text own = code.key() != null ? texts.get(code.key()) : null;
        if (own != null) {
            String worded = fill(one && own.textOne() != null ? own.textOne() : own.text(), fills);
            if (worded != null) {
                return worded;
            }
        }
        String said = fill(neutral, fills);
        return said != null ? said : neutral;
    }

    // ── Keyed texts (card titles, names, the words used inside reasons) ─────────────────────────────────────

    /** A keyed text with no fills. */
    public String text(WordingKey key) {
        return text(key, Map.of());
    }

    /** A keyed text, its fills filled in. */
    public String text(WordingKey key, Map<String, ?> fills) {
        Text own = texts.get(key);
        if (own != null) {
            String worded = fill(own.text(), fills);
            if (worded != null) {
                return worded;
            }
        }
        String said = fill(key.neutral(), fills);
        return said != null ? said : key.neutral();
    }

    /** A keyed text that counts something: its wording for one when {@code count} is one (build order step 54). */
    public String text(WordingKey key, long count, Map<String, ?> fills) {
        boolean one = count == 1 && key.one();
        Text own = texts.get(key);
        if (own != null) {
            String worded = fill(one && own.textOne() != null ? own.textOne() : own.text(), fills);
            if (worded != null) {
                return worded;
            }
        }
        String neutral = one && key.neutralOne() != null ? key.neutralOne() : key.neutral();
        String said = fill(neutral, fills);
        return said != null ? said : neutral;
    }

    /**
     * These words with one text worded otherwise (build order step 54): what a door would read if an edit were
     * approved, for its preview. A blank text leaves the words as they are.
     */
    public Wording with(WordingKey key, Text text) {
        if (key == null || text == null || text.text() == null || text.text().isBlank()) {
            return this;
        }
        Map<WordingKey, Text> copy = new EnumMap<>(WordingKey.class);
        copy.putAll(texts);
        copy.put(key, new Text(text.text(), key.one() && text.textOne() != null && !text.textOne().isBlank()
                ? text.textOne() : null));
        return new Wording(Collections.unmodifiableMap(copy), pack, door);
    }

    /** The door's word for a request's steps ("steps" unless its pack says otherwise). */
    public String calls() {
        Text own = texts.get(WordingKey.CALLS);
        return own != null ? own.text() : WordingKey.CALLS.neutral();
    }

    /** The door's word for one of a request's steps ("step" unless its pack says otherwise). */
    public String call() {
        Text own = texts.get(WordingKey.CALLS);
        return own != null && own.textOne() != null ? own.textOne() : WordingKey.CALLS.neutralOne();
    }

    /**
     * Fills a text in, or null when it uses a fill nobody gave. The call nouns are filled from this door's words;
     * values are put in as they are (never read again as fills).
     */
    private String fill(String template, Map<String, ?> fills) {
        if (template == null) {
            return null;
        }
        Matcher m = FILL.matcher(template);
        StringBuilder out = new StringBuilder();
        while (m.find()) {
            String name = m.group(1);
            Object value = fills != null ? fills.get(name) : null;
            String put;
            if (value != null) {
                put = String.valueOf(value);
            } else if ("calls".equals(name)) {
                put = calls();
            } else if ("call".equals(name)) {
                put = call();
            } else if ("door".equals(name)) {
                put = door();
            } else {
                return null;
            }
            m.appendReplacement(out, Matcher.quoteReplacement(put));
        }
        m.appendTail(out);
        return out.toString();
    }
}
