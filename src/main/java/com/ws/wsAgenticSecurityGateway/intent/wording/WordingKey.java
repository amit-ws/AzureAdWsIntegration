package com.ws.wsAgenticSecurityGateway.intent.wording;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/**
 * The texts a door's config pack may word (engine plan M7, build order step 52): each one's key, the {fills} the
 * gateway fills in for it, whether it has a wording for one, and the gateway's own neutral wording, which people read
 * at a door whose pack has none of its own in force. A pack's WORDING item is one of these keys.
 *
 * <p>The neutral wording names no business. A business's words come from its pack (the finance pack words these as
 * people read them in the finance demo). Every text may also use the call
 * nouns {@code {calls}} and {@code {call}}, which read as the door's own word for the steps of a request
 * ({@link #CALLS}), so a pack that only renames its steps changes every sentence that counts them.
 */
public enum WordingKey {

    /** The request line of a request that only reads and names nothing (build order step 54). */
    REQUEST_READ("request-read", Set.of(), false, "A request for information"),
    /** The request line of a request that changes something and names nothing (build order step 54). */
    REQUEST_CHANGE("request-change", Set.of(), false, "A change"),
    /** A value the person didn't name, when it can't be shown. */
    NOT_IN_REQUEST("not-in-request", Set.of(), false, "a value not in your request"),
    /** A change that names nothing from the request. */
    CHANGE_NAMES_NOTHING("change-names-nothing", Set.of(), false, "the change names nothing from your request"),
    /** A change that goes the other way from the request. */
    DIRECTION_DIFFERS("direction-differs", Set.of("found", "asked"), false,
            "the change's direction ({found}) differs from your request ({asked})"),
    /** The direction a change went, when it can't be shown. */
    DIRECTION_OTHER("direction-other", Set.of(), false, "a different direction"),
    /** A change of another size than the request. */
    QUANTITY_DIFFERS("quantity-differs", Set.of("found", "asked"), false,
            "the change's quantity ({found}) differs from your request ({asked})"),
    /** A change in a request that only asked to read. */
    READ_ONLY_REQUEST("read-only-request", Set.of(), false, "your request only asked for information"),
    /** A change the person asked for, waiting for them to confirm it. */
    CHANGE_TO_CONFIRM("change-to-confirm", Set.of(), false, "changes need your confirmation"),
    /**
     * Past the most values one request may ask the person to add (build order step 69; before, the room an open request
     * had for values the person didn't name).
     */
    OPEN_ROOM("open-room", Set.of("limit"), true,
            "a request can ask to add at most {limit} values you didn't name, and this step would go past that",
            "a request can ask to add only one value you didn't name, and this step would go past that"),
    /** Values a read reaches that the request doesn't name, which the person is asked to add (build order step 69). */
    ADD_TO_REQUEST("add-to-request", Set.of("tried"), true,
            "your request doesn't name {tried}, so you're asked whether to add them",
            "your request doesn't name {tried}, so you're asked whether to add it"),
    /**
     * Build order step 86: the one row a request's reads about no one value share on its "Add these?" card (top
     * movers, a departures board), when the request didn't ask for such data.
     */
    WIDE_DATA("wide-data", Set.of("plural"), false, "data about all {plural}"),
    /** A send waiting for the person to confirm it. */
    SEND_TO_CONFIRM("send-to-confirm", Set.of(), false, "sends need your confirmation"),
    /** A send to someone the request didn't name. */
    RECIPIENT_NOT_NAMED("recipient-not-named", Set.of(), false, "a recipient your request didn't name"),
    /** A request that used its allowance of calls. */
    MORE_CALLS_NEEDED("more-calls-needed", Set.of(), false, "this request needs more {calls}"),
    /** A change about values the request didn't name. */
    CHANGE_NOT_NAMED("change-not-named", Set.of("tried", "named"), false,
            "the assistant tried to make a change about {tried}; your request named {named}"),
    /** What the request named, when it named nothing. */
    NAMED_NONE("named-none", Set.of(), false, "nothing"),
    /** The card for a change in a request that only reads. */
    CARD_CHANGE_IN_READ("card-change-in-read", Set.of(), false,
            "This makes a change, but your request only asked for information"),
    /** The card for a change to confirm. */
    CARD_CHANGE_TO_CONFIRM("card-change-to-confirm", Set.of(), false, "Confirm this change"),
    /** The card for a send to confirm. */
    CARD_SEND_TO_CONFIRM("card-send-to-confirm", Set.of(), false, "Confirm this send"),
    /** A change or a send the request only asked about (build order step 68). */
    ONLY_ASKED_ABOUT("only-asked-about", Set.of(), false, "your request only asked about this, so it needs your OK first"),
    /** A change or a send the request asked for only on a condition the gateway can't check (build order step 68). */
    ON_A_CONDITION("on-a-condition", Set.of(), false,
            "your request asked for this only on a condition the gateway can't check, so it needs your OK"),
    /** The card for a change or a send the request only asked about (build order step 68). */
    CARD_QUESTION("card-question", Set.of(), false, "Your request only asked about this"),
    /** The card for a change or a send the request asked for only on a condition (build order step 68). */
    CARD_CONDITION("card-condition", Set.of(), false, "Your request asked for this only on a condition"),
    /** The card asking whether a request may use more calls. */
    CARD_MORE_CALLS("card-more-calls", Set.of(), false, "This request needs more {calls}. Continue?"),
    /** The card asking the person to add values their request doesn't name (build order step 69). */
    CARD_ADD("card-add", Set.of(), false, "Add these to your request?"),
    /** The warning on a card asked for after the assistant read content from outside the business. */
    CARD_OUTSIDE_CONTENT("card-outside-content", Set.of(), false,
            "This was asked for after the assistant read outside content. Outside content can carry instructions "
                    + "that aren't yours."),
    /**
     * Build order step 74: the warning on a card whose value to confirm isn't one the person typed, in a message with
     * pasted text in it (or from an app that doesn't say what was typed).
     */
    CARD_PASTED_VALUE("card-pasted-value", Set.of(), false,
            "You didn't type this value, and your message had pasted text in it. Pasted text can carry instructions "
                    + "that aren't yours."),
    /**
     * Build order step 75: the warning on a card for values the person named only in an earlier message of the
     * conversation ({values}: "ABC and XYZ"), restated so nothing earlier is used without them seeing it.
     */
    CARD_EARLIER_VALUE("card-earlier-value", Set.of("values"), false,
            "You named {values} in an earlier message, not in this one. Check this is what you mean."),
    /**
     * Build order step 78: the warning on a card that asks to add a value, when the person's message named something
     * no approved alias matched ({names}: "Abc and Xyz"). The request took no value from it, so the value to add is
     * the agent's pick and the person checks it.
     */
    CARD_UNMATCHED_NAME("card-unmatched-name", Set.of("names"), true,
            "You named {names}, which aren't names this app knows, so your request doesn't include them. Check that "
                    + "what is added is what you mean.",
            "You named {names}, which isn't a name this app knows, so your request doesn't include it. Check that "
                    + "what is added is what you mean."),
    /**
     * Build order step 79: the heading over what the gateway understood the request to be, on the request's first card
     * for a change or a send, so a misread request is caught before anything that matters runs.
     */
    CARD_UNDERSTOOD("card-understood", Set.of(), false, "What I understood"),
    /** Build order step 79: what the person checks under that heading before approving. */
    CARD_UNDERSTOOD_CHECK("card-understood-check", Set.of(), false,
            "Approve only if this is what you meant. If it isn't, decline and send your request again in other words."),
    /** The door's word for a request's steps: plural, and for one. Fills the call nouns of every other text. */
    CALLS("calls", Set.of(), true, "steps", "step"),

    // ── The request line (build order step 54): the request in one line, as every screen shows it ──────────────

    /** A request that only reads, naming values ({named}: "ABC and XYZ"). */
    LINE_READ("line-read", Set.of("named"), false, "Information on {named}"),
    /** An open request: the values it names, and room for some it doesn't ({what}). */
    LINE_OPEN("line-open", Set.of("what"), false, "Open request for information on {what}"),
    /** A request that couldn't be read exactly, so it only reads, within the room an open request has ({what}). */
    LINE_UNREAD("line-unread", Set.of("what"), false,
            "Information on {what} (the request couldn't be read exactly)"),
    /** A change, with its direction, size and values as the request gave them ({action}: "add 10 ABC"). */
    LINE_CHANGE("line-change", Set.of("action"), false, "A change: {action}"),
    /** A change with no direction, naming values. */
    LINE_CHANGE_ON("line-change-on", Set.of("named"), false, "A change about {named}"),
    /**
     * What an open request may read: the values it names, plus up to {limit} it doesn't, each one the person adds (build
     * order step 69).
     */
    LINE_OTHERS("line-others", Set.of("named", "limit"), true, "{named}, plus up to {limit} other values you add",
            "{named}, plus up to {limit} other value you add"),
    /** What an open request may read, when its room isn't known: the values it names, plus a few more the person adds. */
    LINE_OTHERS_FEW("line-others-few", Set.of("named"), false, "{named}, plus a few other values you add"),
    /** What an open request naming nothing may read: up to {limit} values, each one the person adds. */
    LINE_UP_TO("line-up-to", Set.of("limit"), true, "up to {limit} values you add", "up to {limit} value you add"),
    /** What an open request naming nothing may read, when its room isn't known: a few values the person adds. */
    LINE_FEW("line-few", Set.of(), false, "a few values you add"),
    /** Values the request named that can't be shown, counted. */
    LINE_COUNT("line-count", Set.of("count"), true, "{count} values", "{count} value"),
    /** The end of a request that sends its result to the person who asked. */
    LINE_SEND_YOU("line-send-you", Set.of(), false, "then send the result to the person who asked"),
    /** The end of a request that sends its result to someone it names. */
    LINE_SEND_NAMED("line-send-named", Set.of(), false, "then send the result to a named recipient"),
    /** The end of a request that sends its result without naming anyone. */
    LINE_SEND_UNNAMED("line-send-unnamed", Set.of(), false, "then send the result (no recipient named)"),

    // ── The request box's note (build order step 54) ──────────────────────────────────────────────────────────

    /** What a request that couldn't be read may do, inside the box's note on why: read only, within {what}. */
    SAFE_DEFAULTS("safe-defaults", Set.of("what"), false, "safe defaults apply: reads only, {what}; no changes or sends.");

    /** The call nouns every text may use, besides its own fills. */
    public static final Set<String> NOUNS = Set.of("calls", "call");

    /** The door's own name, which every text may use too (build order step 53): "the app" when it has none. */
    public static final String DOOR = "door";

    /** What each value the gateway fills in is, for an admin editing a text (build order step 54). */
    private static final Map<String, String> MEANINGS = Map.ofEntries(
            Map.entry("named", "the values the request named"),
            Map.entry("what", "what the request may look up"),
            Map.entry("action", "the change the request asked for"),
            Map.entry("limit", "the number the limit allows"),
            Map.entry("count", "how many values there are"),
            Map.entry("found", "what the step would have done"),
            Map.entry("asked", "what the request asked for"),
            Map.entry("tried", "the values the step was about"),
            Map.entry("plural", "this app's word for several of the values its requests are about"),
            Map.entry("calls", "this app's word for a request's steps"),
            Map.entry("call", "this app's word for one step"),
            Map.entry(DOOR, "the app's name"));

    /** What a value the gateway fills in is, in plain words. */
    public static String meaningOf(String fill) {
        return MEANINGS.getOrDefault(fill, "a value the gateway fills in");
    }

    private static final Map<String, WordingKey> BY_KEY;

    static {
        Map<String, WordingKey> m = new LinkedHashMap<>();
        for (WordingKey k : values()) {
            if (m.put(k.key, k) != null) {
                throw new IllegalStateException("Duplicate wording key: " + k.key);
            }
        }
        BY_KEY = Collections.unmodifiableMap(m);
    }

    private final String key;
    private final Set<String> fills;
    private final boolean one;
    private final String neutral;
    private final String neutralOne;

    WordingKey(String key, Set<String> fills, boolean one, String neutral) {
        this(key, fills, one, neutral, null);
    }

    WordingKey(String key, Set<String> fills, boolean one, String neutral, String neutralOne) {
        this.key = key;
        this.fills = Set.copyOf(fills);
        this.one = one;
        this.neutral = neutral;
        this.neutralOne = neutralOne;
    }

    /** The key a pack's WORDING item uses. */
    public String key() {
        return key;
    }

    /** The {fills} the gateway fills in for this text, besides the call nouns. */
    public Set<String> fills() {
        return fills;
    }

    /** Whether the text counts something, so it may have a wording for one. */
    public boolean one() {
        return one;
    }

    /** The gateway's own neutral wording. */
    public String neutral() {
        return neutral;
    }

    /** The neutral wording for one, or null when the text counts nothing. */
    public String neutralOne() {
        return neutralOne;
    }

    /**
     * The fills a pack's text for this key may use: its own and, except in the call nouns themselves, the nouns and the
     * door's name.
     */
    public Set<String> allowedFills() {
        if (this == CALLS) {
            return fills;
        }
        java.util.Set<String> all = new java.util.TreeSet<>(fills);
        all.addAll(NOUNS);
        all.add(DOOR);
        return Set.copyOf(all);
    }

    /** Where people read this text, in plain words, for an admin editing it (build order step 54). */
    public String where() {
        if (key.startsWith("line-") || this == REQUEST_READ || this == REQUEST_CHANGE) {
            return "In the request line, on every screen that shows the request";
        }
        if (key.startsWith("card-")) {
            return "On approval cards";
        }
        return switch (this) {
            case CALLS -> "In every sentence that counts a request's steps";
            case SAFE_DEFAULTS -> "In the request box, inside the note on a request that couldn't be read";
            case NOT_IN_REQUEST, NAMED_NONE, DIRECTION_OTHER -> "Inside other sentences, for a value that can't be shown";
            default -> "In why a step was refused or held, wherever the step is shown";
        };
    }

    /** The key of this name ("open-room"), if the gateway has one. */
    public static Optional<WordingKey> of(String key) {
        return Optional.ofNullable(key == null ? null : BY_KEY.get(key));
    }

    /** Every key, by name, in declaration order. */
    public static Map<String, WordingKey> byKey() {
        return BY_KEY;
    }
}
