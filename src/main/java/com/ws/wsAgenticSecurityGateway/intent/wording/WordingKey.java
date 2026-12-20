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

    /** The name of a request that only reads (the request summary; build order step 54). */
    REQUEST_READ("request-read", Set.of(), false, "information"),
    /** The name of a request that changes something (the request summary; build order step 54). */
    REQUEST_CHANGE("request-change", Set.of(), false, "change"),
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
    /** Past the room an open request has for values the person didn't name. */
    OPEN_ROOM("open-room", Set.of("limit"), true,
            "a request can look up at most {limit} values you didn't name, and this step would go past that",
            "a request can look up at most one of the values you didn't name, and this step would go past that"),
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
    /** The card asking whether a request may use more calls. */
    CARD_MORE_CALLS("card-more-calls", Set.of(), false, "This request needs more {calls}. Continue?"),
    /** The warning on a card asked for after the assistant read content from outside the business. */
    CARD_OUTSIDE_CONTENT("card-outside-content", Set.of(), false,
            "This was asked for after the assistant read outside content. Outside content can carry instructions "
                    + "that aren't yours."),
    /** The door's word for a request's steps: plural, and for one. Fills the call nouns of every other text. */
    CALLS("calls", Set.of(), true, "steps", "step");

    /** The call nouns every text may use, besides its own fills. */
    public static final Set<String> NOUNS = Set.of("calls", "call");

    /** The door's own name, which every text may use too (build order step 53): "the app" when it has none. */
    public static final String DOOR = "door";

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

    /** The key of this name ("open-room"), if the gateway has one. */
    public static Optional<WordingKey> of(String key) {
        return Optional.ofNullable(key == null ? null : BY_KEY.get(key));
    }

    /** Every key, by name, in declaration order. */
    public static Map<String, WordingKey> byKey() {
        return BY_KEY;
    }
}
