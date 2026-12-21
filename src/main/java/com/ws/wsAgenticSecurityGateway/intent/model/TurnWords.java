package com.ws.wsAgenticSecurityGateway.intent.model;

import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * The person's words and the console's turn id as they arrived on one call (intent-authZ MVP, piece 5), already
 * checked: exact text (never trimmed or normalised, so its fingerprint matches on every call of the turn), valid
 * text, at most {@value #MAX_WORDS_BYTES} bytes, and a plain turn id.
 *
 * <p>On MCP they arrive as two headers: {@code X-WS-User-Utterance} (the words, base64url of their UTF-8 bytes,
 * because header values can't carry new lines or non-Latin text) and {@code X-WS-Turn-Id}. On A2A they arrive as
 * {@code userUtterance} and {@code turnId} on the message metadata. Whether the words are <em>accepted</em> is
 * decided later, by who sent them (the front door); this only reads them.
 *
 * <p>Never throws. {@link #toString()} never shows the words, so a stray log line can't leak them.
 *
 * @param status what was found
 * @param turnId the turn id, when {@link Status#PRESENT}
 * @param words  the exact words, when {@link Status#PRESENT}
 */
public record TurnWords(Status status, String turnId, String words) {

    /** What was found on the call. */
    public enum Status {
        /** No words and no turn id: an ordinary call. */
        ABSENT,
        /** Words and a turn id, both valid. */
        PRESENT,
        /** Only one of the two. */
        INCOMPLETE,
        /** The words aren't valid text (bad base64url, bad UTF-8, broken characters, or not a string). */
        BAD_ENCODING,
        /** Longer than {@value #MAX_WORDS_BYTES} bytes. */
        TOO_LONG,
        /** The words are empty or only spaces. */
        BLANK,
        /** The turn id isn't 1 to {@value #MAX_TURN_ID_LENGTH} plain visible characters. */
        BAD_TURN_ID,
        /** The words came somewhere they must never come (for example inside the skill arguments). */
        WRONG_CARRIER
    }

    /** The largest message accepted, in UTF-8 bytes (the task store holds no more). */
    public static final int MAX_WORDS_BYTES = 4096;

    /** The longest turn id accepted. */
    public static final int MAX_TURN_ID_LENGTH = 64;

    /** Base64 of the largest message, with padding, plus a little slack; anything longer isn't decoded at all. */
    private static final int MAX_HEADER_CHARS = 4 * ((MAX_WORDS_BYTES + 2) / 3) + 4;

    private static final TurnWords ABSENT_WORDS = new TurnWords(Status.ABSENT, null, null);

    /** No words on the call. */
    public static TurnWords absent() {
        return ABSENT_WORDS;
    }

    /** Words found where they must never be. */
    public static TurnWords wrongCarrier() {
        return new TurnWords(Status.WRONG_CARRIER, null, null);
    }

    /**
     * Reads the two MCP headers (either may be null). Only the words count: a turn id alone is not the person's
     * words ({@code ABSENT}); words without a turn id are {@code INCOMPLETE}.
     */
    public static TurnWords fromHeaders(String wordsBase64Url, String turnId) {
        boolean hasWords = wordsBase64Url != null && !wordsBase64Url.isBlank();
        boolean hasTurn = turnId != null && !turnId.isBlank();
        if (!hasWords) {
            return ABSENT_WORDS;
        }
        if (!hasTurn) {
            return of(Status.INCOMPLETE);
        }
        if (!validTurnId(turnId)) {
            return of(Status.BAD_TURN_ID);
        }
        String encoded = wordsBase64Url.trim();
        if (encoded.length() > MAX_HEADER_CHARS) {
            return of(Status.TOO_LONG);
        }
        byte[] bytes;
        try {
            bytes = Base64.getUrlDecoder().decode(encoded);
        } catch (IllegalArgumentException e) {
            return of(Status.BAD_ENCODING);
        }
        if (bytes.length > MAX_WORDS_BYTES) {
            return of(Status.TOO_LONG);
        }
        String words;
        try {
            words = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
        } catch (CharacterCodingException e) {
            return of(Status.BAD_ENCODING);
        }
        if (words.isBlank()) {
            return of(Status.BLANK);
        }
        return new TurnWords(Status.PRESENT, turnId, words);
    }

    /**
     * Reads the two A2A metadata values (either may be null). Only strings are accepted. Only the words count: a turn
     * id alone is not the person's words ({@code ABSENT}); words without a turn id are {@code INCOMPLETE}.
     */
    public static TurnWords fromValues(Object words, Object turnId) {
        if (words == null) {
            return ABSENT_WORDS;
        }
        if (turnId == null) {
            return of(Status.INCOMPLETE);
        }
        if (!(turnId instanceof String t) || !validTurnId(t)) {
            return of(Status.BAD_TURN_ID);
        }
        if (!(words instanceof String w) || !wellFormed(w)) {
            return of(Status.BAD_ENCODING);
        }
        if (w.getBytes(StandardCharsets.UTF_8).length > MAX_WORDS_BYTES) {
            return of(Status.TOO_LONG);
        }
        if (w.isBlank()) {
            return of(Status.BLANK);
        }
        return new TurnWords(Status.PRESENT, t, w);
    }

    /** The most characters of base64 the MCP header of words over the size the gateway reads is decoded from. */
    private static final int MAX_LONG_HEADER_CHARS = 16 * 1024;

    /**
     * Build order step 75: the person's words from the MCP header when they are valid text over the size the gateway
     * reads, for the front door to cut to the parts the person typed. Null for anything else: no words, words within
     * the size, bad text, or more than a request's headers can carry.
     */
    public static String longHeaderWords(String wordsBase64Url) {
        if (wordsBase64Url == null || wordsBase64Url.isBlank()) {
            return null;
        }
        String encoded = wordsBase64Url.trim();
        if (encoded.length() > MAX_LONG_HEADER_CHARS) {
            return null;
        }
        try {
            byte[] bytes = Base64.getUrlDecoder().decode(encoded);
            if (bytes.length <= MAX_WORDS_BYTES) {
                return null;
            }
            return StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
        } catch (IllegalArgumentException | CharacterCodingException e) {
            return null;
        }
    }

    /**
     * Build order step 75: the person's words from A2A metadata when they are valid text over the size the gateway
     * reads, for the front door to cut to the parts the person typed; null for anything else, and for words longer
     * than the most a cut message may say it was.
     */
    public static String longValueWords(Object words) {
        if (!(words instanceof String w) || w.length() > TypedWords.MOST_CUT_FROM || !wellFormed(w)
                || w.getBytes(StandardCharsets.UTF_8).length <= MAX_WORDS_BYTES) {
            return null;
        }
        return w;
    }

    /** True when valid words and a turn id were found. */
    public boolean present() {
        return status == Status.PRESENT;
    }

    @Override
    public String toString() {
        return "TurnWords[" + status + (turnId != null ? ", turn=" + turnId : "") + "]";
    }

    private static TurnWords of(Status status) {
        return new TurnWords(status, null, null);
    }

    /** Whether a turn id has the console's shape: present, short, and only visible ASCII (no spaces). */
    public static boolean validTurnId(String t) {
        if (t == null || t.isEmpty() || t.length() > MAX_TURN_ID_LENGTH) {
            return false;
        }
        for (int i = 0; i < t.length(); i++) {
            char c = t.charAt(i);
            if (c < '!' || c > '~') {
                return false;
            }
        }
        return true;
    }

    /**
     * Build order step 72: whether a conversation id has the shape a door sends: an opaque id of 1 to 64 letters,
     * digits and . _ : -, starting with a letter or digit, so it can be shown and searched for as it is.
     */
    public static boolean validConversationId(String c) {
        return c != null && CONVERSATION_ID.matcher(c).matches();
    }

    /** An opaque id the app gives a chat: a letter or digit, then letters, digits and . _ : -, at most 64 in all. */
    private static final java.util.regex.Pattern CONVERSATION_ID =
            java.util.regex.Pattern.compile("[A-Za-z0-9][A-Za-z0-9._:-]{0,63}");

    /**
     * Build order step 72: when the door received the person's message, as the door sends it (epoch milliseconds, 1 to
     * 15 digits, after 1970), or null for anything else.
     */
    public static Long messageAt(Object value) {
        // Whole numbers only, read as written: a fraction or a number too big for the length check is refused, never
        // rounded or wrapped into another time.
        String v = value instanceof String s ? s.trim()
                : value instanceof Integer || value instanceof Long || value instanceof java.math.BigInteger
                ? value.toString() : null;
        if (v == null || v.isEmpty() || v.length() > 15) {
            return null;
        }
        for (int i = 0; i < v.length(); i++) {
            if (v.charAt(i) < '0' || v.charAt(i) > '9') {
                return null;
            }
        }
        long at = Long.parseLong(v);
        return at > 0 ? at : null;
    }

    /** True when the text has no broken surrogate pairs (it encodes to UTF-8 exactly). */
    private static boolean wellFormed(String s) {
        try {
            StandardCharsets.UTF_8.newEncoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .encode(CharBuffer.wrap(s));
            return true;
        } catch (CharacterCodingException e) {
            return false;
        }
    }
}
