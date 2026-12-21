package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.ws.wsAgenticSecurityGateway.intent.model.TypedWords;

import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Which of the person's words they typed and which came in pasted (build order step 74; engine plan M11), as the app
 * they typed in marks them. Only typed words decide what the person asked: the request reader reads the message with
 * every pasted part blanked, so a line planted in a pasted email, ticket or page can't open look-ups, name a value, or
 * ask for a send. The assistant still reads the whole message, so pasted text informs it; a value only a paste carries
 * is typed by the person on the card that confirms it.
 *
 * <p>The app sends the marks beside the words: on MCP as the {@value #HEADER} header, on A2A as the message metadata
 * key {@value #METADATA_KEY}. They read {@code v1:} and then runs, each {@code t} (typed) or {@code p} (pasted)
 * followed by how many UTF-16 code units it covers (the way both the app and the gateway count a text's characters),
 * written without a leading zero. The runs alternate and cover the words exactly; at most {@value #MAX_RUNS} runs and
 * {@value #MAX_LENGTH} characters in all, well within the 16 KB limit on a request's headers. A character a run
 * boundary splits in two (the halves of one emoji) counts as pasted.
 *
 * <p>Words that carry no marks (another app, an older client) count as pasted throughout, and so do marks that can't be
 * read: nothing in them decides. Never throws; keeps the words only for as long as the object lives.
 */
public final class SegmentMarks {

    /** The MCP header carrying the marks. */
    public static final String HEADER = "X-WS-Utterance-Marks";
    /** The A2A message metadata key carrying the marks. */
    public static final String METADATA_KEY = "utteranceMarks";
    /** The most runs the marks may have. */
    public static final int MAX_RUNS = 256;
    /** The longest marks accepted, in characters. */
    public static final int MAX_LENGTH = 2048;
    /** What the marks start with: their format's version. */
    static final String FORMAT = "v1:";

    /** One run: its kind and length, without a leading zero (at most five digits: no message is that long). */
    private static final Pattern RUN = Pattern.compile("([tp])([1-9][0-9]{0,4})");

    private final TypedWords.Marks marks;
    private final String words;
    /** For each UTF-16 code unit of the words, whether it was typed. All false unless the marks were read. */
    private final boolean[] typed;

    private SegmentMarks(TypedWords.Marks marks, String words, boolean[] typed) {
        this.marks = marks;
        this.words = words;
        this.typed = typed;
    }

    /**
     * The marks the app sent for these words, read: {@code raw} is the header or metadata value as it arrived (null
     * when the app sent none). Words without marks, or with marks that don't read as above, count as pasted.
     */
    public static SegmentMarks read(Object raw, String words) {
        String w = words == null ? "" : words;
        boolean[] none = new boolean[w.length()];
        if (raw == null) {
            return new SegmentMarks(TypedWords.Marks.NOT_MARKED, w, none);
        }
        boolean[] typed = parse(raw, w.length());
        if (typed == null) {
            return new SegmentMarks(TypedWords.Marks.UNREADABLE, w, none);
        }
        // A character whose two halves were marked differently counts as pasted.
        for (int i = 0; i + 1 < w.length(); i++) {
            if (Character.isHighSurrogate(w.charAt(i)) && Character.isLowSurrogate(w.charAt(i + 1))
                    && typed[i] != typed[i + 1]) {
                typed[i] = false;
                typed[i + 1] = false;
            }
        }
        return new SegmentMarks(TypedWords.Marks.MARKED, w, typed);
    }

    /** Each code unit's mark (true: typed), or null when the marks don't read as the format says for this length. */
    private static boolean[] parse(Object raw, int length) {
        if (!(raw instanceof String s) || s.length() > MAX_LENGTH || !s.startsWith(FORMAT)) {
            return null;
        }
        boolean[] typed = new boolean[length];
        Matcher m = RUN.matcher(s);
        int at = FORMAT.length();
        int runs = 0;
        long covered = 0;
        char last = 0;
        while (at < s.length()) {
            m.region(at, s.length());
            if (!m.lookingAt()) {
                return null;
            }
            char kind = m.group(1).charAt(0);
            int count = Integer.parseInt(m.group(2));
            if (kind == last || ++runs > MAX_RUNS || covered + count > length) {
                return null;
            }
            if (kind == 't') {
                for (int i = (int) covered; i < covered + count; i++) {
                    typed[i] = true;
                }
            }
            covered += count;
            last = kind;
            at = m.end();
        }
        return runs > 0 && covered == length ? typed : null;
    }

    /** Whether the app marked what was typed, didn't, or sent marks that couldn't be read. */
    public TypedWords.Marks marks() {
        return marks;
    }

    /**
     * The words as the request reader reads them: every pasted character blanked to a space, except line breaks, which
     * stay so the typed parts around a paste keep their lines. The same length as the words, so a place found in it is
     * the same place in the words.
     */
    public String typedView() {
        char[] out = words.toCharArray();
        for (int i = 0; i < out.length; i++) {
            if (!typed[i] && out[i] != '\n' && out[i] != '\r') {
                out[i] = ' ';
            }
        }
        return new String(out);
    }

    /** Whether anything but spaces and line breaks was typed. */
    public boolean anyTyped() {
        for (int i = 0; i < typed.length; i++) {
            if (typed[i] && !Character.isWhitespace(words.charAt(i))) {
                return true;
            }
        }
        return false;
    }

    /** What of the message was typed, as counts of characters (an emoji is one) and pasted parts. */
    public TypedWords summary() {
        int typedCount = 0;
        int pastedCount = 0;
        int parts = 0;
        boolean inPaste = false;
        for (int i = 0; i < words.length(); ) {
            int n = Character.charCount(words.codePointAt(i));
            if (typed[i]) {
                typedCount++;
                inPaste = false;
            } else {
                pastedCount++;
                if (!inPaste) {
                    parts++;
                }
                inPaste = true;
            }
            i += n;
        }
        return new TypedWords(marks, typedCount, pastedCount, parts);
    }

    @Override
    public String toString() {
        return "SegmentMarks[" + marks + "]"; // never the words
    }
}
