package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.ws.wsAgenticSecurityGateway.intent.model.TurnWords;
import com.ws.wsAgenticSecurityGateway.intent.model.TypedWords;

import java.nio.charset.StandardCharsets;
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
 *
 * <p>Build order step 75: a message over the size the gateway reads ({@value TurnWords#MAX_WORDS_BYTES} bytes) is cut to
 * the parts the person typed, so it still makes a request: each pasted part becomes one mark in its place
 * ({@value #CUT_MARK}, followed by a line break when the part had one, so the typed lines around it stay apart), and the
 * marks then start {@code v1:c} and how many characters the message had, before the runs, which cover the cut words.
 * The person's app cuts a message it can't send whole ({@link #read} reads its marks); the gateway cuts one that reaches
 * it whole ({@link #cut}). Marks {@code v1:c} and a length with no runs say a cut message's app didn't mark it, so it
 * counts as pasted throughout, as words without marks do. A message that is one of its app's suggestions from the door's
 * config pack, word for word, counts as typed ({@link #suggestion}): an administrator approved its words.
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
    /** What stands for each pasted part of a cut message (build order step 75). */
    public static final String CUT_MARK = "\u2026";

    /** One run: its kind and length, without a leading zero (at most five digits: no message is that long). */
    private static final Pattern RUN = Pattern.compile("([tp])([1-9][0-9]{0,4})");
    /** How long a cut message was, right after the format (build order step 75), without a leading zero. */
    private static final Pattern CUT = Pattern.compile("c([1-9][0-9]{0,6})");

    private final TypedWords.Marks marks;
    private final String words;
    /** For each UTF-16 code unit of the words, whether it was typed. All false unless the marks were read. */
    private final boolean[] typed;
    /** How long the message was when it was cut to its typed parts (build order step 75); 0 when it wasn't. */
    private final int cutFrom;
    /** The key of the app's suggestion the message is (build order step 75); null when it isn't one. */
    private final String suggestion;

    private SegmentMarks(TypedWords.Marks marks, String words, boolean[] typed, int cutFrom, String suggestion) {
        this.marks = marks;
        this.words = words;
        this.typed = typed;
        this.cutFrom = cutFrom;
        this.suggestion = suggestion;
    }

    /**
     * A message cut to its typed parts (build order step 75): the words the gateway reads and the marks that go with
     * them.
     *
     * @param words the typed parts, each pasted part one {@value #CUT_MARK} in its place
     * @param marks the marks of the cut words, starting {@code v1:c} and how long the message was
     */
    public record Cut(String words, String marks) {
        @Override
        public String toString() {
            return "SegmentMarks.Cut"; // never the words
        }
    }

    /**
     * The marks the app sent for these words, read: {@code raw} is the header or metadata value as it arrived (null
     * when the app sent none). Words without marks, or with marks that don't read as above, count as pasted.
     */
    public static SegmentMarks read(Object raw, String words) {
        String w = words == null ? "" : words;
        boolean[] none = new boolean[w.length()];
        if (raw == null) {
            return new SegmentMarks(TypedWords.Marks.NOT_MARKED, w, none, 0, null);
        }
        int cutFrom = cutFrom(raw, w.length());
        if (cutFrom > 0 && raw instanceof String s && s.length() == FORMAT.length() + 1 + digits(cutFrom)) {
            // A cut message whose app didn't mark what was typed: as words without marks.
            return new SegmentMarks(TypedWords.Marks.NOT_MARKED, w, none, cutFrom, null);
        }
        boolean[] typed = cutFrom < 0 ? null : parse(raw, w.length(), cutFrom);
        if (typed == null) {
            return new SegmentMarks(TypedWords.Marks.UNREADABLE, w, none, Math.max(0, cutFrom), null);
        }
        // A character whose two halves were marked differently counts as pasted.
        for (int i = 0; i + 1 < w.length(); i++) {
            if (Character.isHighSurrogate(w.charAt(i)) && Character.isLowSurrogate(w.charAt(i + 1))
                    && typed[i] != typed[i + 1]) {
                typed[i] = false;
                typed[i + 1] = false;
            }
        }
        return new SegmentMarks(TypedWords.Marks.MARKED, w, typed, cutFrom, null);
    }

    /**
     * Build order step 75: the person's message as one of their app's suggestions from the door's config pack, word for
     * word (the caller has checked that it is): it counts as typed throughout, whatever marks came with it.
     */
    public static SegmentMarks suggestion(String words, String key) {
        String w = words == null ? "" : words;
        boolean[] all = new boolean[w.length()];
        java.util.Arrays.fill(all, true);
        return new SegmentMarks(TypedWords.Marks.MARKED, w, all, 0, key);
    }

    /**
     * Build order step 75: a message over the size the gateway reads, cut to the parts the person typed, as the marks
     * that came with it say: each pasted part is one {@value #CUT_MARK} in its place (and a line break after it when the
     * part had one). A message whose app didn't mark it, or whose marks can't be read, counts as pasted throughout, so
     * its cut words are one {@value #CUT_MARK}, and its marks say so. Null when even the typed parts are over the size
     * the gateway reads (the gateway then makes no request, as for any message too long to read), the message is
     * longer than the most a cut message may say it was, or it was cut already.
     */
    public static Cut cut(String words, Object raw) {
        if (words == null || words.isEmpty() || words.length() > TypedWords.MOST_CUT_FROM) {
            return null;
        }
        SegmentMarks m = read(raw, words);
        if (m.cutFrom != 0) {
            return null;
        }
        String from = FORMAT + "c" + words.length();
        if (m.marks != TypedWords.Marks.MARKED) {
            return new Cut(CUT_MARK, m.marks == TypedWords.Marks.NOT_MARKED ? from : from + "?");
        }
        StringBuilder out = new StringBuilder();
        StringBuilder runs = new StringBuilder(from);
        int count = 0;
        for (int i = 0; i < words.length(); ) {
            int j = i;
            while (j < words.length() && m.typed[j] == m.typed[i]) {
                j++;
            }
            String part;
            if (m.typed[i]) {
                part = words.substring(i, j);
            } else {
                boolean lineBreak = false;
                for (int k = i; k < j && !lineBreak; k++) {
                    lineBreak = words.charAt(k) == '\n' || words.charAt(k) == '\r';
                }
                // A pasted line break on its own stays one line break: never longer than what it stands for.
                part = lineBreak ? (j - i == 1 ? "\n" : CUT_MARK + "\n") : CUT_MARK;
            }
            out.append(part);
            runs.append(m.typed[i] ? 't' : 'p').append(part.length());
            count++;
            i = j;
        }
        String cut = out.toString();
        // The cut words are shorter than the message, so the length the marks give is always more than theirs.
        if (count > MAX_RUNS || runs.length() > MAX_LENGTH || cut.length() >= words.length()
                || cut.getBytes(StandardCharsets.UTF_8).length > TurnWords.MAX_WORDS_BYTES) {
            return null;
        }
        return new Cut(cut, runs.toString());
    }

    /**
     * How long a cut message was, from its marks (build order step 75): 0 when the marks say nothing of it; -1 when they
     * say it in a way that can't be read (not longer than the words, or longer than the most), which makes them
     * unreadable.
     */
    private static int cutFrom(Object raw, int length) {
        if (!(raw instanceof String s) || s.length() > MAX_LENGTH || !s.startsWith(FORMAT)) {
            return 0;
        }
        Matcher c = CUT.matcher(s);
        c.region(FORMAT.length(), s.length());
        if (!c.lookingAt()) {
            return 0;
        }
        long n = Long.parseLong(c.group(1));
        return n > length && n <= TypedWords.MOST_CUT_FROM ? (int) n : -1;
    }

    private static int digits(int n) {
        return Integer.toString(n).length();
    }

    /**
     * Each code unit's mark (true: typed), or null when the marks don't read as the format says for this length. The
     * runs start after how long a cut message was, when the marks say it ({@code cutFrom} above 0).
     */
    private static boolean[] parse(Object raw, int length, int cutFrom) {
        if (!(raw instanceof String s) || s.length() > MAX_LENGTH || !s.startsWith(FORMAT)) {
            return null;
        }
        boolean[] typed = new boolean[length];
        Matcher m = RUN.matcher(s);
        int at = FORMAT.length() + (cutFrom > 0 ? 1 + digits(cutFrom) : 0);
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
        return new TypedWords(marks, typedCount, pastedCount, parts, cutFrom, suggestion);
    }

    @Override
    public String toString() {
        return "SegmentMarks[" + marks + "]"; // never the words
    }
}
