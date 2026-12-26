package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.ws.wsAgenticSecurityGateway.intent.kind.MessageScanner;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;

import java.util.ArrayList;
import java.util.Collection;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;
import java.util.regex.Pattern;

/**
 * Build order step 84 (engine plan M12): ties each value a change sets ("move AI 202 to B12") and each group a send
 * tells ("tell the crew of AI 202") to the values the request is about that it goes with, in the words the person
 * typed, by code and never by the model. Each tie becomes a part of the request of its own, so a step must fit one
 * part: its targets and the value it sets, or the group it tells, from the same part.
 *
 * <p>Read one sentence at a time, as the person wrote it. When a sentence starts with a target, each value takes the
 * targets since the value before it ("move AI 202 and AI 305 to B12, BA 117 to C4"); when it starts with a value, each
 * value takes the targets up to the next value, and values joined with nothing between them share those targets ("tell
 * the crew and the passengers of AI 202"). Values with no target of their own share their neighbour's ("notify the
 * crew of AI 202 and the passengers"). It ties nothing it can't tell: a sentence that rules anything out ("not C4",
 * "instead of C4", "no wait, C4", "not now for AI 305"), a target the words tie to two different values a change sets
 * (a flight goes to one gate; a send may tell several groups about one flight), and a value with no target beside it.
 * A target tied to nothing stays in the request without a value, so a step setting one asks the person first.
 *
 * <p>Since build order step 106 a sentence that asks for two actions is read one part at a time: a part starts at each
 * of the door's action words that comes, past fillers, right after a comma, a list word or a boundary word ("refund
 * PAY-90312 and reply to the customer on T-10482": the customer is told about the ticket, not the payment; "rebook AI
 * 202 to 18:30, then tell the crew of AI 305"). Each part ties its own values by the rules above, and values in a part
 * with no target of their own share their neighbour's: the nearest part before them with targets ("refund PAY-90312 and
 * reply to the customer"), else the nearest one after them ("tell the crew and notify the passengers of AI 202"). The
 * negation check still covers the whole sentence.
 */
public final class ValuePairs {

    /** The most ties one request keeps: more, and nothing is tied (a request record keeps a few parts). */
    static final int MOST_PAIRS = 8;

    /**
     * One tie: the targets a value goes with, and the value as the door's kind shows it, where the person typed it.
     *
     * @param targets the targets, in the order the person typed them
     * @param value   the value, as its kind shows it, with its place in the words
     * @param key     the value's key in its kind, for telling two values apart
     */
    public record Pair(List<TaskTarget> targets, TaskSlot value, String key) {
        public Pair {
            targets = List.copyOf(targets);
        }
    }

    private ValuePairs() {
    }

    /** One value or target in the words, in text order. */
    private record Item(int start, int end, TaskTarget target, MessageScanner.Place value) {
        boolean isTarget() {
            return target != null;
        }
    }

    /**
     * The ties the words make between these targets and these values of one kind.
     *
     * @param words      the person's words
     * @param targets    the request's targets, each where the person typed it
     * @param keys       each target's key in the door's kind for what a request is about
     * @param values     the places of the kind's values in the words, none inside another value
     * @param negations  the phrases that rule a value out ("not", "instead of"), in small letters
     * @param notNegated the phrases that read as a negation but aren't ("not only", "no problem")
     * @param oneEach    true when a target takes one value (the value a change sets), so a target the words tie to two
     *                   values is tied to neither; false when it may take several (the groups a send tells)
     */
    static List<Pair> pair(String words, Collection<TaskTarget> targets, Map<TaskTarget, String> keys,
                           List<MessageScanner.Place> values, Collection<String> negations,
                           Collection<String> notNegated, boolean oneEach) {
        return pair(words, targets, keys, values, negations, notNegated, oneEach, List.of());
    }

    /**
     * The ties the words make, read one part of a sentence at a time (build order step 106).
     *
     * @param clauseStarts where a part of a sentence starts in the words ({@link #clauseStarts}); empty reads each
     *                     sentence whole
     */
    static List<Pair> pair(String words, Collection<TaskTarget> targets, Map<TaskTarget, String> keys,
                           List<MessageScanner.Place> values, Collection<String> negations,
                           Collection<String> notNegated, boolean oneEach, Collection<Integer> clauseStarts) {
        if (words == null || targets == null || targets.isEmpty() || values == null || values.isEmpty()) {
            return List.of();
        }
        List<Item> items = new ArrayList<>();
        for (TaskTarget t : targets) {
            if (t != null && t.start() >= 0 && t.end() <= words.length() && t.start() < t.end()) {
                items.add(new Item(t.start(), t.end(), t, null));
            }
        }
        for (MessageScanner.Place p : values) {
            if (p != null && p.start() >= 0 && p.end() <= words.length() && p.start() < p.end()) {
                items.add(new Item(p.start(), p.end(), null, p));
            }
        }
        items.sort(Comparator.comparingInt(Item::start).thenComparingInt(Item::end));
        List<Pattern> negating = phrases(negations);
        List<Pattern> notNegating = phrases(notNegated);

        List<Pair> found = new ArrayList<>();
        int from = 0;
        while (from < items.size()) {
            int sentence = sentenceOf(words, items.get(from).start());
            int to = from;
            while (to < items.size() && sentenceOf(words, items.get(to).start()) == sentence) {
                to++;
            }
            found.addAll(sentencePairs(words, items.subList(from, to), sentenceStart(words, items.get(from).start()),
                    negating, notNegating, clauseStarts == null ? List.of() : clauseStarts));
            from = to;
        }
        return settled(found, keys, oneEach);
    }

    /**
     * Where the words start a new part of a sentence (build order step 106): at each of the door's action words that
     * comes, past fillers, right after a comma or a joining word ("refund PAY-90312 and reply to the customer on
     * T-10482", "rebook AI 202, then tell the crew of AI 305"). An action word anywhere else starts nothing: the first
     * word of a sentence, or one read as a noun ("reply about the refund on T-10482").
     *
     * @param words   the person's words
     * @param actions the door's action words, as its config pack lists them
     * @param split   where one of them starts with the value it is about inside it ("let the crew on AI 305 know"), as
     *                the clause scanner found them (build order step 115)
     * @param joiner  whether a word, in small letters, ends one part before an action word ("and", "then")
     * @param filler  whether a word, in small letters, is read past between a joining word and an action word ("please")
     */
    static List<Integer> clauseStarts(String words, Collection<String> actions, Collection<Integer> split,
                                      Predicate<String> joiner, Predicate<String> filler) {
        if (words == null || actions == null || actions.isEmpty() || joiner == null || filler == null) {
            return List.of();
        }
        java.util.TreeSet<Integer> out = new java.util.TreeSet<>();
        for (Integer at : split) {
            if (joinedBefore(words, at, joiner, filler)) {
                out.add(at);
            }
        }
        for (String a : actions) {
            if (a == null || a.isBlank()) {
                continue;
            }
            for (int[] at : ClauseScanner.wholeWords(words, a.strip(), false)) {
                if (joinedBefore(words, at[0], joiner, filler)) {
                    out.add(at[0]);
                }
            }
        }
        return List.copyOf(out);
    }

    /** Whether the words right before this place, past fillers, end with a comma or a joining word. */
    private static boolean joinedBefore(String words, int at, Predicate<String> joiner,
                                        Predicate<String> filler) {
        int end = at;
        for (int read = 0; read < 8; read++) {
            while (end > 0 && Character.isWhitespace(words.charAt(end - 1))) {
                end--;
            }
            if (end == 0) {
                return false;
            }
            if (words.charAt(end - 1) == ',') {
                return true;
            }
            int start = end;
            while (start > 0 && !Character.isWhitespace(words.charAt(start - 1)) && words.charAt(start - 1) != ',') {
                start--;
            }
            String word = words.substring(start, end).replace('’', '\'').toLowerCase(Locale.ROOT);
            if (joiner.test(word)) {
                return true;
            }
            if (!filler.test(word)) {
                return false;
            }
            end = start;
        }
        return false;
    }

    /** The ties one sentence makes, one part at a time; none when it rules anything out. */
    private static List<Pair> sentencePairs(String words, List<Item> items, int sentenceStart, List<Pattern> negating,
                                            List<Pattern> notNegating, Collection<Integer> clauseStarts) {
        // "not C4", "instead of C4", "not now for AI 305": what goes with what can't be told, so nothing is tied. Every
        // gap counts, before a target as well as a value, and the words after the last one up to the sentence's end.
        int before = sentenceStart;
        for (Item i : items) {
            if (negated(words.substring(before, Math.max(before, i.start())), negating, notNegating)) {
                return List.of();
            }
            before = Math.max(before, i.end());
        }
        if (negated(words.substring(before, sentenceEnd(words, before)), negating, notNegating)) {
            return List.of();
        }
        List<Pair> out = new ArrayList<>();
        if (items.isEmpty()) {
            return out;
        }
        // Build order step 106: each part of the sentence ties its own values. A part with values and no target of its
        // own shares its neighbour's: the nearest part before it with targets, else the nearest one after it ("tell the
        // crew and notify the passengers of AI 202").
        List<List<Item>> parts = new ArrayList<>();
        int from = 0;
        for (int k = 1; k <= items.size(); k++) {
            if (k == items.size() || startsPart(items.get(k - 1), items.get(k), clauseStarts)) {
                parts.add(items.subList(from, k));
                from = k;
            }
        }
        List<List<TaskTarget>> own = new ArrayList<>();
        for (List<Item> part : parts) {
            own.add(part.stream().filter(Item::isTarget).map(Item::target).toList());
        }
        for (int p = 0; p < parts.size(); p++) {
            List<TaskTarget> neighbour = List.of();
            for (int q = p - 1; q >= 0 && neighbour.isEmpty(); q--) {
                neighbour = own.get(q);
            }
            for (int q = p + 1; q < parts.size() && neighbour.isEmpty(); q++) {
                neighbour = own.get(q);
            }
            out.addAll(partPairs(parts.get(p), neighbour));
        }
        return out;
    }

    /** Whether a part of the sentence starts between these two items: never inside one. */
    private static boolean startsPart(Item previous, Item next, Collection<Integer> clauseStarts) {
        for (Integer c : clauseStarts) {
            if (c != null && c >= previous.end() && c <= next.start()) {
                return true;
            }
        }
        return false;
    }

    /** The ties one part of a sentence makes, its values with no target in the part taking the neighbour's targets. */
    private static List<Pair> partPairs(List<Item> items, List<TaskTarget> neighbour) {
        List<Pair> out = new ArrayList<>();
        if (items.isEmpty()) {
            return out;
        }
        if (items.get(0).isTarget()) {
            // Each value takes the targets since the value before it; a value right after another shares its targets
            // ("move AI 202 to B12 and C4", which a change can't do, so it ties neither).
            List<TaskTarget> waiting = new ArrayList<>();
            List<TaskTarget> last = List.of();
            for (Item i : items) {
                if (i.isTarget()) {
                    waiting.add(i.target());
                } else {
                    List<TaskTarget> mine = waiting.isEmpty() ? last : waiting;
                    if (!mine.isEmpty()) {
                        out.add(pairOf(mine, i.value()));
                    }
                    last = mine;
                    waiting = new ArrayList<>();
                }
            }
        } else {
            // Each value takes the targets up to the next value; values with no target between them share those, and
            // values at the end with no target after them share the targets before them ("tell the crew of AI 202
            // and the passengers").
            List<MessageScanner.Place> group = new ArrayList<>();
            List<TaskTarget> taken = new ArrayList<>();
            List<TaskTarget> last = List.of();
            for (Item i : items) {
                if (!i.isTarget()) {
                    if (!taken.isEmpty()) {
                        for (MessageScanner.Place v : group) {
                            out.add(pairOf(taken, v));
                        }
                        last = taken;
                        group = new ArrayList<>();
                        taken = new ArrayList<>();
                    }
                    group.add(i.value());
                } else {
                    taken.add(i.target());
                }
            }
            List<TaskTarget> mine = !taken.isEmpty() ? taken : !last.isEmpty() ? last : neighbour;
            if (!mine.isEmpty()) {
                for (MessageScanner.Place v : group) {
                    out.add(pairOf(mine, v));
                }
            }
        }
        return out;
    }

    private static Pair pairOf(List<TaskTarget> targets, MessageScanner.Place v) {
        return new Pair(targets, new TaskSlot(v.shown(), v.start(), v.end()), v.key());
    }

    /**
     * The ties kept: a target tied to two different values is tied to neither when it takes one, the same tie is kept
     * once, and more ties than a request keeps tie nothing.
     */
    private static List<Pair> settled(List<Pair> found, Map<TaskTarget, String> keys, boolean oneEach) {
        Map<String, Set<String>> valuesOf = new HashMap<>();
        for (Pair p : found) {
            for (TaskTarget t : p.targets()) {
                valuesOf.computeIfAbsent(keyOf(t, keys), x -> new HashSet<>()).add(p.key());
            }
        }
        Map<String, Pair> kept = new LinkedHashMap<>();
        for (Pair p : found) {
            List<TaskTarget> clear = new ArrayList<>();
            Set<String> seen = new HashSet<>();
            for (TaskTarget t : p.targets()) {
                String k = keyOf(t, keys);
                if ((!oneEach || valuesOf.get(k).size() == 1) && seen.add(k)) {
                    clear.add(t);
                }
            }
            if (clear.isEmpty()) {
                continue;
            }
            String id = p.key() + "\u0000" + clear.stream().map(t -> keyOf(t, keys)).sorted().toList();
            kept.putIfAbsent(id, new Pair(clear, p.value(), p.key()));
        }
        return kept.size() > MOST_PAIRS ? List.of() : List.copyOf(kept.values());
    }

    private static String keyOf(TaskTarget t, Map<TaskTarget, String> keys) {
        String k = keys == null ? null : keys.get(t);
        return k != null ? k : "\u0001" + t.value();
    }

    /** Whether these words rule something out: a negation that isn't one of the phrases that only look like one. */
    private static boolean negated(String gap, List<Pattern> negating, List<Pattern> notNegating) {
        String g = gap.replace('’', '\'').toLowerCase(Locale.ROOT);
        for (Pattern p : notNegating) {
            g = p.matcher(g).replaceAll(" ");
        }
        for (Pattern p : negating) {
            if (p.matcher(g).find()) {
                return true;
            }
        }
        return false;
    }

    private static List<Pattern> phrases(Collection<String> phrases) {
        List<Pattern> out = new ArrayList<>();
        if (phrases == null) {
            return out;
        }
        for (String p : phrases) {
            if (p != null && !p.isBlank()) {
                out.add(Pattern.compile("(?<![\\p{L}\\p{N}'])" + Pattern.quote(p.strip().toLowerCase(Locale.ROOT))
                        + "(?![\\p{L}\\p{N}'])"));
            }
        }
        return out;
    }

    /** Which sentence a place is in: how many sentence ends come before it. */
    private static int sentenceOf(String words, int at) {
        int n = 0;
        for (int i = 0; i < at && i < words.length(); i++) {
            if (endsSentence(words, i)) {
                n++;
            }
        }
        return n;
    }

    /** Where the sentence a place is in ends: just after its sentence end, or the end of the words. */
    private static int sentenceEnd(String words, int at) {
        for (int i = Math.max(0, at); i < words.length(); i++) {
            if (endsSentence(words, i)) {
                return i + 1;
            }
        }
        return words.length();
    }

    /** Where the sentence a place is in starts. */
    private static int sentenceStart(String words, int at) {
        for (int i = Math.min(at, words.length()) - 1; i >= 0; i--) {
            if (endsSentence(words, i)) {
                return i + 1;
            }
        }
        return 0;
    }

    /** A sentence ends at ".", "!", "?" or ";" followed by a space or the end of the words, and at a new line. */
    private static boolean endsSentence(String words, int i) {
        char c = words.charAt(i);
        if (c == '\n' || c == '\r') {
            return true;
        }
        if (".!?;".indexOf(c) < 0) {
            return false;
        }
        return i + 1 >= words.length() || Character.isWhitespace(words.charAt(i + 1));
    }
}
