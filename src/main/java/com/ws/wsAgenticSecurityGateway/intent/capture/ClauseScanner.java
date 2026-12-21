package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.ws.wsAgenticSecurityGateway.intent.kind.ValueKind;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;

import java.time.ZoneId;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The negation part of the clause scanner (engine plan M9b, build order step 67). It reads the person's words beside
 * the request reader for what they asked not to be done ("don't cancel BA117 yet") and for values they left out ("book
 * Paris, not Rome", "everything except Ryanair"), with the cue words of a grammar file ({@link Grammar}) and the
 * action words of the door's config pack ({@link ActionWord}).
 *
 * <p>It only ever narrows a request. What it finds takes actions and values out of what the request asks; it never
 * puts any in, never names a value the reader didn't keep (or that the door's kind can't read as written), and never
 * opens a request. When it can't tell what a cue covers, it takes the wider "no": an action said not to be done with a
 * name it can't read covers every value, and a value left out that it can't read stops the request from reaching
 * values it doesn't name. Deterministic: the same words, values and action words always give the same result. Never
 * throws on any input; words, values or action words past what it reads, or any failure, mark the result as failed,
 * and the caller treats the request as unsure.
 *
 * <p>How a cue reads, in order:
 * <ul>
 *   <li>A negator ("don't", "not", "never") followed, past fillers, by a value leaves the value out ("not Microsoft"),
 *   and any value joined to it by a list word or a comma. Followed by an action word, that action is not to be done
 *   ("don't cancel"), with the values in its reach ("BA117"); several actions joined by list words go together ("don't
 *   cancel or rebook"). Otherwise the first action word in its reach is the one not to be done ("I don't want to
 *   cancel BA117"); with none, the values in its reach are left out ("don't touch Ryanair"), unless the word after the
 *   negator is an opinion word ("I don't think BA117 will be late").</li>
 *   <li>An excluder ("except", "without", "other than") leaves out the value right after it and the values joined to
 *   it, or makes the action right after it not to be done ("without cancelling").</li>
 *   <li>"but" leaves values out only after a universal word ("everything but Ryanair").</li>
 *   <li>Not negations ("why not", "not only") negate nothing, and a neutralizer right after a negator cancels it
 *   ("don't forget to cancel"). A limit right after a negator or a negated action word makes it a limit, not a no ("no
 *   more than 10", "don't book more than 10"): that is the amount and quantity reader's to read.</li>
 *   <li>A negator followed by a comma reads past a short aside ("do not, under any circumstances, cancel"), unless it
 *   is an answer word ("No, cancel it"), which negates nothing after it.</li>
 *   <li>A reach ends at a boundary word ("but", "if", "until"), at punctuation, at a comma or a list word not followed
 *   by a value, or after the grammar's reach in words.</li>
 * </ul>
 */
public final class ClauseScanner {

    /**
     * A word or phrase a door's config pack lists for one of its actions, with the effect of the action and, for a
     * change that goes one way or another, the way this word asks for.
     *
     * @param phrase    the words, as the pack lists them (matched ignoring case)
     * @param effect    what the action does
     * @param direction which way the change goes (a pack's direction code, "CANCEL"); null for none
     * @param action    the pack's action name
     */
    public record ActionWord(String phrase, Clause.Effect effect, String direction, String action) {
        public ActionWord {
            phrase = phrase == null ? "" : phrase.strip().toLowerCase(Locale.ROOT).replace('’', '\'');
        }
    }

    /**
     * A value the request reader kept: its key in the door's kind, the target as the reader wrote it, and the words the
     * person used for it.
     */
    public record Value(String key, TaskTarget target, String quote) {
    }

    /**
     * An action the person asked not to be done.
     *
     * @param action    the pack's action name, or null
     * @param effect    what it would do
     * @param direction which way, pointing at the word that says so; null for any way
     * @param targets   the values it is about, each pointing at the words in its reach; empty for any value (none
     *                  named, or a name the gateway can't read)
     */
    public record NegatedAction(String action, Clause.Effect effect, TaskSlot direction, List<TaskTarget> targets) {
    }

    /**
     * A value the person left out.
     *
     * @param key   its key in the door's kind; null when the gateway can't tell which value it is
     * @param value as the kind shows it, or as written when the kind can't read it
     */
    public record Excluded(String key, String value, int start, int end) {
    }

    /**
     * What the negation part found.
     *
     * @param negated            the actions asked not to be done
     * @param excluded           the values left out, each once
     * @param negatedOnly        the keys of values named only where an action is asked not to be done
     * @param readNegated        the keys of values named where a read is asked not to be done
     * @param onlyNegatedEffects the effects whose action words in the words are all asked not to be done
     * @param drops              what it read and didn't use, in plain words, for the reader's log (never the words)
     * @param failed             whether it couldn't read all of the words: what they rule out is then unknown
     */
    public record Result(List<NegatedAction> negated, List<Excluded> excluded, Set<String> negatedOnly,
                         Set<String> readNegated, Set<Clause.Effect> onlyNegatedEffects, List<String> drops,
                         boolean failed) {

        public static final Result NONE = new Result(List.of(), List.of(), Set.of(), Set.of(), Set.of(), List.of(),
                false);

        public Result {
            negated = List.copyOf(negated);
            excluded = List.copyOf(excluded);
            negatedOnly = Set.copyOf(negatedOnly);
            readNegated = Set.copyOf(readNegated);
            onlyNegatedEffects = onlyNegatedEffects.isEmpty() ? Set.of() : Set.copyOf(onlyNegatedEffects);
            drops = List.copyOf(drops);
        }

        /** A reading that failed: nothing is known about what the words rule out. */
        static Result failed(String why) {
            return new Result(List.of(), List.of(), Set.of(), Set.of(), Set.of(), List.of(why), true);
        }

        /** Whether it found anything that narrows the request. */
        public boolean narrows() {
            return !negated.isEmpty() || !excluded.isEmpty() || !onlyNegatedEffects.isEmpty();
        }

        /** The keys of the values left out that the gateway can tell apart. */
        public Set<String> excludedKeys() {
            Set<String> out = new LinkedHashSet<>();
            for (Excluded x : excluded) {
                if (x.key() != null) {
                    out.add(x.key());
                }
            }
            return out;
        }
    }

    /**
     * The most words, values and action words read: more fails the reading, never guessed at. A request's words are at
     * most 4096 bytes, so they never reach the most words.
     */
    static final int MOST_TOKENS = 5_000;
    static final int MOST_VALUES = 200;
    static final int MOST_ACTION_WORDS = 2_000;
    /** The most words one name may have ("BA 117" has two). */
    static final int MOST_NAME_WORDS = 6;

    private static final Pattern TOKEN = Pattern.compile(
            "(?<other>[\\p{L}\\p{N}._%+-]+@[\\p{L}\\p{N}.-]+|\\p{Sc}?\\d[\\d,]*(?:\\.\\d+)?%?)"
                    + "|(?<word>[\\p{L}\\p{N}]+(?:['\\u2019-][\\p{L}\\p{N}]+)*|&)"
                    + "|(?<punct>[,;.!?:()\\[\\]{}\"\\u201C\\u201D\\u00AB\\u00BB\\u2026|/\\u2013\\u2014])");

    private enum Type { WORD, PUNCT, OTHER }

    /** A token of the words: its text in lower case (a curly apostrophe read as straight), as written, and where. */
    private record Token(String text, String raw, int start, int end, Type type) {
    }

    /** One place a value is named: which value, where, and the tokens it covers. */
    private static final class Occurrence {
        final int value;
        final int start;
        final int end;
        final int from;
        final int to;
        boolean excluded;
        boolean negated;

        Occurrence(int value, int start, int end, int from, int to) {
            this.value = value;
            this.start = start;
            this.end = end;
            this.from = from;
            this.to = to;
        }
    }

    /** One place an action word is used: which word, and the tokens it covers. */
    private record ActionHit(ActionWord word, int from, int to) {
    }

    /** A piece of a run of name-like words: the tokens it covers and the door's kind's reading, if any. */
    private record Piece(int from, int to, Optional<ValueKind.Read> read) {
    }

    private final Grammar grammar;

    public ClauseScanner(Grammar grammar) {
        this.grammar = grammar;
    }

    /** The scanner with the English cue words. */
    public static ClauseScanner english() {
        return new ClauseScanner(Grammar.english());
    }

    public Grammar grammar() {
        return grammar;
    }

    /**
     * Reads the person's words for what they asked not to be done and the values they left out.
     *
     * @param words      the person's exact words
     * @param values     the values the request reader kept
     * @param actions    the action words of the door's config pack
     * @param targetKind the door's kind for what a request is about, to read a name in a cue's reach the reader didn't
     *                   keep; null for none
     * @param zone       the door's time zone, for a kind that reads dates
     */
    public Result scan(String words, List<Value> values, List<ActionWord> actions, ValueKind targetKind,
                       ZoneId zone) {
        if ((values != null && values.size() > MOST_VALUES)
                || (actions != null && actions.size() > MOST_ACTION_WORDS)) {
            return Result.failed("negation: more values or action words than it reads");
        }
        try {
            Scan scan = new Scan(words, values, actions, targetKind, zone);
            if (scan.cut) {
                return Result.failed("negation: more words than it reads");
            }
            return scan.run();
        } catch (RuntimeException | StackOverflowError e) {
            // Never throws; the caller treats an unreadable message as unsure.
            return Result.failed("negation: the words couldn't be read for what they rule out");
        }
    }

    /** One reading of one message. */
    private final class Scan {
        private final String words;
        private final List<Value> values;
        private final ValueKind kind;
        private final ZoneId zone;
        private final List<Token> tokens = new ArrayList<>();
        private final List<Occurrence> occurrences = new ArrayList<>();
        private Occurrence[] valueAt;
        private ActionHit[] actionAt;
        private boolean[] negatedWord;
        private final List<NegatedAction> negated = new ArrayList<>();
        private final Map<String, Excluded> excluded = new LinkedHashMap<>();
        private final Set<String> readNegated = new LinkedHashSet<>();
        private final List<String> drops = new ArrayList<>();
        private boolean unreadExcluded;
        private boolean cut;

        Scan(String words, List<Value> values, List<ActionWord> actions, ValueKind kind, ZoneId zone) {
            this.words = words == null ? "" : words;
            this.values = values == null ? List.of() : values.stream().toList();
            this.kind = kind;
            this.zone = zone;
            tokenize();
            int n = tokens.size();
            valueAt = new Occurrence[n];
            actionAt = new ActionHit[n];
            negatedWord = new boolean[n];
            markValues();
            markActions(actions == null ? List.of() : actions);
        }

        Result run() {
            int n = tokens.size();
            for (int i = 0; i < n; i++) {
                Token t = tokens.get(i);
                if (t.type() != Type.WORD || valueAt[i] != null) {
                    continue;
                }
                int skip = match(grammar.notNegations(), i);
                if (skip > 0) {
                    i += skip - 1;
                    continue;
                }
                int ex = match(grammar.excluders(), i);
                int neg = match(grammar.negators(), i);
                if (ex > 0 && ex >= neg) {
                    excluder(i + ex);
                    i += ex - 1;
                } else if (neg > 0) {
                    negator(i, i + neg);
                    i += neg - 1;
                } else {
                    int q = match(grammar.quantifiedExcluders(), i);
                    if (q > 0 && afterUniversal(i)) {
                        excluder(i + q);
                        i += q - 1;
                    }
                }
            }
            return result();
        }

        // ── Cues ─────────────────────────────────────────────────────────────────────────────────────────

        /** What follows a negator that starts at token i and ends before token j. */
        private void negator(int i, int j) {
            int n = tokens.size();
            if (j < n && isComma(j)) {
                if (grammar.answer(tokens.get(i).text()) && j - i == 1) {
                    return; // "No, cancel it": an answer, not a no
                }
                j = pastAside(j);
            }
            for (int k = j; k < Math.min(n, j + 2); k++) {
                if (tokens.get(k).type() == Type.WORD && grammar.neutralizer(tokens.get(k).text())) {
                    return; // "don't forget to cancel": not a no
                }
            }
            if (limitAt(j)) {
                drops.add("negation: a limit, not a no");
                return; // "no more than 10": a limit, the amount and quantity reader's to read
            }
            int end = reach(j);
            int k = firstContent(j, end);
            if (k < 0) {
                return;
            }
            if (valueAt[k] != null) {
                excludeList(k);
                return;
            }
            if (actionAt[k] != null) {
                negateActions(k);
                return;
            }
            for (int m = k; m < end; m++) {
                if (actionAt[m] != null && valueAt[m] == null) {
                    negateActions(m);
                    return;
                }
            }
            if (grammar.opinion(tokens.get(k).text())) {
                return; // "I don't think BA117 will be late": an opinion, not a no
            }
            // No action word in reach: what it names is left out ("don't touch Ryanair").
            for (int m = k; m < end; m++) {
                if (valueAt[m] != null) {
                    exclude(valueAt[m]);
                    m = valueAt[m].to - 1;
                } else if (nameLike(m)) {
                    m = excludeName(m, end) - 1;
                }
            }
        }

        /**
         * Past a short aside after a negator ("do not, under any circumstances, cancel"): from the comma at j to just
         * after the comma that closes it within the grammar's reach, with no other punctuation between; or just past
         * the comma when none closes it.
         */
        private int pastAside(int j) {
            int n = tokens.size();
            for (int k = j + 1; k < Math.min(n, j + 1 + grammar.reach()); k++) {
                if (isComma(k)) {
                    return k + 1;
                }
                if (tokens.get(k).type() == Type.PUNCT) {
                    break;
                }
            }
            return j + 1;
        }

        private boolean isComma(int k) {
            Token t = tokens.get(k);
            return t.type() == Type.PUNCT && t.text().equals(",");
        }

        /** What follows an excluder: the value right after it and those joined to it, or the action right after it. */
        private void excluder(int j) {
            int n = tokens.size();
            int k = firstContent(j, n);
            if (k < 0) {
                return;
            }
            if (valueAt[k] != null) {
                excludeList(k);
            } else if (actionAt[k] != null) {
                negateActions(k);
            } else if (nameLike(k)) {
                int after = excludeName(k, n);
                continueList(after);
            }
        }

        /** "everything but Ryanair": a universal word at most the grammar's reach before "but", with no punctuation. */
        private boolean afterUniversal(int i) {
            for (int k = i - 1; k >= Math.max(0, i - grammar.quantifierReach()); k--) {
                Token t = tokens.get(k);
                if (t.type() != Type.WORD) {
                    return false;
                }
                if (grammar.universal(t.text())) {
                    return true;
                }
            }
            return false;
        }

        /** The value at k is left out, and every value joined to it by a list word or a comma. */
        private void excludeList(int k) {
            Occurrence o = valueAt[k];
            exclude(o);
            continueList(o.to);
        }

        private void continueList(int q) {
            int n = tokens.size();
            while (q < n && joins(q)) {
                int r = firstContent(q + 1, n);
                if (r < 0) {
                    return;
                }
                if (valueAt[r] != null) {
                    exclude(valueAt[r]);
                    q = valueAt[r].to;
                } else if (nameLike(r)) {
                    q = excludeName(r, n);
                } else {
                    return;
                }
            }
        }

        /** Whether the token at q joins what comes before to what comes after: a list word or a comma. */
        private boolean joins(int q) {
            Token t = tokens.get(q);
            return t.type() == Type.WORD && valueAt[q] == null && grammar.listWord(t.text())
                    || t.type() == Type.PUNCT && t.text().equals(",");
        }

        /**
         * The action at k is not to be done, with any action joined to it right after it ("don't cancel or rebook"),
         * and the values in the reach after them. A limit right after it ("don't book more than 10") is not a no.
         */
        private void negateActions(int k) {
            int n = tokens.size();
            List<ActionHit> group = new ArrayList<>();
            group.add(actionAt[k]);
            int q = actionAt[k].to();
            while (q < n && joins(q)) {
                int r = firstContent(q + 1, n);
                if (r >= 0 && actionAt[r] != null && valueAt[r] == null) {
                    group.add(actionAt[r]);
                    q = actionAt[r].to();
                } else {
                    break;
                }
            }
            if (limitAt(q)) {
                drops.add("negation: a limit on an action, not an action ruled out");
                return;
            }
            int end = reach(q);
            List<TaskTarget> targets = new ArrayList<>();
            Set<String> keys = new LinkedHashSet<>();
            boolean unread = false;
            for (int m = q; m < end; m++) {
                Occurrence o = valueAt[m];
                if (o != null) {
                    o.negated = true;
                    Value v = values.get(o.value);
                    if (keys.add(v.key())) {
                        targets.add(target(v, o));
                    }
                    m = o.to - 1;
                } else if (actionAt[m] == null && nameLike(m)) {
                    int runEnd = nameRunEnd(m, end);
                    for (Piece p : pieces(m, runEnd)) {
                        if (p.read().isPresent()) {
                            ValueKind.Read read = p.read().get();
                            if (keys.add(read.key())) {
                                int start = tokens.get(p.from()).start();
                                int stop = tokens.get(p.to() - 1).end();
                                targets.add(new TaskTarget(read.shown(), start, stop,
                                        words.substring(start, stop).equals(read.shown())
                                                ? TaskTarget.Provenance.LITERAL : TaskTarget.Provenance.MAPPED));
                            }
                        } else {
                            unread = true;
                        }
                    }
                    m = runEnd - 1;
                }
            }
            if (unread) {
                // A name it can't read: the no covers every value, so it is never narrower than the person meant.
                drops.add("negation: a name the gateway can't read, so the action is ruled out for every value");
                targets.clear();
            }
            for (ActionHit h : group) {
                for (int m = h.from(); m < h.to(); m++) {
                    negatedWord[m] = true;
                }
                ActionWord w = h.word();
                TaskSlot direction = w.effect() == Clause.Effect.CHANGE && w.direction() != null
                        ? new TaskSlot(w.direction(), tokens.get(h.from()).start(), tokens.get(h.to() - 1).end())
                        : null;
                negated.add(new NegatedAction(w.action(), w.effect(), direction, List.copyOf(targets)));
                if (w.effect() == Clause.Effect.READ) {
                    readNegated.addAll(keys);
                }
            }
        }

        /** Whether a limit phrase starts at q, past fillers ("don't book any more than 10"). */
        private boolean limitAt(int q) {
            int n = tokens.size();
            for (int m = q; m < n; m++) {
                if (match(grammar.limits(), m) > 0) {
                    return true;
                }
                Token t = tokens.get(m);
                if (t.type() != Type.WORD || !grammar.filler(t.text())) {
                    return false;
                }
            }
            return false;
        }

        // ── Reach ────────────────────────────────────────────────────────────────────────────────────────

        /**
         * Where the reach starting at j ends (exclusive): at a boundary word, at punctuation (a comma only when no
         * value follows it), at a list word not followed by a value, or after the grammar's reach.
         */
        private int reach(int j) {
            int n = tokens.size();
            int counted = 0;
            int k = j;
            while (k < n && counted < grammar.reach()) {
                Token t = tokens.get(k);
                if (valueAt[k] != null) {
                    counted++;
                    k = valueAt[k].to;
                    continue;
                }
                if (t.type() == Type.PUNCT) {
                    if (t.text().equals(",") && valueFollows(k + 1)) {
                        k++;
                        continue;
                    }
                    return k;
                }
                if (t.type() == Type.WORD) {
                    if (match(grammar.boundaries(), k) > 0) {
                        return k;
                    }
                    if (grammar.listWord(t.text()) && !valueFollows(k + 1)) {
                        return k;
                    }
                }
                counted++;
                k++;
            }
            return k;
        }

        /** Whether a value comes next, past fillers and list words. */
        private boolean valueFollows(int k) {
            int n = tokens.size();
            for (int m = k; m < n; m++) {
                if (valueAt[m] != null) {
                    return true;
                }
                Token t = tokens.get(m);
                if (t.type() != Type.WORD || !(grammar.filler(t.text()) || grammar.listWord(t.text()))) {
                    return false;
                }
            }
            return false;
        }

        /** The first token from j (before end) that isn't a filler; -1 for none or punctuation first. */
        private int firstContent(int j, int end) {
            for (int k = j; k < Math.min(end, tokens.size()); k++) {
                Token t = tokens.get(k);
                if (valueAt[k] != null) {
                    return k;
                }
                if (t.type() == Type.PUNCT) {
                    return -1;
                }
                if (t.type() == Type.WORD && grammar.filler(t.text())) {
                    continue;
                }
                return k;
            }
            return -1;
        }

        // ── Values and names ─────────────────────────────────────────────────────────────────────────────

        private void exclude(Occurrence o) {
            o.excluded = true;
            Value v = values.get(o.value);
            excluded.putIfAbsent("k" + v.key(), new Excluded(v.key(), v.target().value(), o.start, o.end));
        }

        /**
         * A name the reader didn't keep, starting at k: the run of name-like words from k. Each piece of it the door's
         * kind reads as written is left out by its key; the rest as written, which stops the request reaching values
         * it doesn't name. Returns where the run ends.
         */
        private int excludeName(int k, int end) {
            int to = nameRunEnd(k, end);
            for (Piece p : pieces(k, to)) {
                int start = tokens.get(p.from()).start();
                int stop = tokens.get(p.to() - 1).end();
                if (p.read().isPresent()) {
                    ValueKind.Read read = p.read().get();
                    excluded.putIfAbsent("k" + read.key(), new Excluded(read.key(), read.shown(), start, stop));
                } else {
                    String written = words.substring(start, stop).strip();
                    excluded.putIfAbsent("w" + written.toLowerCase(Locale.ROOT), new Excluded(null, written, start,
                            stop));
                    unreadExcluded = true;
                }
            }
            return to;
        }

        /**
         * Where the run of name-like words from k ends (before end). A plain number continues a run a name-like word
         * starts ("BA 117").
         */
        private int nameRunEnd(int k, int end) {
            int to = k + 1;
            while (to < Math.min(end, tokens.size()) && valueAt[to] == null && actionAt[to] == null
                    && (nameLike(to) || plainNumber(to))) {
                to++;
            }
            return to;
        }

        private boolean plainNumber(int k) {
            Token t = tokens.get(k);
            return t.type() == Type.OTHER && Character.isDigit(t.raw().charAt(0)) && !t.raw().contains("@");
        }

        /**
         * A run of name-like words in pieces, in order: from each place, the longest piece the door's kind reads as
         * written ("BA 117" in "BA 117 Tuesday"); words it reads in no piece are joined into one unread piece.
         */
        private List<Piece> pieces(int from, int to) {
            List<Piece> out = new ArrayList<>();
            int unreadFrom = -1;
            int p = from;
            while (p < to) {
                Piece found = null;
                for (int q = Math.min(to, p + MOST_NAME_WORDS); q > p; q--) {
                    Optional<ValueKind.Read> read = readName(p, q);
                    if (read.isPresent()) {
                        found = new Piece(p, q, read);
                        break;
                    }
                }
                if (found == null) {
                    if (unreadFrom < 0) {
                        unreadFrom = p;
                    }
                    p++;
                    continue;
                }
                if (unreadFrom >= 0) {
                    out.add(new Piece(unreadFrom, p, Optional.empty()));
                    unreadFrom = -1;
                }
                out.add(found);
                p = found.to();
            }
            if (unreadFrom >= 0) {
                out.add(new Piece(unreadFrom, to, Optional.empty()));
            }
            return out;
        }

        /** The door's kind's reading of the words from token k to token to, as written; empty when it can't. */
        private Optional<ValueKind.Read> readName(int k, int to) {
            if (kind == null) {
                return Optional.empty();
            }
            String written = words.substring(tokens.get(k).start(), tokens.get(to - 1).end()).strip();
            try {
                return kind.readAsWritten(written, zone);
            } catch (RuntimeException e) {
                return Optional.empty();
            }
        }

        /**
         * Whether a word may be a name the reader didn't keep: written with a capital or with a digit, and not one of
         * the grammar's own words, an action word or a word that never names a value ("I").
         */
        private boolean nameLike(int k) {
            Token t = tokens.get(k);
            if (t.type() != Type.WORD || valueAt[k] != null || actionAt[k] != null || t.text().equals("&")) {
                return false;
            }
            if (grammar.grammarWord(t.text()) || grammar.notName(t.text())) {
                return false;
            }
            String raw = t.raw();
            return Character.isUpperCase(raw.codePointAt(0)) || raw.chars().anyMatch(Character::isDigit);
        }

        private TaskTarget target(Value v, Occurrence o) {
            String written = words.substring(o.start, o.end);
            return new TaskTarget(v.target().value(), o.start, o.end,
                    written.equals(v.target().value()) ? TaskTarget.Provenance.LITERAL
                            : TaskTarget.Provenance.MAPPED);
        }

        // ── Setup ────────────────────────────────────────────────────────────────────────────────────────

        private void tokenize() {
            Matcher m = TOKEN.matcher(words);
            while (m.find()) {
                if (tokens.size() >= MOST_TOKENS) {
                    cut = true;
                    return;
                }
                Type type = m.group("other") != null ? Type.OTHER : m.group("word") != null ? Type.WORD : Type.PUNCT;
                String raw = m.group();
                tokens.add(new Token(raw.toLowerCase(Locale.ROOT).replace('’', '\''), raw, m.start(), m.end(),
                        type));
            }
        }

        /**
         * Every place each value is named: where the reader found it, and every other place its words are written as
         * whole words (ignoring case, except for one or two letters). Longer names claim their words first.
         */
        private void markValues() {
            List<Occurrence> found = new ArrayList<>();
            for (int v = 0; v < values.size(); v++) {
                Value value = values.get(v);
                TaskTarget t = value.target();
                if (value.key() == null || t == null) {
                    continue;
                }
                addOccurrence(found, v, t.start(), t.end());
                String quote = value.quote() == null ? null : value.quote().strip();
                if (quote != null && !quote.isEmpty()) {
                    for (int[] span : wholeWords(words, quote, quote.length() <= 2)) {
                        addOccurrence(found, v, span[0], span[1]);
                    }
                }
            }
            found.sort(Comparator.comparingInt((Occurrence o) -> o.end - o.start).reversed()
                    .thenComparingInt(o -> o.start));
            for (Occurrence o : found) {
                boolean free = true;
                for (int k = o.from; k < o.to; k++) {
                    free &= valueAt[k] == null;
                }
                if (free && o.to > o.from) {
                    for (int k = o.from; k < o.to; k++) {
                        valueAt[k] = o;
                    }
                    occurrences.add(o);
                }
            }
        }

        private void addOccurrence(List<Occurrence> found, int value, int start, int end) {
            if (start < 0 || end > words.length() || start >= end) {
                return;
            }
            // The tokens starting inside the name are part of it ("Ryanair's" for "Ryanair"); tokens are in order.
            int lo = 0;
            int hi = tokens.size();
            while (lo < hi) {
                int mid = (lo + hi) >>> 1;
                if (tokens.get(mid).start() < start) {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            int to = lo;
            while (to < tokens.size() && tokens.get(to).start() < end) {
                to++;
            }
            if (to > lo) {
                found.add(new Occurrence(value, start, end, lo, to));
            }
        }

        /** Where each action word of the door's pack is used, longest first, outside the values. */
        private void markActions(List<ActionWord> actions) {
            List<ActionWord> sorted = new ArrayList<>(actions);
            sorted.removeIf(a -> a == null || a.phrase().isEmpty() || a.effect() == null);
            sorted.sort(Comparator.comparingInt((ActionWord a) -> a.phrase().split(" ").length).reversed()
                    .thenComparing(ActionWord::phrase));
            for (ActionWord a : sorted) {
                List<String> phrase = List.of(a.phrase().split(" "));
                for (int k = 0; k + phrase.size() <= tokens.size(); k++) {
                    if (matchesAt(phrase, k)) {
                        boolean free = true;
                        for (int m = k; m < k + phrase.size(); m++) {
                            free &= actionAt[m] == null && valueAt[m] == null;
                        }
                        if (free) {
                            ActionHit hit = new ActionHit(a, k, k + phrase.size());
                            for (int m = k; m < k + phrase.size(); m++) {
                                actionAt[m] = hit;
                            }
                        }
                    }
                }
            }
        }

        // ── Matching ─────────────────────────────────────────────────────────────────────────────────────

        /** The length of the longest phrase of a list that starts at token i, or 0. */
        private int match(List<List<String>> phrases, int i) {
            for (List<String> p : phrases) {
                if (matchesAt(p, i)) {
                    return p.size();
                }
            }
            return 0;
        }

        private boolean matchesAt(List<String> phrase, int i) {
            if (i + phrase.size() > tokens.size()) {
                return false;
            }
            for (int k = 0; k < phrase.size(); k++) {
                Token t = tokens.get(i + k);
                if (t.type() != Type.WORD || valueAt[i + k] != null || !t.text().equals(phrase.get(k))) {
                    return false;
                }
            }
            return true;
        }

        // ── Result ───────────────────────────────────────────────────────────────────────────────────────

        private Result result() {
            Map<Integer, Boolean> positive = new LinkedHashMap<>();
            Map<Integer, Boolean> negatedSome = new LinkedHashMap<>();
            for (Occurrence o : occurrences) {
                if (o.excluded) {
                    continue;
                }
                if (o.negated) {
                    negatedSome.put(o.value, true);
                } else {
                    positive.put(o.value, true);
                }
            }
            Set<String> excludedKeys = new LinkedHashSet<>();
            for (Excluded x : excluded.values()) {
                if (x.key() != null) {
                    excludedKeys.add(x.key());
                }
            }
            Set<String> negatedOnly = new LinkedHashSet<>();
            for (Integer v : negatedSome.keySet()) {
                String key = values.get(v).key();
                if (!positive.containsKey(v) && !excludedKeys.contains(key)) {
                    negatedOnly.add(key);
                }
            }
            // Keys named both plainly and under another value's key count as named plainly.
            for (Integer v : positive.keySet()) {
                negatedOnly.remove(values.get(v).key());
            }
            Set<Clause.Effect> said = EnumSet.noneOf(Clause.Effect.class);
            Set<Clause.Effect> saidNot = EnumSet.noneOf(Clause.Effect.class);
            for (int k = 0; k < tokens.size(); k++) {
                ActionHit h = actionAt[k];
                if (h != null && h.from() == k) {
                    (negatedWord[k] ? saidNot : said).add(h.word().effect());
                }
            }
            saidNot.removeAll(said);
            if (unreadExcluded) {
                drops.add("negation: a value left out that the gateway can't read, so the request reaches only the "
                        + "values it names");
            }
            return new Result(negated, List.copyOf(excluded.values()), negatedOnly, readNegated, saidNot, drops,
                    false);
        }
    }

    /** Every place a text is written as whole words: no letter or digit right before or after it. */
    static List<int[]> wholeWords(String words, String needle, boolean caseSensitive) {
        List<int[]> out = new ArrayList<>();
        if (words == null || needle == null || needle.isEmpty() || needle.length() > words.length()) {
            return out;
        }
        String hay = caseSensitive ? words : words.toLowerCase(Locale.ROOT);
        String n = caseSensitive ? needle : needle.toLowerCase(Locale.ROOT);
        if (hay.length() != words.length() || n.length() != needle.length()) {
            // Lower-casing changed a length (a rare letter): read it as written instead.
            hay = words;
            n = needle;
        }
        int from = 0;
        while (from <= hay.length() - n.length() && out.size() < MOST_TOKENS) {
            int at = hay.indexOf(n, from);
            if (at < 0) {
                break;
            }
            int end = at + n.length();
            boolean before = at > 0 && Character.isLetterOrDigit(hay.charAt(at - 1));
            boolean after = end < hay.length() && Character.isLetterOrDigit(hay.charAt(end));
            if (!before && !after) {
                out.add(new int[]{at, end});
            }
            from = at + 1;
        }
        return out;
    }
}
