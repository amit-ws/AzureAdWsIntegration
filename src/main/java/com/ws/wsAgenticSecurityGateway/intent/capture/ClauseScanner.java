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
 * The negation, question and condition parts of the clause scanner (engine plan M9b). It reads the person's words
 * beside the request reader for what they asked not to be done ("don't cancel BA117 yet") and for values they left out
 * ("book Paris, not Rome", "everything except Ryanair") (build order step 67), and for actions they only asked about
 * ("did we rebook BA117?") or asked only on a condition ("rebook BA117 if it's late") (build order step 68), with the cue
 * words of a grammar file ({@link Grammar}) and the action words of the door's config pack ({@link ActionWord}).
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
 *
 * <p>How a sentence's mood reads (build order step 68). A sentence ends at a full stop, an exclamation mark, a question
 * mark or a semicolon; a new line doesn't end one, so a condition covers more, never less.
 * <ul>
 *   <li>A sentence is a question when it ends with a question mark, unless it asks for something politely ("can you
 *   rebook it?", "please rebook it?"); or when its first word, past lead-ins ("so", "hey"), is a question word ("why
 *   did we rebook"), a question auxiliary before anything but an action word ("did we rebook", "should I cancel") or a
 *   subject auxiliary before a subject ("do we", "can I"). A question word that is also a condition word ("when") opens
 *   a question only before an auxiliary. A negator that opens a question or a polite request ("don't we have BA117?",
 *   "can't you rebook it?") negates nothing.</li>
 *   <li>An embedded question word ("whether"), or "if" or "when" right after an asking word ("check if", "not sure
 *   when"), makes every action after it in its sentence asked about.</li>
 *   <li>A condition word ("if", "once", "unless") puts a condition on every action in its sentence: wider than the
 *   clause it belongs to, never narrower. A sentence that starts with one and holds nothing else ("Only if the gate
 *   changes.") puts it on every action in the message. A condition word right before punctuation or the sentence's end
 *   sets none ("do it once."). Its text runs from the word to punctuation, a condition end word ("then"), another
 *   condition word, a list word before an action word, the sentence's end, or the grammar's condition reach.</li>
 *   <li>An action in a question is asked about; else one with a condition on it is asked on that condition; else it is
 *   asked outright. An action asked not to be done keeps only that.</li>
 * </ul>
 * The mood only ever narrows: an action asked about is not asked to be done, and one asked on a condition still is, but
 * never runs without the person's OK, which names the condition. The values of an action asked about or on a condition
 * are the request reader's values named in its sentence; it never names another.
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
     * An action the person only asked about, or asked only on a condition (build order step 68).
     *
     * @param action     the pack's action name, or null
     * @param effect     what it would do
     * @param mood       a question, or on a condition
     * @param direction  which way, pointing at the word that says so; null for any way
     * @param targets    the request reader's values named in its sentence; empty for any value
     * @param conditions the conditions put on it, each as written; empty for a question
     */
    public record MoodAction(String action, Clause.Effect effect, Clause.Mood mood, TaskSlot direction,
                             List<TaskTarget> targets, List<TaskSlot> conditions) {
        public MoodAction {
            targets = List.copyOf(targets);
            conditions = List.copyOf(conditions);
        }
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
     * @param moods              for each effect with an action word not asked not to be done, how it was asked:
     *                           outright when any of its words is, else on a condition when any is, else as a question
     *                           (build order step 68)
     * @param moodActions        each action asked about or asked on a condition, once
     * @param messageMood        how the message as a whole asks, for an effect none of whose words it found: a
     *                           question when every sentence is one, else on a condition when any condition is set,
     *                           else outright
     * @param conditions         every condition the message sets, each as written, in order
     * @param questionOnly       the keys of values named only in what the person asked about ("did we rebook
     *                           BA117?"): never changed or sent for that, still read
     * @param splitPhrases       where an action's phrase with the value it is about inside it starts in the words
     *                           ("let the crew on BA117 know", build order step 115), in order
     */
    public record Result(List<NegatedAction> negated, List<Excluded> excluded, Set<String> negatedOnly,
                         Set<String> readNegated, Set<Clause.Effect> onlyNegatedEffects, List<String> drops,
                         boolean failed, Map<Clause.Effect, Clause.Mood> moods, List<MoodAction> moodActions,
                         Clause.Mood messageMood, List<TaskSlot> conditions, Set<String> questionOnly,
                         List<Integer> splitPhrases) {

        public static final Result NONE = new Result(List.of(), List.of(), Set.of(), Set.of(), Set.of(), List.of(),
                false);

        public Result {
            negated = List.copyOf(negated);
            excluded = List.copyOf(excluded);
            negatedOnly = Set.copyOf(negatedOnly);
            readNegated = Set.copyOf(readNegated);
            onlyNegatedEffects = onlyNegatedEffects.isEmpty() ? Set.of() : Set.copyOf(onlyNegatedEffects);
            drops = List.copyOf(drops);
            moods = moods == null || moods.isEmpty() ? Map.of() : Map.copyOf(moods);
            moodActions = moodActions == null ? List.of() : List.copyOf(moodActions);
            messageMood = messageMood == null ? Clause.Mood.PLAIN : messageMood;
            conditions = conditions == null ? List.of() : List.copyOf(conditions);
            questionOnly = questionOnly == null ? Set.of() : Set.copyOf(questionOnly);
            splitPhrases = splitPhrases == null ? List.of() : List.copyOf(splitPhrases);
        }

        /** What the negation part found, with every action asked outright. */
        public Result(List<NegatedAction> negated, List<Excluded> excluded, Set<String> negatedOnly,
                      Set<String> readNegated, Set<Clause.Effect> onlyNegatedEffects, List<String> drops,
                      boolean failed) {
            this(negated, excluded, negatedOnly, readNegated, onlyNegatedEffects, drops, failed, Map.of(), List.of(),
                    Clause.Mood.PLAIN, List.of(), Set.of(), List.of());
        }

        /** A reading that failed: nothing is known about what the words rule out or how they ask. */
        static Result failed(String why) {
            return new Result(List.of(), List.of(), Set.of(), Set.of(), Set.of(), List.of(why), true);
        }

        /**
         * How an effect was asked (build order step 68): as its action words were, or as the message as a whole asks
         * when it has none.
         */
        public Clause.Mood moodOf(Clause.Effect effect) {
            Clause.Mood m = moods.get(effect);
            return m != null ? m : messageMood;
        }

        /**
         * The conditions put on an effect asked on a condition, each once, in order: those on its action words, or
         * every condition the message sets when its words put none on it.
         */
        public List<TaskSlot> conditionsOf(Clause.Effect effect) {
            Map<String, TaskSlot> out = new LinkedHashMap<>();
            for (MoodAction a : moodActions) {
                if (a.effect() == effect && a.mood() == Clause.Mood.CONDITION) {
                    for (TaskSlot c : a.conditions()) {
                        out.putIfAbsent(c.start() + ":" + c.end(), c);
                    }
                }
            }
            if (out.isEmpty()) {
                for (TaskSlot c : conditions) {
                    out.putIfAbsent(c.start() + ":" + c.end(), c);
                }
            }
            return List.copyOf(out.values());
        }

        /** Whether the words name an action of this effect at all, said or ruled out (build order step 115). */
        public boolean names(Clause.Effect effect) {
            return moods.containsKey(effect) || onlyNegatedEffects.contains(effect);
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
    /** The most small words between a phrase's word and the value that stands inside it ("on the ticket T-0042"). */
    static final int MOST_TIE_WORDS = 3;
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

    /** The marks that end a sentence (build order step 68). */
    private static final Set<String> SENTENCE_ENDS = Set.of(".", "!", "?", ";");

    /**
     * One sentence of the words (build order step 68): the tokens it covers, whether it holds words and action words,
     * whether it is a question, where an embedded question in it starts, and the conditions it sets.
     */
    private static final class Sentence {
        final int from;
        final int to;
        boolean content;
        boolean action;
        boolean question;
        /** The token of an embedded question's word ("whether"), or -1: every action after it is asked about. */
        int askedFrom = -1;
        /** Each condition's tokens, from its word to where its text ends. */
        final List<int[]> conditions = new ArrayList<>();
        /** Whether it starts with a condition and holds nothing else, so the condition is on the whole message. */
        boolean dangling;

        Sentence(int from, int to) {
            this.from = from;
            this.to = to;
        }

        void askAfter(int k) {
            if (askedFrom < 0 || k < askedFrom) {
                askedFrom = k;
            }
        }
    }

    /** Of two moods of one effect's words, the one the effect is asked with: outright, then on a condition. */
    static Clause.Mood stronger(Clause.Mood a, Clause.Mood b) {
        if (a == Clause.Mood.PLAIN || b == Clause.Mood.PLAIN) {
            return Clause.Mood.PLAIN;
        }
        if (a == Clause.Mood.CONDITION || b == Clause.Mood.CONDITION) {
            return Clause.Mood.CONDITION;
        }
        return Clause.Mood.QUESTION;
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
     * Reads the person's words for what they asked not to be done, the values they left out, and how each action was
     * asked: outright, as a question or on a condition.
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
        private final List<Sentence> sentences = new ArrayList<>();
        private int[] sentenceOf;
        private boolean[] openingNegator;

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
            readSentences();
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
                if (openingNegator[i]) {
                    // "don't we have BA117?", "can't you rebook it?": the question's or the request's own word.
                    int opening = match(grammar.negators(), i);
                    i += Math.max(1, opening) - 1;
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
            for (ActionHit h : group) {
                for (int m = h.from(); m < h.to(); m++) {
                    if (valueAt[m] != null) {
                        ruleOut(valueAt[m], keys, targets); // a value inside the action's own phrase (step 115)
                        m = valueAt[m].to - 1;
                    }
                }
            }
            for (int m = q; m < end; m++) {
                Occurrence o = valueAt[m];
                if (o != null) {
                    ruleOut(o, keys, targets);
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

        /** A value an action that is not to be done names: ruled out for that action, once. */
        private void ruleOut(Occurrence o, Set<String> keys, List<TaskTarget> targets) {
            o.negated = true;
            Value v = values.get(o.value);
            if (keys.add(v.key())) {
                targets.add(target(v, o));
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

        // ── Questions and conditions (build order step 68) ───────────────────────────────────────────────

        /** Splits the tokens into sentences and reads each one's mood. */
        private void readSentences() {
            int n = tokens.size();
            sentenceOf = new int[n];
            openingNegator = new boolean[n];
            int start = 0;
            for (int k = 0; k < n; k++) {
                // A run of end marks ("?!") stays with the sentence it ends.
                if (sentenceEnd(k) && (k + 1 >= n || !sentenceEnd(k + 1))) {
                    addSentence(start, k + 1);
                    start = k + 1;
                }
            }
            if (start < n) {
                addSentence(start, n);
            }
        }

        private boolean sentenceEnd(int k) {
            Token t = tokens.get(k);
            return t.type() == Type.PUNCT && SENTENCE_ENDS.contains(t.text());
        }

        private void addSentence(int from, int to) {
            Sentence s = new Sentence(from, to);
            for (int k = from; k < to; k++) {
                sentenceOf[k] = sentences.size();
                if (tokens.get(k).type() != Type.PUNCT) {
                    s.content = true;
                }
                if (actionAt[k] != null) {
                    s.action = true;
                }
            }
            sentences.add(s);
            if (!s.content) {
                return;
            }
            boolean mark = false;
            for (int k = to - 1; k >= from && sentenceEnd(k); k--) {
                mark |= tokens.get(k).text().equals("?");
            }
            int o = opener(from, to);
            boolean polite = false;
            boolean opens = false;
            if (o >= 0 && valueAt[o] == null && tokens.get(o).type() == Type.WORD) {
                String w = tokens.get(o).text();
                int next = o + 1 < to && tokens.get(o + 1).type() != Type.PUNCT ? o + 1 : -1;
                if (grammar.politeOpener(w)) {
                    polite = true;
                } else if (grammar.requestModal(w) && next >= 0 && valueAt[next] == null
                        && grammar.addressee(tokens.get(next).text())) {
                    polite = true; // "can you rebook it?": asks for it
                } else if (grammar.questionWord(w)) {
                    // "when" is also a condition word: "when did we rebook?" asks, "when it's late, rebook" doesn't.
                    opens = match(grammar.conditions(), o) == 0
                            || next >= 0 && valueAt[next] == null && auxiliary(tokens.get(next).text());
                } else if (grammar.questionAuxiliary(w)) {
                    opens = next >= 0 && actionAt[next] == null; // "did we rebook", not "must rebook"
                } else if (grammar.subjectAuxiliary(w)) {
                    opens = next >= 0 && subjectAt(next); // "do we have", not "do rebook" or "don't rebook"
                }
                if ((opens || polite) && next >= 0 && match(grammar.negators(), o) > 0 && subjectAt(next)) {
                    openingNegator[o] = true;
                }
            }
            s.question = opens || mark && !polite;
            for (int k = Math.max(from, o); o >= 0 && k < to; k++) {
                if (tokens.get(k).type() != Type.WORD || valueAt[k] != null) {
                    continue;
                }
                int e = match(grammar.embeddedQuestions(), k);
                if (e > 0) {
                    s.askAfter(k); // "check whether we rebooked": asked about
                    k += e - 1;
                    continue;
                }
                int c = match(grammar.conditions(), k);
                if (c == 0) {
                    continue;
                }
                if (k == o && opens) {
                    k += c - 1; // "when did we rebook?": the question's own word
                    continue;
                }
                if (askingBefore(k)) {
                    s.askAfter(k); // "check if we rebooked": asked about, no condition
                    k += c - 1;
                    continue;
                }
                int after = k + c;
                if (after >= to || tokens.get(after).type() == Type.PUNCT) {
                    k += c - 1; // "do it once.": no condition
                    continue;
                }
                int end = conditionEnd(after, to);
                s.conditions.add(new int[]{k, end});
                if (k == o && !s.action && end >= lastContent(from, to) + 1) {
                    s.dangling = true; // "Only if the gate changes.": on the whole message
                }
                k = end - 1;
            }
        }

        /** The first token of a sentence past lead-ins and punctuation, or -1. */
        private int opener(int from, int to) {
            int k = from;
            while (k < to) {
                if (tokens.get(k).type() == Type.PUNCT) {
                    k++;
                    continue;
                }
                int lead = valueAt[k] == null ? match(grammar.leadIns(), k) : 0;
                if (lead > 0) {
                    k += lead;
                    continue;
                }
                return k;
            }
            return -1;
        }

        private int lastContent(int from, int to) {
            for (int k = to - 1; k >= from; k--) {
                if (tokens.get(k).type() != Type.PUNCT) {
                    return k;
                }
            }
            return from;
        }

        private boolean auxiliary(String word) {
            return grammar.questionAuxiliary(word) || grammar.subjectAuxiliary(word);
        }

        /** Whether token k may be the subject of a question: a subject word, a value or a name. */
        private boolean subjectAt(int k) {
            Token t = tokens.get(k);
            if (valueAt[k] != null) {
                return true;
            }
            if (t.type() != Type.WORD || actionAt[k] != null) {
                return false;
            }
            if (grammar.subject(t.text())) {
                return true;
            }
            if (grammar.moodWord(t.text()) || grammar.notName(t.text())) {
                return false;
            }
            String raw = t.raw();
            return Character.isUpperCase(raw.codePointAt(0)) || raw.chars().anyMatch(Character::isDigit);
        }

        /** Whether an asking word ends right before token k ("check if", "not sure when"). */
        private boolean askingBefore(int k) {
            for (List<String> p : grammar.askingWords()) {
                int from = k - p.size();
                if (from >= 0 && matchesAt(p, from)) {
                    return true;
                }
            }
            return false;
        }

        /**
         * Where a condition's text that starts before token after ends (exclusive): at punctuation, a condition end
         * word, another condition word, a list word before an action word, the sentence's end, or after the grammar's
         * condition reach in words.
         */
        private int conditionEnd(int after, int to) {
            int m = after;
            int counted = 0;
            while (m < to && counted < grammar.conditionReach()) {
                Token t = tokens.get(m);
                if (t.type() == Type.PUNCT) {
                    break;
                }
                if (valueAt[m] != null) {
                    counted++;
                    m = Math.min(to, Math.max(m + 1, valueAt[m].to));
                    continue;
                }
                if (t.type() == Type.WORD && (match(grammar.conditionEnds(), m) > 0
                        || match(grammar.conditions(), m) > 0
                        || grammar.listWord(t.text()) && actionFollows(m + 1, to))) {
                    break;
                }
                counted++;
                m++;
            }
            return m;
        }

        /** Whether an action word comes next, past fillers. */
        private boolean actionFollows(int k, int to) {
            for (int m = k; m < to; m++) {
                Token t = tokens.get(m);
                if (actionAt[m] != null && valueAt[m] == null) {
                    return true;
                }
                if (t.type() != Type.WORD || !grammar.filler(t.text())) {
                    return false;
                }
            }
            return false;
        }

        /** A condition's text as written, cut to what a part keeps. */
        private TaskSlot condition(int[] span) {
            int start = tokens.get(span[0]).start();
            int end = tokens.get(span[1] - 1).end();
            String text = words.substring(start, end).strip();
            if (text.length() > Clause.MOST_CONDITION_CHARS) {
                int cut = text.lastIndexOf(' ', Clause.MOST_CONDITION_CHARS - 1);
                text = text.substring(0, cut > 0 ? cut : Clause.MOST_CONDITION_CHARS - 1).strip() + "\u2026";
            }
            return new TaskSlot(text, start, end);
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

        /**
         * Where each action word of the door's pack is used, longest first, outside the values; a phrase also where the
         * value it is about stands inside it (build order step 115).
         */
        private void markActions(List<ActionWord> actions) {
            List<ActionWord> sorted = new ArrayList<>(actions);
            sorted.removeIf(a -> a == null || a.phrase().isEmpty() || a.effect() == null);
            sorted.sort(Comparator.comparingInt((ActionWord a) -> a.phrase().split(" ").length).reversed()
                    .thenComparing(ActionWord::phrase));
            for (ActionWord a : sorted) {
                List<String> phrase = List.of(a.phrase().split(" "));
                for (int k = 0; k + phrase.size() <= tokens.size(); k++) {
                    int to = matchesAt(phrase, k) ? k + phrase.size() : splitEnd(a, phrase, k);
                    if (to < 0) {
                        continue;
                    }
                    boolean free = true;
                    for (int m = k; m < to; m++) {
                        free &= actionAt[m] == null;
                    }
                    if (free) {
                        ActionHit hit = new ActionHit(a, k, to);
                        for (int m = k; m < to; m++) {
                            if (valueAt[m] == null) {
                                actionAt[m] = hit;
                            }
                        }
                    }
                }
            }
        }

        /**
         * Build order step 115: where a phrase that starts at token i ends (exclusive) when the value it is about
         * stands inside it ("let the crew on BA117 know" for "let the crew know"), or -1. Between two of its words may
         * stand only small words that tie a value to what comes before it ("on", "for the") and the door's own words
         * for its values ("flight"), then one value. Every word of the phrase must be there, in order, so half a phrase
         * never counts. A direction's words are read whole only, as the reader's check of the person's words reads them.
         */
        private int splitEnd(ActionWord a, List<String> phrase, int i) {
            if (a.direction() != null) {
                return -1;
            }
            for (int p = 1; p < phrase.size() && matchesAt(phrase.subList(0, p), i); p++) {
                int g = i + p;
                while (g < tokens.size() && valueAt[g] == null && g - i - p < MOST_TIE_WORDS && ties(tokens.get(g))) {
                    g++;
                }
                if (g < tokens.size() && valueAt[g] != null
                        && matchesAt(phrase.subList(p, phrase.size()), valueAt[g].to)) {
                    return valueAt[g].to + phrase.size() - p;
                }
            }
            return -1;
        }

        private boolean ties(Token t) {
            return t.type() == Type.WORD
                    && (grammar.filler(t.text()) || kind != null && kind.nouns().contains(t.text()));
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
            return moods(new Result(negated, List.copyOf(excluded.values()), negatedOnly, readNegated, saidNot, drops,
                    false));
        }

        /** What the negation part found, with how each action was asked (build order step 68). */
        private Result moods(Result negation) {
            List<TaskSlot> all = new ArrayList<>();
            List<TaskSlot> wide = new ArrayList<>();
            boolean anyCondition = false;
            boolean allQuestions = true;
            boolean anyContent = false;
            for (Sentence s : sentences) {
                for (int[] span : s.conditions) {
                    TaskSlot c = condition(span);
                    all.add(c);
                    if (s.dangling) {
                        wide.add(c);
                    }
                }
                anyCondition |= !s.conditions.isEmpty();
                if (s.content) {
                    anyContent = true;
                    allQuestions &= s.question || s.askedFrom >= 0;
                }
            }
            Clause.Mood message = anyContent && allQuestions ? Clause.Mood.QUESTION
                    : anyCondition ? Clause.Mood.CONDITION : Clause.Mood.PLAIN;

            Map<Clause.Effect, Clause.Mood> moods = new LinkedHashMap<>();
            Map<String, MoodAction> actions = new LinkedHashMap<>();
            List<Integer> split = new ArrayList<>();
            for (int k = 0; k < tokens.size(); k++) {
                ActionHit h = actionAt[k];
                if (h != null && h.from() == k && valueInside(h)) {
                    split.add(tokens.get(k).start());
                }
                if (h == null || h.from() != k || negatedWord[k] || valueAt[k] != null) {
                    continue;
                }
                Sentence s = sentences.get(sentenceOf[k]);
                Clause.Mood mood = s.question || s.askedFrom >= 0 && k > s.askedFrom ? Clause.Mood.QUESTION
                        : !s.conditions.isEmpty() || !wide.isEmpty() ? Clause.Mood.CONDITION : Clause.Mood.PLAIN;
                Clause.Effect effect = h.word().effect();
                moods.merge(effect, mood, ClauseScanner::stronger);
                if (mood == Clause.Mood.PLAIN) {
                    continue;
                }
                List<TaskSlot> on = new ArrayList<>();
                if (mood == Clause.Mood.CONDITION) {
                    Map<String, TaskSlot> each = new LinkedHashMap<>();
                    for (int[] span : s.conditions) {
                        TaskSlot c = condition(span);
                        each.putIfAbsent(c.start() + ":" + c.end(), c);
                    }
                    for (TaskSlot c : wide) {
                        each.putIfAbsent(c.start() + ":" + c.end(), c);
                    }
                    on.addAll(each.values());
                }
                ActionWord w = h.word();
                TaskSlot direction = effect == Clause.Effect.CHANGE && w.direction() != null
                        ? new TaskSlot(w.direction(), tokens.get(h.from()).start(), tokens.get(h.to() - 1).end())
                        : null;
                List<TaskTarget> targets = sentenceValues(s, negation.excludedKeys());
                MoodAction a = new MoodAction(w.action(), effect, mood, direction, targets, on);
                actions.putIfAbsent(effect + "\u0000" + mood + "\u0000" + (direction == null ? "" : direction.value())
                        + "\u0000" + targets.stream().map(TaskTarget::value).sorted().toList() + "\u0000"
                        + on.stream().map(c -> c.start() + ":" + c.end()).toList(), a);
            }
            if (!actions.isEmpty()) {
                drops.add("mood: some actions were only asked about or asked on a condition");
            }
            // A value named only where the person asked about something is read, never changed or sent for that.
            Set<String> asked = new LinkedHashSet<>();
            Set<String> questioned = new LinkedHashSet<>();
            for (Occurrence o : occurrences) {
                if (o.excluded || o.negated) {
                    continue;
                }
                Sentence s = sentences.get(sentenceOf[o.from]);
                String key = values.get(o.value).key();
                if (s.question || s.askedFrom >= 0 && o.from > s.askedFrom) {
                    questioned.add(key);
                } else {
                    asked.add(key);
                }
            }
            questioned.removeAll(asked);
            questioned.removeAll(negation.excludedKeys());
            return new Result(negation.negated(), negation.excluded(), negation.negatedOnly(),
                    negation.readNegated(), negation.onlyNegatedEffects(), drops, false, moods,
                    List.copyOf(actions.values()), message, all, questioned, split);
        }

        private boolean valueInside(ActionHit h) {
            for (int m = h.from(); m < h.to(); m++) {
                if (valueAt[m] != null) {
                    return true;
                }
            }
            return false;
        }

        /**
         * The request reader's values named in a sentence, each once, outside what is ruled out there; a value left out
         * anywhere in the message is in no part at all.
         */
        private List<TaskTarget> sentenceValues(Sentence s, Set<String> left) {
            List<TaskTarget> out = new ArrayList<>();
            Set<String> keys = new LinkedHashSet<>();
            for (Occurrence o : occurrences) {
                if (o.excluded || o.negated || o.from < s.from || o.from >= s.to) {
                    continue;
                }
                Value v = values.get(o.value);
                if (!left.contains(v.key()) && keys.add(v.key())) {
                    out.add(target(v, o));
                }
            }
            return out;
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
