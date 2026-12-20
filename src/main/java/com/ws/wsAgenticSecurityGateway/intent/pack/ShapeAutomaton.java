package com.ws.wsAgenticSecurityGateway.intent.pack;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * A kind's shape as an automaton (build order step 46), so the config pack validator can tell whether two kinds can be
 * read from the same text, and give an example when they can.
 *
 * <p>A shape must be a short pattern from a small, safe set, so what it means can be worked out exactly and reading a
 * value with it can never be slow: plain ASCII, anchored with {@code ^} and {@code $}, made of characters, character
 * classes ({@code [A-Z0-9]}, {@code [^@]}), the classes {@code \d \w \s} and their opposites, escaped punctuation, any
 * character ({@code .}), groups ({@code (...)}, {@code (?:...)}), alternatives ({@code |}) and greedy repeats
 * ({@code ? * + {n} {n,} {n,m}}, at most {@value #MAX_REPEAT} times). A repeat without an end may only repeat one
 * character or class. Everything else is refused with the reason: back-references, looking ahead or behind, flags,
 * lazy or possessive repeats, word or text boundaries, Unicode classes, a repeat of a repeat, and shapes that match an
 * empty value or are too large to check.
 *
 * <p>Within that set a shape is a regular language, read the same way by Java's own patterns, so the automaton here is
 * exact: two shapes overlap exactly when some text matches both. A kind read in capitals matches the text whose ASCII
 * letters, put in capitals, match its shape.
 */
final class ShapeAutomaton {

    /** The most times a repeat may repeat. */
    static final int MAX_REPEAT = 100;
    /** The most states one shape may need, so checking a pack stays quick. */
    static final int MAX_STATES = 2_000;
    /** The most pairs of states one overlap check looks at before it gives up (and says it couldn't tell). */
    static final int MAX_PAIRS = 400_000;
    /** The longest example an overlap check gives. */
    static final int MAX_EXAMPLE = 60;

    private static final int MAX_CODE_POINT = Character.MAX_CODE_POINT;

    /** A shape outside the safe set: the message says why, in plain words. */
    static final class Unsafe extends IllegalArgumentException {
        Unsafe(String why) {
            super(why);
        }
    }

    // ── Character sets: sorted, disjoint, closed ranges ─────────────────────────────────────────────────

    /** A set of characters as sorted, disjoint, closed ranges of code points: lo0, hi0, lo1, hi1, ... */
    record CharSet(int[] ranges) {

        static final CharSet EMPTY = new CharSet(new int[0]);
        static final CharSet ALL = new CharSet(new int[]{0, MAX_CODE_POINT});
        static final CharSet DIGITS = range('0', '9');
        static final CharSet WORD = of(new int[]{'0', '9', 'A', 'Z', '_', '_', 'a', 'z'});
        static final CharSet SPACE = of(new int[]{'\t', '\r', ' ', ' '}); // \t \n \x0B \f \r and space
        /** What {@code .} matches: anything but the line ends Java's patterns know. */
        static final CharSet DOT = of(new int[]{'\n', '\n', '\r', '\r', 0x85, 0x85, 0x2028, 0x2029}).complement();
        static final CharSet UPPER = range('A', 'Z');
        static final CharSet LOWER = range('a', 'z');

        static CharSet range(int lo, int hi) {
            return new CharSet(new int[]{lo, hi});
        }

        static CharSet single(int c) {
            return range(c, c);
        }

        /** Normalises any list of ranges (each lo <= hi) into sorted, disjoint ranges. */
        static CharSet of(int[] raw) {
            int n = raw.length / 2;
            int[][] pairs = new int[n][];
            for (int i = 0; i < n; i++) {
                pairs[i] = new int[]{raw[2 * i], raw[2 * i + 1]};
            }
            Arrays.sort(pairs, (a, b) -> Integer.compare(a[0], b[0]));
            List<int[]> out = new ArrayList<>();
            for (int[] p : pairs) {
                if (!out.isEmpty() && p[0] <= out.get(out.size() - 1)[1] + 1) {
                    int[] last = out.get(out.size() - 1);
                    last[1] = Math.max(last[1], p[1]);
                } else {
                    out.add(new int[]{p[0], p[1]});
                }
            }
            int[] flat = new int[out.size() * 2];
            for (int i = 0; i < out.size(); i++) {
                flat[2 * i] = out.get(i)[0];
                flat[2 * i + 1] = out.get(i)[1];
            }
            return new CharSet(flat);
        }

        boolean isEmpty() {
            return ranges.length == 0;
        }

        CharSet union(CharSet o) {
            int[] both = Arrays.copyOf(ranges, ranges.length + o.ranges.length);
            System.arraycopy(o.ranges, 0, both, ranges.length, o.ranges.length);
            return of(both);
        }

        CharSet complement() {
            List<Integer> out = new ArrayList<>();
            int next = 0;
            for (int i = 0; i < ranges.length; i += 2) {
                if (ranges[i] > next) {
                    out.add(next);
                    out.add(ranges[i] - 1);
                }
                next = ranges[i + 1] + 1;
            }
            if (next <= MAX_CODE_POINT) {
                out.add(next);
                out.add(MAX_CODE_POINT);
            }
            return new CharSet(out.stream().mapToInt(Integer::intValue).toArray());
        }

        CharSet intersect(CharSet o) {
            List<Integer> out = new ArrayList<>();
            int i = 0;
            int j = 0;
            while (i < ranges.length && j < o.ranges.length) {
                int lo = Math.max(ranges[i], o.ranges[j]);
                int hi = Math.min(ranges[i + 1], o.ranges[j + 1]);
                if (lo <= hi) {
                    out.add(lo);
                    out.add(hi);
                }
                if (ranges[i + 1] < o.ranges[j + 1]) {
                    i += 2;
                } else {
                    j += 2;
                }
            }
            return new CharSet(out.stream().mapToInt(Integer::intValue).toArray());
        }

        CharSet minus(CharSet o) {
            return intersect(o.complement());
        }

        boolean contains(int c) {
            for (int i = 0; i < ranges.length; i += 2) {
                if (c >= ranges[i] && c <= ranges[i + 1]) {
                    return true;
                }
            }
            return false;
        }

        /** The characters whose capital (for ASCII letters) is in this set: what a kind read in capitals accepts. */
        CharSet readInCapitals() {
            CharSet upper = intersect(UPPER);
            int[] lowered = upper.ranges.clone();
            for (int k = 0; k < lowered.length; k++) {
                lowered[k] = lowered[k] + ('a' - 'A');
            }
            return minus(LOWER).union(new CharSet(lowered));
        }

        /** One character of the set for an example: a capital, a small letter or a digit when there is one. */
        int pick() {
            for (CharSet nice : new CharSet[]{UPPER, LOWER, DIGITS}) {
                CharSet both = intersect(nice);
                if (!both.isEmpty()) {
                    return both.ranges[0];
                }
            }
            CharSet printable = intersect(range(0x21, 0x7E));
            return printable.isEmpty() ? ranges[0] : printable.ranges[0];
        }

        @Override
        public boolean equals(Object o) {
            return o instanceof CharSet c && Arrays.equals(ranges, c.ranges);
        }

        @Override
        public int hashCode() {
            return Arrays.hashCode(ranges);
        }

        @Override
        public String toString() {
            return Arrays.toString(ranges);
        }
    }

    // ── The pattern, read into a tree ───────────────────────────────────────────────────────────────────

    sealed interface Node permits Chars, Seq, Alt, Rep {
    }

    record Chars(CharSet set) implements Node {
    }

    record Seq(List<Node> parts) implements Node {
    }

    record Alt(List<Node> options) implements Node {
    }

    /** A repeat: max -1 for no end. */
    record Rep(Node of, int min, int max) implements Node {
    }

    private static final class Parser {
        private final String s;
        private int at;

        Parser(String s) {
            this.s = s;
        }

        Node parse() {
            Node n = alt();
            if (at < s.length()) {
                // Only a ")" with no "(" stops the reading early.
                throw new Unsafe("has a \")\" with no \"(\"");
            }
            return n;
        }

        private boolean more() {
            return at < s.length();
        }

        private char peek() {
            return s.charAt(at);
        }

        private Node alt() {
            List<Node> options = new ArrayList<>();
            options.add(seq());
            while (more() && peek() == '|') {
                at++;
                options.add(seq());
            }
            return options.size() == 1 ? options.get(0) : new Alt(options);
        }

        private Node seq() {
            List<Node> parts = new ArrayList<>();
            while (more() && peek() != '|' && peek() != ')') {
                parts.add(repeat());
            }
            return parts.size() == 1 ? parts.get(0) : new Seq(parts);
        }

        private Node repeat() {
            Node atom = atom();
            if (!more()) {
                return atom;
            }
            int min;
            int max;
            char c = peek();
            if (c == '?') {
                min = 0;
                max = 1;
                at++;
            } else if (c == '*') {
                min = 0;
                max = -1;
                at++;
            } else if (c == '+') {
                min = 1;
                max = -1;
                at++;
            } else if (c == '{') {
                int[] b = bounds();
                min = b[0];
                max = b[1];
            } else {
                return atom;
            }
            if (more() && (peek() == '?' || peek() == '+')) {
                throw new Unsafe("uses a lazy or possessive repeat");
            }
            if (more() && (peek() == '*' || peek() == '{')) {
                throw new Unsafe("repeats a repeat");
            }
            return new Rep(atom, min, max);
        }

        /** {n}, {n,} or {n,m}, at the "{". */
        private int[] bounds() {
            int close = s.indexOf('}', at);
            if (close < 0) {
                throw new Unsafe("has a \"{\" that isn't a repeat");
            }
            String inside = s.substring(at + 1, close);
            if (!inside.matches("\\d{1,3}(,\\d{0,3})?")) {
                throw new Unsafe("has a \"{\" that isn't a repeat");
            }
            at = close + 1;
            int comma = inside.indexOf(',');
            int min = Integer.parseInt(comma < 0 ? inside : inside.substring(0, comma));
            int max = comma < 0 ? min : (comma == inside.length() - 1 ? -1
                    : Integer.parseInt(inside.substring(comma + 1)));
            if (min > MAX_REPEAT || max > MAX_REPEAT) {
                throw new Unsafe("repeats more than " + MAX_REPEAT + " times");
            }
            if (max >= 0 && max < min) {
                throw new Unsafe("has a repeat whose most is below its least");
            }
            return new int[]{min, max};
        }

        private Node atom() {
            char c = peek();
            switch (c) {
                case '(' -> {
                    at++;
                    if (more() && peek() == '?') {
                        if (at + 1 < s.length() && s.charAt(at + 1) == ':') {
                            at += 2;
                        } else {
                            throw new Unsafe("looks ahead or behind, names a group or sets flags");
                        }
                    }
                    Node inside = alt();
                    if (!more() || peek() != ')') {
                        throw new Unsafe("has a \"(\" with no \")\"");
                    }
                    at++;
                    return inside;
                }
                case '[' -> {
                    at++;
                    return new Chars(charClass());
                }
                case '\\' -> {
                    at++;
                    return new Chars(escape(false));
                }
                case '.' -> {
                    at++;
                    return new Chars(CharSet.DOT);
                }
                case '^', '$' -> throw new Unsafe("has an anchor inside it; only its start and end may have one");
                case '*', '+', '?', '{' -> throw new Unsafe("has a repeat with nothing before it to repeat");
                default -> {
                    at++;
                    return new Chars(CharSet.single(c));
                }
            }
        }

        /** After "[": the class up to its "]". */
        private CharSet charClass() {
            boolean negate = more() && peek() == '^';
            if (negate) {
                at++;
            }
            CharSet set = CharSet.EMPTY;
            boolean first = true;
            while (true) {
                if (!more()) {
                    throw new Unsafe("has a \"[\" with no \"]\"");
                }
                char c = peek();
                if (c == ']' && !first) {
                    at++;
                    break;
                }
                if (c == ']') {
                    throw new Unsafe("has an empty character class");
                }
                if (c == '[') {
                    throw new Unsafe("has a class inside a class");
                }
                if (c == '&' && at + 1 < s.length() && s.charAt(at + 1) == '&') {
                    throw new Unsafe("joins classes with \"&&\"");
                }
                first = false;
                int lo;
                if (c == '\\') {
                    at++;
                    CharSet e = escape(true);
                    if (e.ranges().length != 2 || e.ranges()[0] != e.ranges()[1]) {
                        set = set.union(e); // \d, \w, \s and their opposites can't start a range
                        continue;
                    }
                    lo = e.ranges()[0];
                } else {
                    lo = c;
                    at++;
                }
                if (more() && peek() == '-' && at + 1 < s.length() && s.charAt(at + 1) != ']') {
                    at++;
                    int hi;
                    if (peek() == '\\') {
                        at++;
                        CharSet e = escape(true);
                        if (e.ranges().length != 2 || e.ranges()[0] != e.ranges()[1]) {
                            throw new Unsafe("has a range that ends in a class");
                        }
                        hi = e.ranges()[0];
                    } else if (peek() == '[') {
                        throw new Unsafe("has a class inside a class");
                    } else {
                        hi = peek();
                        at++;
                    }
                    if (hi < lo) {
                        throw new Unsafe("has a range that runs backwards");
                    }
                    set = set.union(CharSet.range(lo, hi));
                } else {
                    set = set.union(CharSet.single(lo));
                }
            }
            if (set.isEmpty()) {
                throw new Unsafe("has an empty character class");
            }
            return negate ? set.complement() : set;
        }

        /** After "\": what the escape stands for. */
        private CharSet escape(boolean inClass) {
            if (!more()) {
                throw new Unsafe("ends with a lone \"\\\"");
            }
            char c = peek();
            at++;
            switch (c) {
                case 'd' -> {
                    return CharSet.DIGITS;
                }
                case 'D' -> {
                    return CharSet.DIGITS.complement();
                }
                case 'w' -> {
                    return CharSet.WORD;
                }
                case 'W' -> {
                    return CharSet.WORD.complement();
                }
                case 's' -> {
                    return CharSet.SPACE;
                }
                case 'S' -> {
                    return CharSet.SPACE.complement();
                }
                case 'b', 'B', 'A', 'z', 'Z', 'G' -> throw new Unsafe("uses a word or text boundary");
                case 'k', '1', '2', '3', '4', '5', '6', '7', '8', '9' -> throw new Unsafe("uses a back-reference");
                case 'p', 'P' -> throw new Unsafe("uses a Unicode class");
                case 'Q', 'E' -> throw new Unsafe("quotes text with \\Q and \\E");
                default -> {
                    if (Character.isLetterOrDigit(c)) {
                        throw new Unsafe("uses the special code \\" + c);
                    }
                    return CharSet.single(c); // escaped punctuation stands for itself
                }
            }
        }
    }

    /**
     * Reads a shape, refusing anything outside the safe set.
     *
     * @throws Unsafe with why, in plain words
     */
    static Node parse(String shape) {
        if (shape == null || shape.length() < 2 || shape.charAt(0) != '^' || !endsWithAnchor(shape)) {
            throw new Unsafe("must start with ^ and end with $");
        }
        for (int i = 0; i < shape.length(); i++) {
            char c = shape.charAt(i);
            if (c < 0x20 || c > 0x7E) {
                throw new Unsafe("may use only plain letters, digits, spaces and punctuation");
            }
        }
        Node tree = new Parser(shape.substring(1, shape.length() - 1)).parse();
        checkRepeats(tree, false);
        return tree;
    }

    /** True when the shape's last "$" isn't escaped (an even number of backslashes before it). */
    private static boolean endsWithAnchor(String shape) {
        if (shape.charAt(shape.length() - 1) != '$') {
            return false;
        }
        int slashes = 0;
        for (int i = shape.length() - 2; i >= 0 && shape.charAt(i) == '\\'; i--) {
            slashes++;
        }
        return slashes % 2 == 0;
    }

    /** A repeat without an end may only repeat one character or class (no slow backtracking). */
    private static void checkRepeats(Node n, boolean insideEndless) {
        if (n instanceof Seq s) {
            s.parts().forEach(p -> checkRepeats(p, insideEndless));
        } else if (n instanceof Alt a) {
            a.options().forEach(o -> checkRepeats(o, insideEndless));
        } else if (n instanceof Rep r) {
            if (r.max() < 0 && !(r.of() instanceof Chars)) {
                throw new Unsafe("repeats a group without end, which can make reading a value very slow; "
                        + "repeat one character or class instead");
            }
            checkRepeats(r.of(), insideEndless || r.max() < 0);
        }
    }

    // ── The automaton ───────────────────────────────────────────────────────────────────────────────────

    /** Edges: for each state, pairs of (set index or -1 for an empty move, next state). */
    private final List<int[]> edges = new ArrayList<>();
    private final List<CharSet> sets = new ArrayList<>();
    private final int start;
    private final int accept;
    private int[][] closures;
    private int[][] moves; // per state: the character edges of its closure, as (set index, next state) pairs

    private ShapeAutomaton(Node tree, boolean capitals) {
        int[] frag = build(tree, capitals);
        this.start = frag[0];
        this.accept = frag[1];
        index();
    }

    /**
     * A code's written values (build order step 61): the base shape with its separators anywhere between two of its
     * characters, never first or last, as many in a row as written. Three copies of the base states: nothing read yet,
     * last read a character of the shape, last read a separator. A character of the shape moves to the second copy, a
     * separator from the second or third to the third, and only the second copy ends a value. A separator is never a
     * character of the shape: the kind's values have them taken out before the shape is read.
     */
    private ShapeAutomaton(ShapeAutomaton base, CharSet separators) {
        int n = base.edges.size();
        for (int k = 0; k < 3 * n; k++) {
            edges.add(new int[0]);
        }
        int sep = set(separators);
        for (int layer = 0; layer < 3; layer++) {
            for (int q = 0; q < n; q++) {
                int[] es = base.edges.get(q);
                for (int k = 0; k < es.length; k += 2) {
                    if (es[k] < 0) {
                        edge(layer * n + q, -1, layer * n + es[k + 1]);
                    } else {
                        CharSet own = base.sets.get(es[k]).minus(separators);
                        if (!own.isEmpty()) {
                            edge(layer * n + q, set(own), n + es[k + 1]);
                        }
                    }
                }
                if (layer > 0) {
                    edge(layer * n + q, sep, 2 * n + q);
                }
            }
        }
        if (edges.size() > MAX_STATES * 3) {
            throw new Unsafe("is too large to check; keep it shorter");
        }
        this.start = base.start;
        this.accept = n + base.accept;
        index();
    }

    /** The automaton of a shape. Read in capitals: ASCII letters put in capitals before the shape is applied. */
    static ShapeAutomaton of(String shape, boolean capitals) {
        ShapeAutomaton a = new ShapeAutomaton(parse(shape), capitals);
        if (a.acceptsEmpty()) {
            throw new Unsafe("can match an empty value");
        }
        return a;
    }

    /** The automaton of a shape already known to be safe (the gateway's own formats). */
    static ShapeAutomaton ofTrusted(String shape) {
        return new ShapeAutomaton(parse(shape), false);
    }

    /** The automaton of one of the gateway's own formats, read in capitals when its values are. */
    static ShapeAutomaton ofTrusted(String shape, boolean capitals) {
        return new ShapeAutomaton(parse(shape), capitals);
    }

    /**
     * What people write for a code (build order step 61): its shape, read in capitals when the kind is, with its
     * separators (characters of {@code separators}) allowed between its characters.
     */
    static ShapeAutomaton written(String shape, boolean capitals, String separators) {
        ShapeAutomaton base = of(shape, capitals);
        if (separators == null || separators.isEmpty()) {
            return base;
        }
        int[] raw = new int[separators.length() * 2];
        for (int i = 0; i < separators.length(); i++) {
            raw[2 * i] = separators.charAt(i);
            raw[2 * i + 1] = separators.charAt(i);
        }
        return new ShapeAutomaton(base, CharSet.of(raw));
    }

    /**
     * The characters every value starts with (build order step 61), up to {@code most}: a capital stands for itself
     * and its small letter when both may come next. Empty when values start differently.
     */
    String commonPrefix(int most) {
        StringBuilder sb = new StringBuilder();
        int[] now = closures[start];
        while (sb.length() < most) {
            CharSet next = CharSet.EMPTY;
            for (int q : now) {
                if (q == accept) {
                    return sb.toString(); // a value may end here, so what follows isn't in every value
                }
            }
            List<Integer> to = new ArrayList<>();
            for (int q : now) {
                int[] m = moves[q];
                for (int k = 0; k < m.length; k += 2) {
                    next = next.union(sets.get(m[k]));
                    to.add(m[k + 1]);
                }
            }
            int c = oneLetter(next);
            if (c < 0 || to.isEmpty()) {
                return sb.toString();
            }
            sb.appendCodePoint(c);
            boolean[] seen = new boolean[edges.size()];
            List<Integer> closed = new ArrayList<>();
            for (int t : to) {
                for (int x : closures[t]) {
                    if (!seen[x]) {
                        seen[x] = true;
                        closed.add(x);
                    }
                }
            }
            now = closed.stream().mapToInt(Integer::intValue).toArray();
        }
        return sb.toString();
    }

    /** The one character a set is (a capital for a capital and its small letter), or -1. */
    private static int oneLetter(CharSet s) {
        int[] r = s.ranges();
        if (r.length == 2 && r[0] == r[1]) {
            return r[0];
        }
        if (r.length == 4 && r[0] == r[1] && r[2] == r[3] && r[0] >= 'A' && r[0] <= 'Z' && r[2] == r[0] + ('a' - 'A')) {
            return r[0];
        }
        return -1;
    }

    private int state() {
        if (edges.size() >= MAX_STATES) {
            throw new Unsafe("is too large to check; keep it shorter");
        }
        edges.add(new int[0]);
        return edges.size() - 1;
    }

    private void edge(int from, int set, int to) {
        int[] old = edges.get(from);
        int[] grown = Arrays.copyOf(old, old.length + 2);
        grown[old.length] = set;
        grown[old.length + 1] = to;
        edges.set(from, grown);
    }

    private int set(CharSet s) {
        sets.add(s);
        return sets.size() - 1;
    }

    /** Builds a piece: its start and end state. */
    private int[] build(Node n, boolean capitals) {
        if (n instanceof Chars c) {
            int s = state();
            int e = state();
            edge(s, set(capitals ? c.set().readInCapitals() : c.set()), e);
            return new int[]{s, e};
        }
        if (n instanceof Seq q) {
            int s = state();
            int end = s;
            for (Node p : q.parts()) {
                int[] f = build(p, capitals);
                edge(end, -1, f[0]);
                end = f[1];
            }
            return new int[]{s, end};
        }
        if (n instanceof Alt a) {
            int s = state();
            int e = state();
            for (Node o : a.options()) {
                int[] f = build(o, capitals);
                edge(s, -1, f[0]);
                edge(f[1], -1, e);
            }
            return new int[]{s, e};
        }
        Rep r = (Rep) n;
        int s = state();
        int end = s;
        for (int i = 0; i < r.min(); i++) {
            int[] f = build(r.of(), capitals);
            edge(end, -1, f[0]);
            end = f[1];
        }
        if (r.max() < 0) {
            int loop = state();
            edge(end, -1, loop);
            int[] f = build(r.of(), capitals);
            edge(loop, -1, f[0]);
            edge(f[1], -1, loop);
            return new int[]{s, loop};
        }
        for (int i = r.min(); i < r.max(); i++) {
            int skip = state();
            int[] f = build(r.of(), capitals);
            edge(end, -1, f[0]);
            edge(end, -1, skip);
            edge(f[1], -1, skip);
            end = skip;
        }
        return new int[]{s, end};
    }

    private void index() {
        int n = edges.size();
        closures = new int[n][];
        moves = new int[n][];
        for (int q = 0; q < n; q++) {
            boolean[] seen = new boolean[n];
            ArrayDeque<Integer> todo = new ArrayDeque<>();
            todo.add(q);
            seen[q] = true;
            List<Integer> close = new ArrayList<>();
            List<Integer> move = new ArrayList<>();
            while (!todo.isEmpty()) {
                int x = todo.poll();
                close.add(x);
                int[] es = edges.get(x);
                for (int k = 0; k < es.length; k += 2) {
                    if (es[k] < 0) {
                        if (!seen[es[k + 1]]) {
                            seen[es[k + 1]] = true;
                            todo.add(es[k + 1]);
                        }
                    } else {
                        move.add(es[k]);
                        move.add(es[k + 1]);
                    }
                }
            }
            closures[q] = close.stream().mapToInt(Integer::intValue).toArray();
            moves[q] = move.stream().mapToInt(Integer::intValue).toArray();
        }
    }

    private boolean accepts(int q) {
        for (int x : closures[q]) {
            if (x == accept) {
                return true;
            }
        }
        return false;
    }

    boolean acceptsEmpty() {
        return accepts(start);
    }

    /** Whether this text matches (used by the tests to check the automaton against Java's own patterns). */
    boolean matches(String text) {
        boolean[] now = new boolean[edges.size()];
        now[start] = true;
        for (int i = 0; i < text.length(); ) {
            int c = text.codePointAt(i);
            i += Character.charCount(c);
            boolean[] next = new boolean[edges.size()];
            boolean any = false;
            for (int q = 0; q < now.length; q++) {
                if (!now[q]) {
                    continue;
                }
                int[] m = moves[q];
                for (int k = 0; k < m.length; k += 2) {
                    if (sets.get(m[k]).contains(c)) {
                        next[m[k + 1]] = true;
                        any = true;
                    }
                }
            }
            if (!any) {
                return false;
            }
            now = next;
        }
        for (int q = 0; q < now.length; q++) {
            if (now[q] && accepts(q)) {
                return true;
            }
        }
        return false;
    }

    /** The outcome of an overlap check: whether two shapes share a value, with the shortest such value. */
    record Overlap(boolean overlaps, String example, boolean gaveUp) {
    }

    /** Whether some text matches both automata, with the shortest such text as the example. */
    static Overlap overlap(ShapeAutomaton a, ShapeAutomaton b) {
        long key0 = pair(a.start, b.start);
        Map<Long, Long> from = new HashMap<>();
        Map<Long, Integer> via = new HashMap<>();
        from.put(key0, -1L);
        ArrayDeque<Long> todo = new ArrayDeque<>();
        todo.add(key0);
        while (!todo.isEmpty()) {
            long k = todo.poll();
            int p = (int) (k >>> 32);
            int q = (int) k;
            if (a.accepts(p) && b.accepts(q) && k != key0) {
                return new Overlap(true, example(k, from, via), false);
            }
            int[] ma = a.moves[p];
            int[] mb = b.moves[q];
            for (int i = 0; i < ma.length; i += 2) {
                CharSet sa = a.sets.get(ma[i]);
                for (int j = 0; j < mb.length; j += 2) {
                    long next = pair(ma[i + 1], mb[j + 1]);
                    if (from.containsKey(next)) {
                        continue;
                    }
                    CharSet both = sa.intersect(b.sets.get(mb[j]));
                    if (both.isEmpty()) {
                        continue;
                    }
                    from.put(next, k);
                    via.put(next, both.pick());
                    if (from.size() > MAX_PAIRS) {
                        return new Overlap(false, null, true);
                    }
                    todo.add(next);
                }
            }
        }
        return new Overlap(false, null, false);
    }

    private static long pair(int p, int q) {
        return ((long) p << 32) | (q & 0xFFFFFFFFL);
    }

    private static String example(long end, Map<Long, Long> from, Map<Long, Integer> via) {
        List<Integer> chars = new ArrayList<>();
        for (long k = end; from.get(k) != -1L; k = from.get(k)) {
            chars.add(via.get(k));
        }
        StringBuilder sb = new StringBuilder();
        for (int i = chars.size() - 1; i >= 0; i--) {
            sb.appendCodePoint(chars.get(i));
        }
        String s = sb.toString();
        return s.length() > MAX_EXAMPLE ? s.substring(0, MAX_EXAMPLE) + "..." : s;
    }

    /** How many states the shape needs. */
    int size() {
        return edges.size();
    }
}
