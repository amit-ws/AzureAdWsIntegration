package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.postprocessor.classifier.ValueShapes;
import com.ws.wsAgenticSecurityGateway.postprocessor.classifier.ValueShapes.Kind;
import com.ws.wsAgenticSecurityGateway.postprocessor.classifier.ValueShapes.NameHint;

import java.math.BigDecimal;
import java.util.ArrayDeque;
import java.util.Collection;
import java.util.Deque;
import java.util.EnumSet;
import java.util.Map;
import java.util.Set;
import java.text.Normalizer;

/**
 * Looks through the inputs of a step for values that could carry something somewhere (M1): an email address, a phone
 * number, a web link, an account number, an amount of money, or anything under an input named for a recipient or a
 * destination. Used only for steps through a tool nobody has reviewed, which may not pass such a value on.
 *
 * <p>It walks every key and value through nested maps and lists with its own stack (no recursion), carrying each
 * value's input names for the name rules. Each text is NFKC-normalised and its format characters (such as zero-width
 * spaces) removed, then searched; then its percent escapes and character references are decoded leniently (an
 * invalid escape is kept as it is) and the result searched again, while it changes, at most three times. Numbers are
 * read as text for the name rules; true, false and null are skipped.
 *
 * <p>Inputs it can't check count as found: deeper than {@value #MAX_DEPTH} levels, more than {@value #MAX_NODES}
 * values, larger than the bytes a card can hold, or text still changing after the third decode. Only kinds are
 * returned; no value is ever returned or logged.
 */
public final class ValueScan {

    /** The deepest nesting checked: the argument map is level 1. */
    static final int MAX_DEPTH = 32;
    /** The most values checked (keys not counted; the argument map itself not counted). */
    static final int MAX_NODES = 4_096;
    /** How many times a text is decoded. */
    static final int MAX_DECODES = 3;
    /** A text that grows past this many times the byte limit when normalised isn't searched (it counts as found). */
    private static final int MAX_GROWTH = 4;

    /** What the scan found. */
    public record Result(Set<Kind> kinds, boolean overLimit) {

        /** Nothing found, nothing over a limit. */
        public static final Result NONE = new Result(Set.of(), false);

        public Result {
            kinds = ValueShapes.ordered(kinds);
        }

        /** Whether the step may not pass these inputs on: something was found, or they couldn't be checked. */
        public boolean flagged() {
            return overLimit || !kinds.isEmpty();
        }
    }

    private final int maxBytes;

    /** @param maxBytes the canonical size a card can hold (ws.gateway.intent.max-held-args-bytes) */
    public ValueScan(int maxBytes) {
        this.maxBytes = maxBytes > 0 ? maxBytes : 65_536;
    }

    private record Node(Object value, Set<NameHint> hints, int depth) {
    }

    /** Scans a step's inputs. Never throws: anything it can't read counts as found. */
    public Result scan(Map<String, Object> arguments) {
        if (arguments == null || arguments.isEmpty()) {
            return Result.NONE;
        }
        try {
            if (!withinLimits(arguments)) {
                return new Result(Set.of(), true);
            }
            return walk(arguments);
        } catch (RuntimeException | StackOverflowError e) {
            return new Result(Set.of(), true);
        }
    }

    /** Depth, count and size, before any text is searched. */
    private boolean withinLimits(Map<String, Object> arguments) {
        Deque<Node> stack = new ArrayDeque<>();
        stack.push(new Node(arguments, Set.of(), 1));
        int nodes = 0;
        long chars = 0;
        while (!stack.isEmpty()) {
            Node n = stack.pop();
            Object v = n.value();
            if (v instanceof Map<?, ?> || v instanceof Collection<?> || v instanceof Object[]) {
                if (n.depth() > MAX_DEPTH) {
                    return false;
                }
            }
            if (v instanceof Map<?, ?> map) {
                for (Map.Entry<?, ?> e : map.entrySet()) {
                    chars += String.valueOf(e.getKey()).length();
                    if (++nodes > MAX_NODES) {
                        return false;
                    }
                    stack.push(new Node(e.getValue(), Set.of(), n.depth() + 1));
                }
            } else if (v instanceof Collection<?> list) {
                for (Object e : list) {
                    if (++nodes > MAX_NODES) {
                        return false;
                    }
                    stack.push(new Node(e, Set.of(), n.depth() + 1));
                }
            } else if (v instanceof Object[] array) {
                for (Object e : array) {
                    if (++nodes > MAX_NODES) {
                        return false;
                    }
                    stack.push(new Node(e, Set.of(), n.depth() + 1));
                }
            } else if (v != null) {
                chars += String.valueOf(v).length();
            }
            if (chars > maxBytes) {
                return false; // every character is at least one byte
            }
        }
        return CanonicalJson.bytes(arguments).length <= maxBytes;
    }

    private Result walk(Map<String, Object> arguments) {
        EnumSet<Kind> kinds = EnumSet.noneOf(Kind.class);
        Deque<Node> stack = new ArrayDeque<>();
        stack.push(new Node(arguments, Set.of(), 1));
        while (!stack.isEmpty()) {
            Node n = stack.pop();
            Object v = n.value();
            if (v instanceof Map<?, ?> map) {
                boolean currencyInput = false;
                boolean numberInput = false;
                for (Map.Entry<?, ?> e : map.entrySet()) {
                    EnumSet<NameHint> own = EnumSet.noneOf(NameHint.class);
                    if (!text(String.valueOf(e.getKey()), Set.of(), kinds, own)) {
                        return new Result(kinds, true);
                    }
                    if (own.contains(NameHint.CURRENCY)) {
                        currencyInput = true;
                    } else if (numeric(e.getValue())) {
                        numberInput = true;
                    }
                    EnumSet<NameHint> hints = EnumSet.copyOf(own);
                    hints.addAll(n.hints()); // a value under a recipient's or an amount's object counts as one too
                    stack.push(new Node(e.getValue(), hints, n.depth() + 1));
                }
                if (currencyInput && numberInput) {
                    kinds.add(Kind.AMOUNT); // a currency input beside a number
                }
            } else if (v instanceof Collection<?> list) {
                for (Object e : list) {
                    stack.push(new Node(e, n.hints(), n.depth() + 1));
                }
            } else if (v instanceof Object[] array) {
                for (Object e : array) {
                    stack.push(new Node(e, n.hints(), n.depth() + 1));
                }
            } else if (v instanceof Number number) {
                kinds.addAll(ValueShapes.underHints(n.hints(), plain(number), true));
            } else if (v instanceof CharSequence || v instanceof Character) {
                if (!text(v.toString(), n.hints(), kinds, null)) {
                    return new Result(kinds, true);
                }
            } else if (v != null && !(v instanceof Boolean)) {
                if (!text(String.valueOf(v), n.hints(), kinds, null)) {
                    return new Result(kinds, true);
                }
            }
        }
        return new Result(kinds, false);
    }

    /**
     * Searches one text and its decoded forms, adding what it finds. When {@code nameHints} isn't null the text is an
     * input name: the hints of each of its forms are added there. False when the text was still changing after the
     * last decode, or grew too large to search.
     */
    private boolean text(String raw, Set<NameHint> hints, EnumSet<Kind> kinds, EnumSet<NameHint> nameHints) {
        String t = normalise(raw);
        if (t.length() > (long) maxBytes * MAX_GROWTH) {
            return false;
        }
        find(t, hints, kinds, nameHints);
        for (int i = 0; i < MAX_DECODES; i++) {
            String d = normalise(decode(t));
            if (d.equals(t)) {
                return true;
            }
            if (d.length() > (long) maxBytes * MAX_GROWTH) {
                return false;
            }
            t = d;
            find(t, hints, kinds, nameHints);
        }
        return normalise(decode(t)).equals(t);
    }

    private static void find(String t, Set<NameHint> hints, EnumSet<Kind> kinds, EnumSet<NameHint> nameHints) {
        kinds.addAll(ValueShapes.inText(t));
        if (nameHints != null) {
            nameHints.addAll(ValueShapes.hints(t));
        } else {
            kinds.addAll(ValueShapes.underHints(hints, t, false));
        }
    }

    private static boolean numeric(Object v) {
        if (v instanceof Number) {
            return true;
        }
        if (v instanceof CharSequence s) {
            String t = s.toString().replaceAll("[\\s,_']", "");
            if (t.isEmpty() || t.length() > 64) {
                return false;
            }
            try {
                new BigDecimal(t);
                return true;
            } catch (NumberFormatException e) {
                return false;
            }
        }
        return false;
    }

    private static String plain(Number n) {
        if (n instanceof BigDecimal b) {
            return b.toPlainString();
        }
        if (n instanceof Double || n instanceof Float) {
            double d = n.doubleValue();
            return Double.isFinite(d) ? BigDecimal.valueOf(d).toPlainString() : String.valueOf(d);
        }
        return n.toString();
    }

    // ── Normalising and decoding ─────────────────────────────────────────────────────────────────────────

    /** NFKC, then without format characters (zero-width spaces and joiners, soft hyphens, direction marks). */
    static String normalise(String s) {
        String n = Normalizer.normalize(s, Normalizer.Form.NFKC);
        StringBuilder out = null;
        for (int i = 0; i < n.length(); ) {
            int cp = n.codePointAt(i);
            int len = Character.charCount(cp);
            if (Character.getType(cp) == Character.FORMAT) {
                if (out == null) {
                    out = new StringBuilder(n.length());
                    out.append(n, 0, i);
                }
            } else if (out != null) {
                out.appendCodePoint(cp);
            }
            i += len;
        }
        return out == null ? n : out.toString();
    }

    /**
     * One lenient pass: percent escapes (as UTF-8, a byte that isn't part of a valid character kept as its escape),
     * numeric character references ({@code &#64;}, {@code &#x40;}, the semicolon optional) and the named references
     * for the characters these shapes look for. Anything that isn't a valid escape is kept as it is.
     */
    static String decode(String s) {
        if (s.indexOf('%') < 0 && s.indexOf('&') < 0) {
            return s;
        }
        StringBuilder out = new StringBuilder(s.length());
        int i = 0;
        while (i < s.length()) {
            char c = s.charAt(i);
            if (c == '%' && hexByte(s, i) >= 0) {
                i = percentRun(s, i, out);
            } else if (c == '&') {
                i = reference(s, i, out);
            } else {
                out.append(c);
                i++;
            }
        }
        return out.toString();
    }

    private static int hexByte(String s, int i) {
        if (i < 0 || i + 2 >= s.length() || s.charAt(i) != '%') {
            return -1;
        }
        int hi = Character.digit(s.charAt(i + 1), 16);
        int lo = Character.digit(s.charAt(i + 2), 16);
        return hi < 0 || lo < 0 ? -1 : hi * 16 + lo;
    }

    /** Decodes a run of %XX escapes as UTF-8 (overlong forms read too), keeping the escape of any invalid byte. */
    private static int percentRun(String s, int start, StringBuilder out) {
        int count = 0;
        for (int j = start; hexByte(s, j) >= 0; j += 3) {
            count++;
        }
        int[] bytes = new int[count];
        for (int k = 0; k < count; k++) {
            bytes[k] = hexByte(s, start + 3 * k);
        }
        int k = 0;
        while (k < count) {
            int b = bytes[k];
            int need;
            int cp;
            if (b < 0x80) {
                need = 0;
                cp = b;
            } else if (b >= 0xC0 && b < 0xE0) {
                need = 1;
                cp = b & 0x1F;
            } else if (b >= 0xE0 && b < 0xF0) {
                need = 2;
                cp = b & 0x0F;
            } else if (b >= 0xF0 && b < 0xF8) {
                need = 3;
                cp = b & 0x07;
            } else {
                need = -1;
                cp = -1;
            }
            boolean ok = need >= 0 && k + need < count;
            for (int m = 1; ok && m <= need; m++) {
                int cb = bytes[k + m];
                if ((cb & 0xC0) != 0x80) {
                    ok = false;
                } else {
                    cp = (cp << 6) | (cb & 0x3F);
                }
            }
            if (ok && Character.isValidCodePoint(cp) && !(cp >= 0xD800 && cp <= 0xDFFF)) {
                out.appendCodePoint(cp);
                k += need + 1;
            } else {
                out.append(s, start + 3 * k, start + 3 * k + 3); // not a valid character: kept as written
                k++;
            }
        }
        return start + 3 * count;
    }

    private static final Map<String, String> NAMED = Map.ofEntries(
            Map.entry("commat", "@"), Map.entry("period", "."), Map.entry("sol", "/"), Map.entry("colon", ":"),
            Map.entry("plus", "+"), Map.entry("dollar", "$"), Map.entry("amp", "&"), Map.entry("lpar", "("),
            Map.entry("rpar", ")"), Map.entry("num", "#"), Map.entry("percnt", "%"), Map.entry("hyphen", "-"),
            Map.entry("nbsp", " "));

    /** A character reference at {@code i} decoded into {@code out}; returns where to go on. */
    private static int reference(String s, int i, StringBuilder out) {
        int n = s.length();
        if (i + 2 < n && s.charAt(i + 1) == '#') {
            boolean hex = s.charAt(i + 2) == 'x' || s.charAt(i + 2) == 'X';
            int j = hex ? i + 3 : i + 2;
            int digitsStart = j;
            int max = hex ? 6 : 7;
            while (j < n && j - digitsStart < max && Character.digit(s.charAt(j), hex ? 16 : 10) >= 0) {
                j++;
            }
            if (j > digitsStart) {
                int cp = Integer.parseInt(s.substring(digitsStart, j), hex ? 16 : 10);
                if (cp > 0 && Character.isValidCodePoint(cp) && !(cp >= 0xD800 && cp <= 0xDFFF)) {
                    out.appendCodePoint(cp);
                    return j < n && s.charAt(j) == ';' ? j + 1 : j;
                }
            }
        } else {
            int semi = s.indexOf(';', i + 1);
            if (semi > i + 1 && semi - i <= 8) {
                String value = NAMED.get(s.substring(i + 1, semi));
                if (value != null) {
                    out.append(value);
                    return semi + 1;
                }
            }
        }
        out.append('&');
        return i + 1;
    }
}
