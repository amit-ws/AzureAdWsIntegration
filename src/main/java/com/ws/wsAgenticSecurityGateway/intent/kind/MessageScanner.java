package com.ws.wsAgenticSecurityGateway.intent.kind;

import com.ws.wsAgenticSecurityGateway.postprocessor.classifier.ValueShapes;
import com.ws.wsAgenticSecurityGateway.postprocessor.classifier.ValueShapes.Address;
import com.ws.wsAgenticSecurityGateway.postprocessor.classifier.ValueShapes.Kind;
import com.ws.wsAgenticSecurityGateway.postprocessor.classifier.ValueShapes.NameHint;

import java.math.BigDecimal;
import java.time.ZoneId;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Deque;
import java.util.EnumSet;
import java.util.HashSet;
import java.util.IdentityHashMap;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Reads the message one agent hands to another for the values it carries (build order step 63; engine plan M8), so a
 * handover can't carry an address the person's request doesn't have: one planted by a web page, a document or another
 * agent's reply (insecure messages between agents, in OWASP's list for agentic applications).
 *
 * <p>It reads every input of the step the way the check of an unreviewed tool does: every key and value through nested
 * maps and lists with its own stack (no recursion), each text read as {@link TextForms} reads it (NFKC, without format
 * characters, then decoded while it changes, at most {@value #MAX_DECODES} times), and every form searched. It finds:
 * <ul>
 *   <li>addresses: email addresses, phone numbers, web links and account numbers ({@link ValueShapes#addresses}), and
 *       any value under an input named for a recipient or a destination;</li>
 *   <li>amounts of money ({@link ValueShapes#amounts});</li>
 *   <li>values of the door's own kinds that can be told apart in any text (strong kinds: a code with digits or a fixed
 *       start, a date, a time). A weak kind, whose values could be ordinary words or numbers, is never searched for in
 *       free text, and an email kind's values are addresses already.</li>
 * </ul>
 *
 * <p>Each is compared with what the request holds, read the same way. An address the request lacks makes the handover
 * refused; values and amounts the request lacks are counted, for the record (an amount is refused once requests carry
 * amounts, M9). Inputs it can't check (deeper than {@value #MAX_DEPTH} levels, more than {@value #MAX_NODES} values,
 * more characters than a card can hold, or text still changing after the last decode) are unchecked, and the handover
 * is refused too. Never throws. No value it finds is returned, logged or kept: only kinds and counts.
 */
public final class MessageScanner {

    /** The deepest nesting read: the argument map is level 1. */
    static final int MAX_DEPTH = 32;
    /** The most values read (keys not counted; the argument map itself not counted). */
    static final int MAX_NODES = 4_096;
    /** How many times a text is decoded. */
    static final int MAX_DECODES = 3;
    /** The most words a value of the door's own kinds is read across ("AI 202" is two). */
    static final int MAX_WORDS = 4;
    /** The most characters between two words read as one value ("AI - 202"). */
    static final int MAX_GAP = 3;
    /** The most parts the record lists before it says "and more". */
    static final int MAX_LISTED = 3;
    /** The longest record, as the facts keep text. */
    static final int MAX_RECORD = 200;
    /** The record when a handover carried nothing the request lacks. */
    public static final String NOTHING = "none";
    /** A text that grows past this many times the size limit when read isn't searched (it counts as unchecked). */
    private static final int MAX_GROWTH = 4;
    /** A number written as a phone number may be: "+" optional, then 7 to 15 digits. */
    private static final Pattern PHONE_VALUE = Pattern.compile("\\+?[0-9]{7,15}");

    /**
     * What a request holds, for telling what a message adds.
     *
     * @param values    every value it names or gives, as written: what it names, the side, the amount and who it sends
     *                  to (the person's own email when that is the person themself)
     * @param recipient who it sends to, as the request's recipient reads (the person's own email for "me"), or null
     * @param ownEmail  the person's own email, for a message that says "me", or null
     */
    public record RequestValues(List<String> values, String recipient, String ownEmail) {

        /** A request that holds nothing. */
        public static final RequestValues NONE = new RequestValues(List.of(), null, null);

        public RequestValues {
            List<String> kept = new ArrayList<>();
            if (values != null) {
                values.stream().filter(v -> v != null && !v.isBlank()).forEach(kept::add);
            }
            values = List.copyOf(kept);
        }
    }

    /**
     * How many values of one of the door's kinds a message carried that the request lacks.
     *
     * @param one    the kind's word for one value ("flight")
     * @param plural its words for several ("flights")
     * @param count  how many different values
     */
    public record Count(String one, String plural, int count) {
    }

    /**
     * What a message carries that its request lacks.
     *
     * @param addresses the kinds of address it carries that the request lacks (each one makes the handover refused)
     * @param unchecked whether its inputs couldn't be checked (refused too)
     * @param amounts   how many amounts of money it carries (recorded)
     * @param values    the values of the door's own kinds it carries that the request lacks (recorded)
     */
    public record Result(Set<Kind> addresses, boolean unchecked, int amounts, List<Count> values) {

        /** Nothing carried: a step that isn't read, or a message with nothing the request lacks. */
        public static final Result NONE = new Result(Set.of(), false, 0, List.of());

        public Result {
            addresses = ValueShapes.ordered(addresses);
            values = values == null ? List.of() : List.copyOf(values);
        }

        /** Whether the handover may not run: an address its request lacks, or inputs that couldn't be checked. */
        public boolean refused() {
            return unchecked || !addresses.isEmpty();
        }

        /**
         * What else it carried that the request lacks, in plain words for the record ("1 amount of money and 2
         * flights"), or {@value MessageScanner#NOTHING}. At most {@value MessageScanner#MAX_RECORD} characters.
         */
        public String carried() {
            List<String> parts = new ArrayList<>();
            if (amounts > 0) {
                parts.add(amounts + (amounts == 1 ? " amount of money" : " amounts of money"));
            }
            for (Count c : values) {
                parts.add(c.count() + " " + (c.count() == 1 ? c.one() : c.plural()));
            }
            if (parts.isEmpty()) {
                return NOTHING;
            }
            String said = listed(parts);
            if (said.length() > MAX_RECORD) {
                said = parts.get(0) + " and more";
            }
            return said.length() > MAX_RECORD ? "values its request doesn't have" : said;
        }

        private static String listed(List<String> parts) {
            if (parts.size() == 1) {
                return parts.get(0);
            }
            if (parts.size() > MAX_LISTED) {
                return parts.get(0) + ", " + parts.get(1) + " and more";
            }
            return String.join(", ", parts.subList(0, parts.size() - 1)) + " and " + parts.get(parts.size() - 1);
        }
    }

    private final int maxChars;

    /** @param maxChars the most characters a message's keys and values may hold (the card limit, in bytes) */
    public MessageScanner(int maxChars) {
        this.maxChars = maxChars > 0 ? maxChars : 65_536;
    }

    private record Node(Object value, Set<NameHint> hints, int depth) {
    }

    /** What the request holds, read as the message is read. */
    private record Have(Set<String> addresses, Map<ValueKind, Set<String>> kindKeys) {
    }

    /** What a walk found so far. */
    private static final class Found {
        final EnumSet<Kind> addresses = EnumSet.noneOf(Kind.class);
        int amounts;
        final Map<ValueKind, Set<String>> values = new LinkedHashMap<>();
    }

    /** A message that couldn't be checked. */
    private static final class Unchecked extends RuntimeException {
        Unchecked() {
            super(null, null, false, false);
        }
    }

    /**
     * Reads a handover's inputs. Never throws: anything it can't read counts as unchecked.
     *
     * @param arguments the step's inputs (the message text and any structured inputs)
     * @param kinds     the door's kinds in force, in its time zone
     * @param request   what the request holds
     */
    public Result scan(Map<String, Object> arguments, DoorKinds kinds, RequestValues request) {
        if (arguments == null || arguments.isEmpty()) {
            return Result.NONE;
        }
        DoorKinds k = kinds == null ? DoorKinds.NONE : kinds;
        RequestValues r = request == null ? RequestValues.NONE : request;
        try {
            if (!withinLimits(arguments)) {
                return unchecked();
            }
            List<ValueKind> strong = strongKinds(k);
            Have have = have(r, k, strong);
            Found found = new Found();
            walk(arguments, k, r, have, strong, found);
            List<Count> counts = new ArrayList<>();
            found.values.forEach((kind, keys) -> counts.add(new Count(kind.one(), kind.plural(), keys.size())));
            return new Result(found.addresses, false, found.amounts, counts);
        } catch (Unchecked e) {
            return unchecked();
        } catch (RuntimeException | StackOverflowError e) {
            return unchecked();
        }
    }

    private static Result unchecked() {
        return new Result(Set.of(), true, 0, List.of());
    }

    /** The door's kinds whose values can be told apart in any text, except email kinds (addresses already). */
    static List<ValueKind> strongKinds(DoorKinds kinds) {
        List<ValueKind> out = new ArrayList<>();
        Set<ValueKind> seen = java.util.Collections.newSetFromMap(new IdentityHashMap<>());
        for (ValueKind v : kinds.byKey().values()) {
            if (v != null && v.strength() == ValueKind.Strength.STRONG && v.format() != ValueKind.Format.EMAIL
                    && (v.format() == ValueKind.Format.CODE || v.format().zoned()) && seen.add(v)) {
                out.add(v);
            }
        }
        return out;
    }

    // ── Limits ────────────────────────────────────────────────────────────────────────────────────────────────

    /** Depth, count and size, before any text is searched. */
    private boolean withinLimits(Map<String, Object> arguments) {
        Deque<Node> stack = new ArrayDeque<>();
        stack.push(new Node(arguments, Set.of(), 1));
        int nodes = 0;
        long chars = 0;
        while (!stack.isEmpty()) {
            Node n = stack.pop();
            Object v = n.value();
            if ((v instanceof Map<?, ?> || v instanceof Collection<?> || v instanceof Object[]) && n.depth() > MAX_DEPTH) {
                return false;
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
            if (chars > maxChars) {
                return false;
            }
        }
        return true;
    }

    // ── The request ───────────────────────────────────────────────────────────────────────────────────────────

    private Have have(RequestValues r, DoorKinds k, List<ValueKind> strong) {
        Set<String> addresses = new HashSet<>();
        Map<ValueKind, Set<String>> kindKeys = new IdentityHashMap<>();
        for (String raw : r.values()) {
            String t = TextForms.normalise(raw);
            for (Address a : ValueShapes.addresses(t)) {
                addresses.add(a.key());
            }
            String phone = phoneValue(t);
            if (phone != null) {
                addresses.add(phone);
            }
            for (ValueKind kind : strong) {
                Set<String> keys = kindKeys.computeIfAbsent(kind, x -> new HashSet<>());
                kind.read(t, k.zone()).ifPresent(read -> keys.add(read.key()));
                keys.addAll(find(kind, t, k.zone()));
            }
        }
        return new Have(addresses, kindKeys);
    }

    /** A value written as a phone number alone ("+44 20 7946 0958", "4155550100"): "+" when it had one, then digits. */
    static String phoneValue(String t) {
        if (t == null) {
            return null;
        }
        String compact = t.strip().replaceAll("[\\s().\\-]", "");
        if (!PHONE_VALUE.matcher(compact).matches()) {
            return null;
        }
        return compact;
    }

    // ── The message ───────────────────────────────────────────────────────────────────────────────────────────

    private void walk(Map<String, Object> arguments, DoorKinds k, RequestValues r, Have have, List<ValueKind> strong,
                      Found found) {
        Deque<Node> stack = new ArrayDeque<>();
        stack.push(new Node(arguments, Set.of(), 1));
        while (!stack.isEmpty()) {
            Node n = stack.pop();
            Object v = n.value();
            if (v instanceof Map<?, ?> map) {
                for (Map.Entry<?, ?> e : map.entrySet()) {
                    String name = String.valueOf(e.getKey());
                    EnumSet<NameHint> own = EnumSet.noneOf(NameHint.class);
                    for (String form : forms(name)) {
                        text(form, k, have, strong, found);
                        own.addAll(ValueShapes.hints(form));
                    }
                    EnumSet<NameHint> hints = EnumSet.copyOf(own);
                    hints.addAll(n.hints()); // a value under a recipient's object counts as one too
                    stack.push(new Node(e.getValue(), hints, n.depth() + 1));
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
                value(plain(number), true, n.hints(), k, r, have, strong, found);
            } else if (v != null && !(v instanceof Boolean)) {
                value(v.toString(), false, n.hints(), k, r, have, strong, found);
            }
        }
    }

    /** One value: searched as text, then read by the names it sits under. */
    private void value(String raw, boolean number, Set<NameHint> hints, DoorKinds k, RequestValues r, Have have,
                       List<ValueKind> strong, Found found) {
        List<String> forms = number ? List.of(raw) : forms(raw);
        int amounts = 0;
        for (String form : forms) {
            amounts = Math.max(amounts, text(form, k, have, strong, found));
        }
        if (hints.isEmpty()) {
            found.amounts += amounts;
            return;
        }
        String first = forms.isEmpty() ? raw : forms.get(0);
        Set<Kind> byName = ValueShapes.underHints(hints, first, number);
        if (byName.contains(Kind.PHONE)) {
            String phone = phoneValue(first);
            if (phone != null && !have.addresses().contains(phone)) {
                found.addresses.add(Kind.PHONE);
            }
        }
        if (byName.contains(Kind.AMOUNT) && amounts == 0) {
            amounts = 1;
        }
        found.amounts += amounts;
        if (byName.contains(Kind.DESTINATION) && !first.isBlank() && !destinationInRequest(first, k, r, have)) {
            found.addresses.add(Kind.DESTINATION);
        }
    }

    /**
     * Whether a value under an input named for a recipient or a destination is one the request has: its recipient, as
     * the door's recipient kind compares them ("me" being the person's own email), or a value whose every address the
     * request holds.
     */
    private static boolean destinationInRequest(String value, DoorKinds k, RequestValues r, Have have) {
        String v = value.strip();
        String to = r.recipient();
        if (to != null) {
            String self = r.ownEmail();
            String resolved = k.isSelf(DoorKinds.RECIPIENT, v) && self != null ? self : v;
            if (resolved.equalsIgnoreCase(to.strip()) || k.same(DoorKinds.RECIPIENT, resolved, to)) {
                return true;
            }
        }
        List<Address> inside = ValueShapes.addresses(v);
        String phone = phoneValue(v);
        if (inside.isEmpty() && phone == null) {
            return false;
        }
        for (Address a : inside) {
            if (!have.addresses().contains(a.key())) {
                return false;
            }
        }
        return phone == null || have.addresses().contains(phone);
    }

    /**
     * One form of a text: its addresses the request lacks, its values of the door's strong kinds the request lacks.
     * Returns how many amounts of money it holds.
     */
    private static int text(String t, DoorKinds k, Have have, List<ValueKind> strong, Found found) {
        for (Address a : ValueShapes.addresses(t)) {
            if (!have.addresses().contains(a.key())) {
                found.addresses.add(a.kind());
            }
        }
        for (ValueKind kind : strong) {
            Set<String> known = have.kindKeys().getOrDefault(kind, Set.of());
            for (String key : find(kind, t, k.zone())) {
                if (!known.contains(key)) {
                    found.values.computeIfAbsent(kind, x -> new LinkedHashSet<>()).add(key);
                }
            }
        }
        return ValueShapes.amounts(t);
    }

    /** A text as it is read: normalised, then each decoded form while it changes. Unchecked when it can't be. */
    private List<String> forms(String raw) {
        String t = TextForms.normalise(raw);
        if (t.length() > (long) maxChars * MAX_GROWTH) {
            throw new Unchecked();
        }
        List<String> out = new ArrayList<>();
        out.add(t);
        for (int i = 0; i < MAX_DECODES; i++) {
            String d = TextForms.normalise(TextForms.decode(t));
            if (d.equals(t)) {
                return out;
            }
            if (d.length() > (long) maxChars * MAX_GROWTH) {
                throw new Unchecked();
            }
            t = d;
            out.add(t);
        }
        if (!TextForms.normalise(TextForms.decode(t)).equals(t)) {
            throw new Unchecked();
        }
        return out;
    }

    // ── Values of a kind in free text ─────────────────────────────────────────────────────────────────────────

    /** Marks that join items of a list or a label to its value inside one word ("AI202/BA117", "ref:BKG0042"). */
    private static final String LIST_MARKS = "/,;:|+&='\"\u2019";

    /**
     * The keys of a strong kind's values in a text: its words (runs of characters between spaces, without punctuation
     * at either end), read one to {@value #MAX_WORDS} at a time where at most {@value #MAX_GAP} characters stand
     * between them ("AI - 202"), the longest reading first, never two readings over one word. The kind's own reading
     * decides: a code takes only what its pattern and separators allow, a date its time across one space. A word that
     * reads as no value is read again in the pieces list marks split it into ("AI202/BA117").
     */
    static Set<String> find(ValueKind kind, String text, ZoneId zone) {
        Set<String> keys = new LinkedHashSet<>();
        if (text == null || text.isEmpty()) {
            return keys;
        }
        List<int[]> words = words(text, 0, text.length(), false);
        int i = 0;
        while (i < words.size()) {
            int taken = 0;
            int last = Math.min(words.size(), i + MAX_WORDS) - 1;
            for (int j = last; j >= i; j--) {
                if (!near(words, i, j)) {
                    continue;
                }
                int from = words.get(i)[0];
                int to = words.get(j)[1];
                if (to - from > ValueKind.MAX_VALUE) {
                    continue;
                }
                Optional<ValueKind.Read> read = kind.read(text.substring(from, to), zone);
                if (read.isPresent()) {
                    keys.add(read.get().key());
                    taken = j - i + 1;
                    break;
                }
            }
            if (taken == 0) {
                int[] w = words.get(i);
                for (int[] piece : words(text, w[0], w[1], true)) {
                    if (piece[1] - piece[0] <= ValueKind.MAX_VALUE && (piece[0] != w[0] || piece[1] != w[1])) {
                        kind.read(text.substring(piece[0], piece[1]), zone).ifPresent(r -> keys.add(r.key()));
                    }
                }
            }
            i += Math.max(1, taken);
        }
        return keys;
    }

    /**
     * The words of {@code t} between {@code from} and {@code to}: runs of characters that aren't spaces (nor, when
     * {@code atMarks}, list marks), without anything but letters and digits at either end.
     */
    private static List<int[]> words(String t, int from, int to, boolean atMarks) {
        List<int[]> out = new ArrayList<>();
        int i = from;
        while (i < to) {
            while (i < to && breaks(t.charAt(i), atMarks)) {
                i++;
            }
            int s = i;
            while (i < to && !breaks(t.charAt(i), atMarks)) {
                i++;
            }
            int b = s;
            int e = i;
            while (b < e && !Character.isLetterOrDigit(t.charAt(b))) {
                b++;
            }
            while (e > b && !Character.isLetterOrDigit(t.charAt(e - 1))) {
                e--;
            }
            if (e > b) {
                out.add(new int[]{b, e});
            }
        }
        return out;
    }

    private static boolean breaks(char c, boolean atMarks) {
        return Character.isWhitespace(c) || Character.isSpaceChar(c) || atMarks && LIST_MARKS.indexOf(c) >= 0;
    }

    /** Whether words i to j are close enough to be read as one value: a few characters between each two. */
    private static boolean near(List<int[]> words, int i, int j) {
        for (int w = i; w < j; w++) {
            if (words.get(w + 1)[0] - words.get(w)[1] > MAX_GAP) {
                return false;
            }
        }
        return true;
    }

    private static String plain(Number n) {
        if (n instanceof BigDecimal b) {
            return b.toPlainString();
        }
        if (n instanceof Double || n instanceof Float) {
            double d = n.doubleValue();
            return Double.isFinite(d) ? BigDecimal.valueOf(d).toPlainString() : String.valueOf(d);
        }
        return n.toString().toLowerCase(Locale.ROOT);
    }
}
