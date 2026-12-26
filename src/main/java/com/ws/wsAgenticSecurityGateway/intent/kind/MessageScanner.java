package com.ws.wsAgenticSecurityGateway.intent.kind;

import com.ws.wsAgenticSecurityGateway.intent.model.Money;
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
import java.util.Objects;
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
 *   <li>amounts of money: each read by the reader that reads the person's words ({@link AmountReader}, build order
 *       step 66), any other place {@link ValueShapes#amountPlaces} holds one, an amount written in words, and a number
 *       under an input named for money;</li>
 *   <li>values of the door's own kinds that can be told apart in any text (strong kinds: a code with digits or a fixed
 *       start, a date, a time). A weak kind, whose values could be ordinary words or numbers, is never searched for in
 *       free text, and an email kind's values are addresses already.</li>
 * </ul>
 *
 * <p>Each is compared with what the request holds, read the same way. An address the request lacks makes the handover
 * refused. An amount is compared with the amounts the request names, each the most it may move: it fits one in the
 * same currency that is at least as large; an amount it can't read for sure (its currency unclear, written in words,
 * more decimals than its currency has, its size given by its input's name or a neighbouring input) fits none. In a
 * request that changes something, an amount that fits none makes the handover refused too (build order step 66); in
 * one that only reads, nothing it asks for can move money, so such amounts are counted for the record, as values of
 * the door's kinds the request lacks always are. Inputs it can't
 * check (deeper than {@value #MAX_DEPTH} levels, more than {@value #MAX_NODES} values,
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
    /** The most values one card asks the person to type again (build order step 87). */
    public static final int MAX_RETYPES = 8;
    /** The longest value the person may type for one of them. */
    public static final int MAX_TYPED = 256;
    /** The kind of a value to type again that is an amount of money: this, a colon and its currency ("AMOUNT:USD"). */
    public static final String AMOUNT_KIND = "AMOUNT";
    /** The kind of a value to type again that is a value of one of the door's kinds: this and the kind's key. */
    public static final String KIND_PREFIX = "kind:";

    /**
     * What a request holds, for telling what a message adds.
     *
     * @param values    every value it names or gives, as written: what it names, the side, the amount and who it sends
     *                  to (the person's own email when that is the person themself)
     * @param recipient who it sends to, as the request's recipient reads (the person's own email for "me"), or null
     * @param ownEmail  the person's own email, for a message that says "me", or null
     * @param ceilings  the amounts of money the request names, each the most it may move (build order step 66)
     * @param changes   whether the request asks for something to be changed: then an amount it doesn't allow makes a
     *                  handover refused, else the amount is counted for the record
     */
    public record RequestValues(List<String> values, String recipient, String ownEmail, List<Money> ceilings,
                                boolean changes) {

        /** A request that holds nothing. */
        public static final RequestValues NONE = new RequestValues(List.of(), null, null, List.of(), false);

        public RequestValues {
            List<String> kept = new ArrayList<>();
            if (values != null) {
                values.stream().filter(v -> v != null && !v.isBlank()).forEach(kept::add);
            }
            values = List.copyOf(kept);
            ceilings = ceilings == null ? List.of() : ceilings.stream().filter(Objects::nonNull).toList();
        }

        /** A request that names no amount and changes nothing. */
        public RequestValues(List<String> values, String recipient, String ownEmail) {
            this(values, recipient, ownEmail, List.of(), false);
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
     * @param addresses     the kinds of address it carries that the request lacks (each one makes the handover
     *                      refused)
     * @param unchecked     whether its inputs couldn't be checked (refused too)
     * @param amounts       how many amounts of money it carries that the request doesn't allow (build order step 66)
     * @param values        the values of the door's own kinds it carries that the request lacks (recorded)
     * @param amountRefused whether those amounts make the handover refused: they do in a request that changes
     *                      something; in one that only reads they are recorded
     */
    public record Result(Set<Kind> addresses, boolean unchecked, int amounts, List<Count> values,
                         boolean amountRefused) {

        /** Nothing carried: a step that isn't read, or a message with nothing the request lacks. */
        public static final Result NONE = new Result(Set.of(), false, 0, List.of(), false);

        public Result {
            addresses = ValueShapes.ordered(addresses);
            values = values == null ? List.of() : List.copyOf(values);
            amountRefused = amountRefused && amounts > 0;
        }

        /** What a message carried, with no amount refused. */
        public Result(Set<Kind> addresses, boolean unchecked, int amounts, List<Count> values) {
            this(addresses, unchecked, amounts, values, false);
        }

        /**
         * Whether the handover may not run: an address its request lacks, inputs that couldn't be checked, or, in a
         * request that changes something, an amount of money it doesn't allow.
         */
        public boolean refused() {
            return unchecked || !addresses.isEmpty() || amountRefused;
        }

        /**
         * What else it carried that the request lacks and that doesn't stop it, in plain words for the record ("1 amount
         * of money and 2 flights"), or {@value MessageScanner#NOTHING}: amounts that make it refused are its reason's,
         * not the record's. At most {@value MessageScanner#MAX_RECORD} characters.
         */
        public String carried() {
            List<String> parts = new ArrayList<>();
            if (amounts > 0 && !amountRefused) {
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

    /**
     * One value a step's inputs carry that its request lacks, for the person to type again on the step's card (build
     * order step 87), as values are compared: its kind (an address's kind, {@value #AMOUNT_KIND} with the amount's
     * currency, or {@value #KIND_PREFIX} with a door kind's key) and its key. Never logged and never stored: a hold
     * keeps only a fingerprint of it.
     *
     * @param kind  what the value is
     * @param key   the value as it is compared
     * @param words what it is in plain words, for the card ("an account number", "a booking reference")
     */
    public record Retype(String kind, String key, String words) {

        @Override
        public String toString() {
            return "Retype[" + kind + "]"; // never the value
        }
    }

    /**
     * The values a step's inputs carry that its request lacks, each once, in the order they are found (build order step
     * 87): what the person types again before the step runs.
     *
     * @param values    each value to type again
     * @param unkeyed   whether one of them can't be read for sure (an amount written in words, or beside a word for
     *                  its size), so it can't be typed again and compared
     * @param unchecked whether the inputs couldn't be checked at all
     */
    public record Retypes(List<Retype> values, boolean unkeyed, boolean unchecked) {

        /** Nothing to type again. */
        public static final Retypes NONE = new Retypes(List.of(), false, false);

        public Retypes {
            values = values == null ? List.of() : List.copyOf(values);
        }

        /** Whether a card can ask the person to type every one of them again: all read for sure, and not too many. */
        public boolean typable() {
            return !unchecked && !unkeyed && values.size() <= MAX_RETYPES;
        }

        /** Build order step 113: these and one more, unless it is already one of them. */
        public Retypes with(Retype value) {
            if (values.stream().anyMatch(v -> v.kind().equals(value.kind()) && v.key().equals(value.key()))) {
                return this;
            }
            List<Retype> all = new ArrayList<>(values);
            all.add(value);
            return new Retypes(all, unkeyed, unchecked);
        }

        /** Build order step 113: these without one value the card settles another way: the person picks it. */
        public Retypes without(String kind, String key) {
            if (kind == null || key == null) {
                return this;
            }
            return new Retypes(values.stream().filter(v -> !kind.equals(v.kind()) || !key.equals(v.key())).toList(),
                    unkeyed, unchecked);
        }
    }

    /**
     * Build order step 113: a value of one of the door's kinds to type again, known by the input it is under. A scan
     * finds only values that can't be taken for ordinary words; a short code that reads like a word is one only its
     * input tells.
     */
    public static Retype retypeOf(ValueKind kind, String key) {
        return new Retype(KIND_PREFIX + kind.key(), key, article(kind.one()));
    }

    private final int maxChars;
    private final String baseCurrency;

    /** @param maxChars the most characters a message's keys and values may hold (the card limit, in bytes) */
    public MessageScanner(int maxChars) {
        this(maxChars, null);
    }

    /**
     * @param maxChars     the most characters a message's keys and values may hold (the card limit, in bytes)
     * @param baseCurrency the gateway's own currency (ISO 4217), as the person's words are read with it: what a sign
     *                     or word several currencies share reads as when the door names none of them; may be null
     */
    public MessageScanner(int maxChars, String baseCurrency) {
        this.maxChars = maxChars > 0 ? maxChars : 65_536;
        this.baseCurrency = baseCurrency != null && Money.knownCurrency(baseCurrency) ? baseCurrency : null;
    }

    /**
     * One value to read: under the names it sits under, at its depth, with the currency a number under an input named
     * for money is read in there (one a sibling input named for a currency gives, {@link #UNCLEAR} when those don't
     * agree on one the gateway knows, or null when none is given), and whether an input beside it, or around it, gives
     * an amount's size in a word ("unit": "thousand"), so no amount there can be read for sure.
     */
    private record Node(Object value, Set<NameHint> hints, int depth, String currency, boolean sized) {

        Node(Object value, Set<NameHint> hints, int depth) {
            this(value, hints, depth, null, false);
        }
    }

    /** The currency of inputs whose sibling inputs named for a currency don't give one the gateway knows. */
    private static final String UNCLEAR = "";

    /** How amounts are told apart in one scan: the door's and the gateway's currency, and the request's amounts. */
    private record Amounts(String doorCurrency, String baseCurrency, List<Money> ceilings) {

        /** The currency a number with none of its own is read in: the input's, else the door's, else the gateway's. */
        String forBare(String inputCurrency) {
            if (inputCurrency != null) {
                return inputCurrency.isEmpty() ? null : inputCurrency;
            }
            return doorCurrency != null ? doorCurrency : baseCurrency;
        }
    }

    /** How many amounts one text holds, and how many of them the request doesn't allow. */
    private record Tally(int found, int lacking) {
    }

    /** A run of spaces, line breaks included. */
    private static final Pattern SPACES = Pattern.compile("(?U)\\s+");

    /** What the request holds, read as the message is read. */
    private record Have(Set<String> addresses, Map<ValueKind, Set<String>> kindKeys) {
    }

    /** What a walk found so far. */
    private static final class Found {
        final EnumSet<Kind> addresses = EnumSet.noneOf(Kind.class);
        /** The amounts the request doesn't allow. */
        int amounts;
        final Map<ValueKind, Set<String>> values = new LinkedHashMap<>();
        /** Build order step 87: each value the request lacks, as the person would type it again, in order. */
        final Map<String, Retype> retypes = new LinkedHashMap<>();
        /** ...and whether one of them can't be read for sure. */
        boolean unkeyed;

        boolean asks(String kind, String key) {
            return retypes.containsKey(kind + "\u0000" + key);
        }

        void retype(String kind, String key, String words) {
            if (key != null && !key.isEmpty()) {
                retypes.putIfAbsent(kind + "\u0000" + key, new Retype(kind, key, words));
            } else {
                unkeyed = true;
            }
        }

        void amount(Money m) {
            if (m != null && m.problem() == null && m.op() != Money.Op.FULL && m.minor() != null
                    && m.currency() != null) {
                retype(AMOUNT_KIND + ":" + m.currency(), m.currency() + ":" + m.minor(), Kind.AMOUNT.words());
            } else {
                unkeyed = true;
            }
        }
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
            Amounts money = new Amounts(k.of(DoorKinds.AMOUNT).map(ValueKind::currency).orElse(null), baseCurrency,
                    r.ceilings());
            Found found = new Found();
            walk(arguments, k, r, have, strong, money, found);
            List<Count> counts = new ArrayList<>();
            found.values.forEach((kind, keys) -> counts.add(new Count(kind.one(), kind.plural(), keys.size())));
            return new Result(found.addresses, false, found.amounts, counts, r.changes());
        } catch (Unchecked e) {
            return unchecked();
        } catch (RuntimeException | StackOverflowError e) {
            return unchecked();
        }
    }

    private static Result unchecked() {
        return new Result(Set.of(), true, 0, List.of());
    }

    /**
     * Build order step 87: the values a step's inputs carry that its request lacks, read as {@link #scan} reads them,
     * for the person to type again on its card: each address, phone number, link, account number and destination, each
     * amount of money the request doesn't allow, and each value of the door's own kinds. Never throws: inputs it can't
     * read are unchecked.
     *
     * @param request what the request holds; {@link RequestValues#NONE} for every value to be typed again
     */
    public Retypes retypes(Map<String, Object> arguments, DoorKinds kinds, RequestValues request) {
        if (arguments == null || arguments.isEmpty()) {
            return Retypes.NONE;
        }
        DoorKinds k = kinds == null ? DoorKinds.NONE : kinds;
        RequestValues r = request == null ? RequestValues.NONE : request;
        try {
            if (!withinLimits(arguments)) {
                return new Retypes(List.of(), false, true);
            }
            List<ValueKind> strong = strongKinds(k);
            Found found = new Found();
            walk(arguments, k, r, have(r, k, strong), strong, new Amounts(k.of(DoorKinds.AMOUNT)
                    .map(ValueKind::currency).orElse(null), baseCurrency, r.ceilings()), found);
            return new Retypes(List.copyOf(found.retypes.values()), found.unkeyed, false);
        } catch (Unchecked e) {
            return new Retypes(List.of(), false, true);
        } catch (RuntimeException | StackOverflowError e) {
            return new Retypes(List.of(), false, true);
        }
    }

    /**
     * Build order step 89: the values one input of a step carries, every one as a value to type again, read as {@link
     * #retypes} reads them within the step's inputs: a number under an input named for money is read in the currency
     * the inputs beside it name. Never throws: an input it can't read is unchecked.
     */
    public Retypes inputRetypes(Map<String, Object> arguments, String input, DoorKinds kinds) {
        if (arguments == null || input == null || !arguments.containsKey(input)) {
            return Retypes.NONE;
        }
        try {
            Map<String, Object> alone = new LinkedHashMap<>();
            alone.put(input, arguments.get(input));
            for (Map.Entry<String, Object> e : arguments.entrySet()) {
                if (e.getKey() != null && !input.equals(e.getKey())
                        && ValueShapes.hints(TextForms.normalise(e.getKey())).contains(NameHint.CURRENCY)) {
                    alone.put(e.getKey(), e.getValue());
                }
            }
            return retypes(alone, kinds, RequestValues.NONE);
        } catch (RuntimeException e) {
            return new Retypes(List.of(), false, true);
        }
    }

    /**
     * Build order step 87: the key of what the person typed for one value to type again, read the way the message was
     * read, or null when it isn't exactly one value of that kind. An amount may be typed with its currency or, in the
     * value's own currency, as a plain number.
     */
    public String typedKey(String kind, String typed, DoorKinds kinds) {
        if (kind == null || typed == null || typed.isBlank() || typed.length() > MAX_TYPED) {
            return null;
        }
        DoorKinds k = kinds == null ? DoorKinds.NONE : kinds;
        String t = TextForms.normalise(typed).strip();
        try {
            if (kind.startsWith(AMOUNT_KIND + ":")) {
                String currency = kind.substring(AMOUNT_KIND.length() + 1);
                AmountReader.Found read = AmountReader.read(t, currency, baseCurrency, List.of());
                Money m = read.amounts().size() == 1 && read.drops().isEmpty() ? read.amounts().get(0)
                        : read.amounts().isEmpty() && read.drops().isEmpty() ? AmountReader.plainAmount(t, currency)
                        : null;
                return m != null && m.problem() == null && m.op() != Money.Op.FULL && m.minor() != null
                        && currency.equals(m.currency()) ? m.currency() + ":" + m.minor() : null;
            }
            if (kind.startsWith(KIND_PREFIX)) {
                ValueKind v = k.byKey().get(kind.substring(KIND_PREFIX.length()));
                if (v == null) {
                    return null;
                }
                Set<String> keys = find(v, t, k.zone());
                return keys.size() == 1 ? keys.iterator().next() : null;
            }
            Kind a = Kind.valueOf(kind);
            if (a == Kind.DESTINATION) {
                return destinationKey(t);
            }
            if (a == Kind.PHONE && phoneValue(t) != null) {
                return phoneValue(t);
            }
            Set<String> keys = new LinkedHashSet<>();
            for (Address found : ValueShapes.addresses(t)) {
                if (found.kind() == a) {
                    keys.add(found.key());
                }
            }
            return keys.size() == 1 ? keys.iterator().next() : null;
        } catch (RuntimeException e) {
            return null;
        }
    }

    /**
     * Build order step 87: a value's plain words as the one meant ("an account number" reads "the account number"), for
     * the person's card.
     */
    public static String the(String words) {
        String w = words == null ? "" : words.strip();
        if (w.startsWith("an ")) {
            w = w.substring(3);
        } else if (w.startsWith("a ")) {
            w = w.substring(2);
        }
        return "the " + (w.isEmpty() ? "value" : w);
    }

    /** A kind's word for one value with its article, for a card ("a flight", "an order number"). */
    static String article(String one) {
        if (one == null || one.isBlank()) {
            return "a value";
        }
        String w = one.strip();
        return ("aeiou".indexOf(Character.toLowerCase(w.charAt(0))) >= 0 ? "an " : "a ") + w;
    }

    /** A destination as it is compared when typed again: its words, normalised, with spaces as one and no case. */
    static String destinationKey(String value) {
        String t = SPACES.matcher(TextForms.normalise(value).strip()).replaceAll(" ").toLowerCase(Locale.ROOT);
        return t.isEmpty() ? null : t;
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
                      Amounts money, Found found) {
        Deque<Node> stack = new ArrayDeque<>();
        stack.push(new Node(arguments, Set.of(), 1));
        while (!stack.isEmpty()) {
            Node n = stack.pop();
            Object v = n.value();
            if (v instanceof Map<?, ?> map) {
                String currency = currencyOf(map, n.currency());
                boolean sized = n.sized() || sized(map);
                for (Map.Entry<?, ?> e : map.entrySet()) {
                    String name = String.valueOf(e.getKey());
                    EnumSet<NameHint> own = EnumSet.noneOf(NameHint.class);
                    boolean sizedName = false;
                    for (String form : forms(name)) {
                        text(form, k, have, strong, found);
                        own.addAll(ValueShapes.hints(form));
                        sizedName |= sizedName(form);
                    }
                    EnumSet<NameHint> hints = EnumSet.copyOf(own);
                    hints.addAll(n.hints()); // a value under a recipient's object counts as one too
                    stack.push(new Node(e.getValue(), hints, n.depth() + 1, currency, sized || sizedName));
                }
            } else if (v instanceof Collection<?> list) {
                for (Object e : list) {
                    stack.push(new Node(e, n.hints(), n.depth() + 1, n.currency(), n.sized()));
                }
            } else if (v instanceof Object[] array) {
                for (Object e : array) {
                    stack.push(new Node(e, n.hints(), n.depth() + 1, n.currency(), n.sized()));
                }
            } else if (v instanceof Number number) {
                value(plain(number), true, n, k, r, have, strong, money, found);
            } else if (v != null && !(v instanceof Boolean)) {
                value(v.toString(), false, n, k, r, have, strong, money, found);
            }
        }
    }

    /**
     * The currency the numbers under one object's inputs named for money are read in: the one its inputs named for a
     * currency give ("currency": "EUR"), {@link #UNCLEAR} when one of them isn't a currency the gateway knows or two of
     * them differ, else the one the object sits in.
     */
    private static String currencyOf(Map<?, ?> map, String inherited) {
        String named = null;
        for (Map.Entry<?, ?> e : map.entrySet()) {
            if (!ValueShapes.hints(TextForms.normalise(String.valueOf(e.getKey()))).contains(NameHint.CURRENCY)) {
                continue;
            }
            String code = e.getValue() instanceof String str ? TextForms.normalise(str).strip()
                    .toUpperCase(Locale.ROOT) : null;
            if (code == null || !Money.knownCurrency(code) || named != null && !named.equals(code)) {
                return UNCLEAR;
            }
            named = code;
        }
        return named != null ? named : inherited;
    }

    /**
     * Whether an input's name gives its values' size ("amount_thousands", "priceInMillions", "fee_k"): a number under
     * it means more than it reads, so no amount there is read for sure. Only that input's values are affected.
     */
    private static boolean sizedName(String name) {
        for (String part : ValueShapes.nameParts(name)) {
            if (AmountReader.sizeWord(part)) {
                return true;
            }
        }
        return false;
    }

    /** Whether one of an object's inputs holds only a word for an amount's size ("unit": "thousand"). */
    private static boolean sized(Map<?, ?> map) {
        for (Object value : map.values()) {
            if (value instanceof String s && AmountReader.sizeWord(TextForms.normalise(s))) {
                return true;
            }
        }
        return false;
    }

    /**
     * One value: searched as text, then read by the names it sits under. An amount it holds counts once however many of
     * its forms show it: the form with the most amounts the request doesn't allow decides.
     */
    private void value(String raw, boolean number, Node at, DoorKinds k, RequestValues r, Have have,
                       List<ValueKind> strong, Amounts money, Found found) {
        Set<NameHint> hints = at.hints();
        List<String> forms = number ? List.of(raw) : forms(raw);
        int amounts = 0;
        int seen = 0;
        for (String form : forms) {
            text(form, k, have, strong, found);
            Tally t = amounts(form, money, strong, k.zone(), at.sized() ? null : found);
            amounts = Math.max(amounts, t.lacking());
            seen = Math.max(seen, t.found());
        }
        if (at.sized() && seen > 0) {
            found.unkeyed = true; // beside a size word, no amount is read for sure, so none can be typed again
        }
        if (hints.isEmpty()) {
            found.amounts += at.sized() ? seen : amounts; // beside a size word, no amount is read for sure
            return;
        }
        String first = forms.isEmpty() ? raw : forms.get(0);
        Set<Kind> byName = ValueShapes.underHints(hints, first, number);
        if (byName.contains(Kind.PHONE)) {
            String phone = phoneValue(first);
            if (phone != null && !have.addresses().contains(phone)) {
                found.addresses.add(Kind.PHONE);
                found.retype(Kind.PHONE.name(), phone, Kind.PHONE.words());
            }
        }
        if (byName.contains(Kind.AMOUNT) && seen == 0) {
            // A number under an input named for money, with no currency of its own: read in whole units of the input's
            // currency (the larger of the ways it could be meant), and allowed only when it fits the request.
            Money bare = AmountReader.plainAmount(first, money.forBare(at.currency()));
            amounts = bare != null && allowed(bare, money.ceilings()) ? 0 : 1;
            if (amounts > 0 && !at.sized()) {
                found.amount(bare);
            }
        }
        if (at.sized() && (seen > 0 || byName.contains(Kind.AMOUNT))) {
            amounts = Math.max(seen, 1); // beside a size word ("unit": "thousand"), no amount is read for sure
            found.unkeyed = true;
        }
        found.amounts += amounts;
        if (byName.contains(Kind.DESTINATION) && !first.isBlank() && !destinationInRequest(first, k, r, have)) {
            found.addresses.add(Kind.DESTINATION);
            if (!carriesAsked(forms.isEmpty() ? List.of(raw) : forms, k, strong, found)) {
                found.retype(Kind.DESTINATION.name(), destinationKey(first), Kind.DESTINATION.words());
            }
        }
    }

    /**
     * Build order step 87: whether a recipient or destination already carries an address, or a value of the door's
     * kinds, that the person types again: that value says where it goes, so the person isn't asked a second time.
     */
    private static boolean carriesAsked(List<String> forms, DoorKinds k, List<ValueKind> strong, Found found) {
        for (String form : forms) {
            for (Address a : ValueShapes.addresses(form)) {
                if (found.asks(a.kind().name(), a.key())) {
                    return true;
                }
            }
            String phone = phoneValue(form);
            if (phone != null && found.asks(Kind.PHONE.name(), phone)) {
                return true;
            }
            for (ValueKind kind : strong) {
                for (String key : find(kind, form, k.zone())) {
                    if (found.asks(KIND_PREFIX + kind.key(), key)) {
                        return true;
                    }
                }
            }
        }
        return false;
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

    /** One form of a text: its addresses the request lacks, its values of the door's strong kinds the request lacks. */
    private static void text(String t, DoorKinds k, Have have, List<ValueKind> strong, Found found) {
        for (Address a : ValueShapes.addresses(t)) {
            if (!have.addresses().contains(a.key())) {
                found.addresses.add(a.kind());
                found.retype(a.kind().name(), a.key(), a.kind().words());
            }
        }
        for (ValueKind kind : strong) {
            Set<String> known = have.kindKeys().getOrDefault(kind, Set.of());
            for (String key : find(kind, t, k.zone())) {
                if (!known.contains(key)) {
                    found.values.computeIfAbsent(kind, x -> new LinkedHashSet<>()).add(key);
                    found.retype(KIND_PREFIX + kind.key(), key, article(kind.one()));
                }
            }
        }
    }

    // ── Amounts of money (build order step 66) ────────────────────────────────────────────────────────────────

    /**
     * The amounts of money one form of a text holds, and how many of them the request doesn't allow: each the reader
     * keeps, allowed when it fits one of the request's amounts; each it reads but can't keep (its currency unclear,
     * more decimals than its currency has, too many digits, too many amounts); each other place the shapes find an
     * amount and the reader reads none ("$3.1K"); and an amount written in words anywhere else. Only the first can be
     * allowed: the others can't be read for sure. The digits of a value of the door's strong kinds right before an
     * amount are the value's, as in the person's own words (build order step 115).
     */
    private static Tally amounts(String text, Amounts money, List<ValueKind> strong, ZoneId zone, Found found) {
        // An amount's parts read together however they are spaced: a run of spaces as one, a run with a line break as
        // one line break ("$12   thousand" is "$12 thousand").
        String t = SPACES.matcher(text).replaceAll(r -> r.group().indexOf('\n') >= 0 || r.group().indexOf('\r') >= 0
                ? "\n" : " ");
        List<int[]> values = new ArrayList<>();
        for (ValueKind kind : strong) {
            for (Place p : places(kind, t, zone)) {
                values.add(new int[]{p.start(), p.end()});
            }
        }
        AmountReader.Found read = AmountReader.read(t, money.doorCurrency(), money.baseCurrency(), List.of(), values);
        int seen = 0;
        int lacking = 0;
        for (Money m : read.amounts()) {
            seen++;
            if (!allowed(m, money.ceilings())) {
                lacking++;
                if (found != null) {
                    found.amount(m); // build order step 87: an amount to type again
                }
            }
        }
        seen += read.drops().size();
        lacking += read.drops().size();
        List<int[]> shapes = ValueShapes.amountPlaces(t);
        int unread = read.drops().size();
        for (int[] place : shapes) {
            if (!overlapsAny(place, read.places())) {
                seen++;
                lacking++;
                unread++;
            }
        }
        if (ValueShapes.amountInWords(blank(t, read.places(), shapes))) {
            seen++;
            lacking++;
            unread++;
        }
        if (found != null && unread > 0) {
            found.unkeyed = true; // an amount found but not read for sure can't be typed again
        }
        return new Tally(seen, lacking);
    }

    /**
     * Whether a request allows an amount: one of its amounts in the same currency is at least as large (each amount a
     * request names is the most it may move, whether it was named exactly or as a limit). The full amount, which names
     * no number, allows none, and an amount the reader couldn't keep is never allowed.
     */
    static boolean allowed(Money amount, List<Money> ceilings) {
        if (amount == null || amount.op() == Money.Op.FULL || amount.problem() != null || ceilings == null) {
            return false;
        }
        for (Money c : ceilings) {
            if (c != null && c.op() != Money.Op.FULL && c.problem() == null && c.currency().equals(amount.currency())
                    && amount.minor() <= c.minor()) {
                return true;
            }
        }
        return false;
    }

    private static boolean overlapsAny(int[] place, List<int[]> places) {
        for (int[] p : places) {
            if (place[0] < p[1] && p[0] < place[1]) {
                return true;
            }
        }
        return false;
    }

    /** The text with the places already read as amounts blanked out, so they aren't read again as words. */
    private static String blank(String t, List<int[]> read, List<int[]> shapes) {
        if (read.isEmpty() && shapes.isEmpty()) {
            return t;
        }
        char[] c = t.toCharArray();
        for (List<int[]> places : List.of(read, shapes)) {
            for (int[] p : places) {
                for (int i = Math.max(0, p[0]); i < Math.min(c.length, p[1]); i++) {
                    c[i] = ' ';
                }
            }
        }
        return new String(c);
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
        for (Place p : places(kind, text, zone)) {
            keys.add(p.key());
        }
        return keys;
    }

    /**
     * Build order step 84: one value of a kind found in a text, where it is (start inclusive, end exclusive), with its
     * key and how the kind shows it.
     */
    public record Place(int start, int end, String key, String shown) {
    }

    /**
     * Each value of a kind in a text, where it is, in text order, read as {@link #find} reads them: the longest reading
     * first, never two readings over one word, a word that reads as no value read again in its pieces.
     */
    public static List<Place> places(ValueKind kind, String text, ZoneId zone) {
        List<Place> out = new ArrayList<>();
        if (kind == null || text == null || text.isEmpty()) {
            return out;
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
                    out.add(new Place(from, to, read.get().key(), read.get().shown()));
                    taken = j - i + 1;
                    break;
                }
            }
            if (taken == 0) {
                int[] w = words.get(i);
                for (int[] piece : words(text, w[0], w[1], true)) {
                    if (piece[1] - piece[0] <= ValueKind.MAX_VALUE && (piece[0] != w[0] || piece[1] != w[1])) {
                        kind.read(text.substring(piece[0], piece[1]), zone).ifPresent(r ->
                                out.add(new Place(piece[0], piece[1], r.key(), r.shown())));
                    }
                }
            }
            i += Math.max(1, taken);
        }
        return out;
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
