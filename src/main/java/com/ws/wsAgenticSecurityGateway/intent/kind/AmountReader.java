package com.ws.wsAgenticSecurityGateway.intent.kind;

import com.ws.wsAgenticSecurityGateway.intent.model.Money;

import java.math.BigDecimal;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.Currency;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Reads the amounts of money a person's words name (build order step 64), by code, never by the model: a number with a
 * currency next to it, as an ISO 4217 code ("USD 5,000", "40 EUR"), a sign ("$5,000", "40€") or a currency word
 * ("40 euros"). Each is kept in its currency's smallest unit, at most this amount when a limit word sits right next to
 * it ("up to $50", "$50 max"), else exactly this amount.
 *
 * <p>A sign or word several currencies share ("$", "dollars", "¥") is read as the door's own currency when its config
 * pack names one of that family, else as the gateway's base currency when that is one of them, else not at all. An
 * amount with more decimals than its currency has, or too many digits, isn't kept either. Nothing is guessed: what
 * isn't kept is noted (the note names the reason only, never the words).
 *
 * <p>A word for the amount's size right after its number is part of it ("$1.5 million", "₹2 lakh", "12k EUR"), read
 * exactly; a short form that means different sizes to different readers ("$12 M") isn't kept. Nor is an amount whose
 * number goes on past what could be read: more digits grouped by a space ("€12 000"), an apostrophe or another mark
 * ("CHF 1'200", "1’200 €"), a range ("€450-900", "€450 – 900") or a number word ("$12 thousand five hundred"), nor
 * one with a sign of its own ("EUR -450"): what such an amount is can't be told for sure. Digits that end a value of
 * their own right before an amount are that value's, never its number's ("PAY-90315, 120 euros", build order step 115).
 *
 * <p>The same reader reads the amounts a message one agent hands to another carries (build order step 66), so an amount
 * in a handover is read exactly as the person's own words would be, and compared with what the request allows.
 */
public final class AmountReader {

    /**
     * What was read, what wasn't kept and why, and every place that was read as an amount, kept or not.
     *
     * @param amounts the amounts kept
     * @param drops   why each place read as an amount wasn't kept (the reason only, never the words)
     * @param places  where each place read as an amount starts and ends, kept or not (start inclusive, end exclusive)
     */
    public record Found(List<Money> amounts, List<String> drops, List<int[]> places) {
    }

    /** At most this many amounts are kept for one request; past it the rest are noted, not kept. */
    static final int MOST = 20;

    /**
     * A number as people write an amount: digits, with group commas, and a decimal part. It ends with a digit, so a
     * comma after it ("$900, then") is the sentence's, not the number's. A sign before it ("EUR -450") is taken with it,
     * so that the amount is noted as not plain rather than read without its sign.
     */
    private static final String NUMBER = "(?<number>(?:[-+\u2212]\\h?)?\\d(?:[\\d,]*\\d)?(?:\\.\\d+)?)";
    /** The same number, checked whole: plain, grouped in threes, or grouped in twos then three. */
    private static final Pattern PLAIN_NUMBER = Pattern.compile(
            "^(\\d+|\\d{1,3}(,\\d{3})+|\\d{1,2}(,\\d{2})*,\\d{3})(\\.\\d+)?$");
    /**
     * Nothing that continues a word or a number right after it. A number that goes on past another mark ("1'200",
     * "1’200") is read, then noted as one that goes on (see goesOn), so it is never read as its first digits only.
     */
    private static final String NUMBER_END = "(?![\\p{L}\\p{N}]|[.,]\\d)";

    /** Signs written with one currency only, longest first so "US$" is read before "$". */
    private static final Map<String, Set<String>> SIGNS = new LinkedHashMap<>();
    /** Currency words written after a number, and the currencies each may be. */
    private static final Map<String, Set<String>> WORDS = new LinkedHashMap<>();
    /**
     * Words for an amount's size right after its number, and the power of ten each stands for ("$1.5 million" is
     * 1,500,000 dollars, "₹2 lakh" 200,000 rupees). Each means one size wherever English is written (a billion is a
     * thousand million), so it is read exactly; several in a row multiply ("a hundred thousand").
     */
    private static final Map<String, Integer> SCALES = new LinkedHashMap<>();
    /**
     * Short forms of a size that don't mean one size to every reader ("12 M" is a million to most and a thousand to
     * some, "5 L" a lakh or litres): an amount written with one isn't kept.
     */
    static final Set<String> UNCLEAR_SCALES = Set.of("m", "mm", "b", "t", "tn", "tr", "cr", "l");

    static {
        SIGNS.put("US$", Set.of("USD"));
        SIGNS.put("CA$", Set.of("CAD"));
        SIGNS.put("AU$", Set.of("AUD"));
        SIGNS.put("NZ$", Set.of("NZD"));
        SIGNS.put("HK$", Set.of("HKD"));
        SIGNS.put("MX$", Set.of("MXN"));
        SIGNS.put("C$", Set.of("CAD"));
        SIGNS.put("A$", Set.of("AUD"));
        SIGNS.put("S$", Set.of("SGD"));
        SIGNS.put("R$", Set.of("BRL"));
        SIGNS.put("$", union(named("Dollar"), named("Peso")));
        SIGNS.put("£", named("Pound"));
        SIGNS.put("¥", Set.of("JPY", "CNY"));
        SIGNS.put("€", Set.of("EUR"));
        SIGNS.put("₹", Set.of("INR"));
        SIGNS.put("₩", Set.of("KRW"));
        SIGNS.put("₽", Set.of("RUB"));
        SIGNS.put("₺", Set.of("TRY"));
        SIGNS.put("₪", Set.of("ILS"));
        SIGNS.put("₦", Set.of("NGN"));
        SIGNS.put("₱", Set.of("PHP"));
        SIGNS.put("฿", Set.of("THB"));
        SIGNS.put("₫", Set.of("VND"));
        SIGNS.put("₴", Set.of("UAH"));
        WORDS.put("dollars", named("Dollar"));
        WORDS.put("dollar", named("Dollar"));
        WORDS.put("pesos", named("Peso"));
        WORDS.put("peso", named("Peso"));
        WORDS.put("euros", Set.of("EUR"));
        WORDS.put("euro", Set.of("EUR"));
        WORDS.put("rupees", named("Rupee"));
        WORDS.put("rupee", named("Rupee"));
        WORDS.put("yen", Set.of("JPY"));
        WORDS.put("yuan", Set.of("CNY"));
        WORDS.put("renminbi", Set.of("CNY"));
        for (String w : List.of("hundred", "hundreds")) {
            SCALES.put(w, 2);
        }
        for (String w : List.of("thousand", "thousands", "k")) {
            SCALES.put(w, 3);
        }
        for (String w : List.of("lakh", "lakhs", "lac", "lacs")) {
            SCALES.put(w, 5);
        }
        for (String w : List.of("million", "millions", "mn")) {
            SCALES.put(w, 6);
        }
        for (String w : List.of("crore", "crores")) {
            SCALES.put(w, 7);
        }
        for (String w : List.of("billion", "billions", "bn")) {
            SCALES.put(w, 9);
        }
        for (String w : List.of("trillion", "trillions")) {
            SCALES.put(w, 12);
        }
    }

    /** One word for a size, whole (not the start of a longer word), in any case. */
    private static final String SCALE_WORD = "(?i:(?:" + alternatives(union(SCALES.keySet(), UNCLEAR_SCALES))
            + ")(?![\\p{L}\\p{N}]))";
    /** The size words right after a number, if any: one, or several in a row. */
    private static final String SCALE = "(?:\\s{0,2}(?<scale>" + SCALE_WORD + "(?:\\s{1,2}" + SCALE_WORD + ")*))?";
    /** Number words, whole, as an amount's number may go on in them ("$12 thousand five hundred"). */
    private static final String NUMBER_WORD = "(?:zero|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve"
            + "|thirteen|fourteen|fifteen|sixteen|seventeen|eighteen|nineteen|twenty|thirty|forty|fifty|sixty|seventy"
            + "|eighty|ninety|hundreds?|thousands?|millions?|billions?|trillions?|lakhs?|lacs?|crores?)(?![\\p{L}])";
    /** A number word other than a lone "one" ("$450 one way" is read; "$12 one hundred" isn't). */
    private static final String MORE_WORDS = "(?:(?!one(?![\\p{L}]))" + NUMBER_WORD + "|one\\h+" + NUMBER_WORD + ")";
    /**
     * Right after an amount whose sign or code comes first: three more digits after a space ("€12 000", "$1, 500"),
     * more digits after any other mark ("CHF 1'200", "€450-900"), or a range's dash and another number ("€450 – 900").
     */
    private static final Pattern GROUP_AFTER = Pattern.compile("^(?:,?\\h{1,2}\\d{3}(?![\\d\\p{L}])"
            + "|[^\\s\\p{L}\\p{N}]\\d|\\h{1,2}[-\u2013\u2014\u2212~]\\h{0,2}\\d)");
    /** Right after an amount whose sign or code comes first: a number word ("$12 thousand five hundred"). */
    private static final Pattern WORD_AFTER_AMOUNT = Pattern.compile("(?iu)^\\h{1,2}" + MORE_WORDS);
    /**
     * Right before an amount whose sign, code or word comes last: a digit and a space ("12 000 €", "1, 500 €"), a digit
     * and any other mark ("1'200 €", "400-450 EUR"), or a number and a range's dash ("400 – 450 EUR").
     */
    private static final Pattern GROUP_BEFORE = Pattern.compile("(?:\\d,?\\h{1,2}|\\d[^\\s\\p{L}\\p{N}]"
            + "|\\d\\h{1,2}[-\u2013\u2014\u2212~]\\h{0,2})$");
    /**
     * What stands between a value of its own and an amount after it: a space, after a comma or not, or a dash between
     * spaces ("PAY-90315, 120 euros", "PAY-90315 – 120 euros").
     */
    private static final Pattern GAP_BEFORE = Pattern.compile("(?:,?\\h{1,2}|\\h{1,2}[\u2013\u2014~]\\h{0,2})$");
    private static final int GAP_WINDOW = 8;
    /** The most characters of a code looked at right before an amount; a longer one is never taken for a value. */
    private static final int CODE_MOST = 64;
    /** A group of a number written with spaces has three digits at most: a longer run of digits never starts one. */
    private static final int GROUP_MOST = 3;
    /** Right before an amount whose sign, code or word comes last: a number word ("twelve thousand 500 €"). */
    private static final Pattern WORD_BEFORE_AMOUNT = Pattern.compile("(?iu)(?<![\\p{L}])(?!one(?![\\p{L}]))"
            + NUMBER_WORD + "\\h{1,2}$");

    /**
     * Codes of real currencies that are also everyday words in capitals ("TOP 10", "ALL 3"): never read as a currency
     * next to a number. Their signs still read.
     */
    static final Set<String> WORD_CODES = Set.of("ALL", "BOB", "CUP", "MAD", "MOP", "PEN", "SOS", "TOP", "TRY");

    private static final Pattern SIGN_BEFORE = Pattern.compile("(?<![\\p{L}\\p{N}$])(?<marker>"
            + alternatives(SIGNS.keySet()) + ")\\s{0,2}" + NUMBER + SCALE + NUMBER_END);
    private static final Pattern SIGN_AFTER = Pattern.compile("(?<![\\p{L}\\p{N}.,])" + NUMBER + SCALE
            + "\\s{0,2}(?<marker>" + alternatives(SIGNS.keySet()) + ")(?![\\p{L}\\p{N}])");
    private static final Pattern CODE_BEFORE = Pattern.compile("(?<![\\p{L}\\p{N}])(?<marker>[A-Z]{3})\\s{0,2}" + NUMBER
            + SCALE + NUMBER_END);
    private static final Pattern CODE_AFTER = Pattern.compile("(?<![\\p{L}\\p{N}.,])" + NUMBER + SCALE
            + "\\s{0,2}(?<marker>[A-Z]{3})(?![\\p{L}\\p{N}])");
    private static final Pattern WORD_AFTER = Pattern.compile("(?iu)(?<![\\p{L}\\p{N}.,])" + NUMBER + SCALE
            + "\\s{0,2}(?<marker>" + alternatives(WORDS.keySet()) + ")(?![\\p{L}\\p{N}])");

    /** A limit word right before an amount: "up to", "at most", "no more than", "max", "under", "a budget of"... */
    private static final Pattern LIMIT_BEFORE = Pattern.compile(
            "(?iu)(?<![\\p{L}])(?:up\\s*to|at\\s+most|no\\s+more\\s+than|not\\s+more\\s+than|max(?:imum)?(?:\\s+of)?"
                    + "|less\\s+than|under|below|within|budget(?:\\s+(?:of|is))?|cap(?:ped)?\\s+(?:of|at))\\s*:?\\s*$");
    /** A limit word right after an amount: "max", "at most", "tops", "or less". */
    private static final Pattern LIMIT_AFTER = Pattern.compile(
            "(?iu)^\\s*(?:at\\s+most|max(?:imum)?|tops|or\\s+(?:less|under|below))(?![\\p{L}])");
    private static final int LIMIT_WINDOW = 32;

    /**
     * Build order step 101: a number that stands by itself: not part of a word, of a code ("INV-90312", "#4471"), of a
     * date or a time ("2026-12-27", "10:30") or of a share ("10%").
     */
    private static final Pattern NUMBER_ALONE = Pattern.compile("(?<![\\p{L}\\p{N}#])"
            + "(?<![\\p{L}\\p{N}][-_\u2010-\u2015])(?<!\\d[:/.,'\u2019])\\d(?:[\\d,]*\\d)?(?:\\.\\d+)?"
            + "(?![\\p{L}\\p{N}]|\\h?%|[-_\u2010-\u2015][\\p{L}\\p{N}]|[:/.,'\u2019]\\d)");

    private AmountReader() {
    }

    /**
     * The amounts of money the words name.
     *
     * @param words        the person's exact words
     * @param doorCurrency the currency the door's config pack reads amounts in, or null
     * @param baseCurrency the gateway's own currency, or null
     * @param skip         places in the words that belong to other values (what the request is about, how many, who it
     *                     goes to): an amount there isn't read, and their digits are never part of an amount's number
     */
    public static Found read(String words, String doorCurrency, String baseCurrency, List<int[]> skip) {
        return read(words, doorCurrency, baseCurrency, skip, skip);
    }

    /**
     * As {@link #read(String, String, String, List)}, telling the places no amount is read in from the places of other
     * values (build order step 115): in a message an agent wrote, an amount is read wherever it stands, also inside a
     * value, and the digits of a value right before an amount still aren't part of its number.
     *
     * @param skip   places an amount isn't read in
     * @param values places of other values, whose digits are never part of an amount's number
     */
    public static Found read(String words, String doorCurrency, String baseCurrency, List<int[]> skip,
                             List<int[]> values) {
        List<Money> amounts = new ArrayList<>();
        List<String> drops = new ArrayList<>();
        if (words == null || words.isEmpty()) {
            return new Found(amounts, drops, List.of());
        }
        List<Candidate> found = new ArrayList<>();
        collect(found, SIGN_BEFORE.matcher(words), false, false);
        collect(found, SIGN_AFTER.matcher(words), false, true);
        collect(found, CODE_BEFORE.matcher(words), true, false);
        collect(found, CODE_AFTER.matcher(words), true, true);
        collect(found, WORD_AFTER.matcher(words), false, true);
        found.sort((a, b) -> a.start != b.start ? Integer.compare(a.start, b.start) : Integer.compare(b.end, a.end));

        List<int[]> taken = new ArrayList<>(skip == null ? List.of() : skip);
        List<int[]> places = new ArrayList<>();
        for (Candidate c : found) {
            if (overlaps(c.start, c.end, taken)) {
                continue;
            }
            taken.add(new int[]{c.start, c.end});
            places.add(new int[]{c.start, c.end});
            if (amounts.size() >= MOST) {
                drops.add("amount: more than " + MOST + " amounts in the message");
                break;
            }
            String currency = c.code ? code(c.marker) : resolve(family(c.marker), doorCurrency, baseCurrency);
            if (currency == null) {
                drops.add("amount: its currency isn't clear");
                continue;
            }
            String number = c.number.replace(",", "");
            if (!PLAIN_NUMBER.matcher(c.number).matches()
                    || goesOn(words, c, values == null ? List.of() : values)) {
                drops.add("amount: not a plain number");
                continue;
            }
            Integer power = power(c.scale);
            if (power == null) {
                drops.add("amount: its size is written in a short form with more than one meaning");
                continue;
            }
            int fraction = Math.max(0, Currency.getInstance(currency).getDefaultFractionDigits());
            int point = number.indexOf('.');
            if (power == 0 && point >= 0 && number.length() - point - 1 > fraction) {
                // "€1.200" is twelve hundred to many readers: more decimals than the currency has is never read, not
                // even trailing zeros.
                drops.add("amount: more decimals than its currency has");
                continue;
            }
            BigInteger minor;
            try {
                minor = new BigDecimal(number).movePointRight(power + fraction).toBigIntegerExact();
            } catch (ArithmeticException e) {
                drops.add("amount: more decimals than its currency has");
                continue;
            }
            if (minor.toString().length() > Money.MINOR_DIGITS_MOST) {
                drops.add("amount: too large");
                continue;
            }
            Money.Op op = limitNear(words, c.start, c.end) ? Money.Op.LE : Money.Op.EQ;
            amounts.add(new Money(currency, minor.longValueExact(), op, c.start, c.end));
        }
        return new Found(List.copyOf(amounts), List.copyOf(drops), List.copyOf(places));
    }

    /**
     * A number with no currency of its own ("1,500.50", as an input named for money holds one) read in one currency's
     * smallest unit, by the rules an amount in words is read by: a plain or grouped number, no more decimals than the
     * currency has, at most {@value Money#MINOR_DIGITS_MOST} digits. Null when it isn't one, or the currency isn't one
     * the gateway knows (build order step 66).
     */
    public static Money plainAmount(String number, String currency) {
        if (number == null || currency == null || !Money.knownCurrency(currency)) {
            return null;
        }
        String n = number.strip();
        if (!PLAIN_NUMBER.matcher(n).matches()) {
            return null;
        }
        int fraction = Math.max(0, Currency.getInstance(currency).getDefaultFractionDigits());
        int point = n.indexOf('.');
        if (point >= 0 && n.length() - point - 1 > fraction) {
            return null; // "1.200" isn't read as 1.20: more decimals than the currency has, trailing zeros too
        }
        try {
            BigInteger minor = new BigDecimal(n.replace(",", "")).movePointRight(fraction).toBigIntegerExact();
            if (minor.toString().length() > Money.MINOR_DIGITS_MOST) {
                return null;
            }
            return new Money(currency, minor.longValueExact(), Money.Op.EQ, 0, n.length());
        } catch (ArithmeticException | NumberFormatException e) {
            return null;
        }
    }

    /**
     * Build order step 101: a text that is one amount of money with its currency and nothing else ("USD 84.00", "up to
     * $84"), its currency said once or twice ("$84.00 USD"). Null for any other text: what stands beside an amount may
     * change it ("USD 84 and the rest", "9000 (was USD 84)").
     */
    public static Money wholeAmount(String words, String doorCurrency, String baseCurrency) {
        String t = words == null ? "" : words.strip();
        Money m = alone(t, doorCurrency, baseCurrency);
        int first = t.indexOf(' ');
        if (m != null || first < 0) {
            return m;
        }
        int last = t.lastIndexOf(' ');
        for (String[] said : new String[][]{{t.substring(0, first), t.substring(first)},
                {t.substring(last + 1), t.substring(0, last)}}) {
            String currency = said[0].toUpperCase(Locale.ROOT);
            if (Money.knownCurrency(currency) && !WORD_CODES.contains(currency)) {
                Money plain = plainAmount(said[1], currency);
                Money beside = plain != null ? plain : alone(said[1].strip(), currency, baseCurrency);
                if (beside != null && currency.equals(beside.currency())) {
                    return beside;
                }
            }
        }
        return null;
    }

    /** The one amount a text holds with nothing beside it but a word for a limit; null when it isn't that. */
    private static Money alone(String t, String doorCurrency, String baseCurrency) {
        Found found = read(t, doorCurrency, baseCurrency, List.of());
        if (found.amounts().size() != 1 || !found.drops().isEmpty()) {
            return null;
        }
        Money m = found.amounts().get(0);
        int[] at = placeWithLimit(t, m);
        return (t.substring(0, at[0]) + t.substring(at[1])).isBlank() ? m : null;
    }

    /**
     * Build order step 101: the numbers that stand by themselves in a text, outside the places given, each read in one
     * currency: what else an input that holds an amount may mean by it ("9000 (was USD 84)"). Null for one that can't
     * be read ("84,9000"), and for those after the first {@value #MOST}.
     */
    static List<Money> numbers(String words, String currency, List<int[]> skip) {
        List<Money> out = new ArrayList<>();
        Matcher m = NUMBER_ALONE.matcher(words == null ? "" : words);
        while (out.size() <= MOST && m.find()) {
            if (!overlaps(m.start(), m.end(), skip)) {
                out.add(out.size() < MOST ? plainAmount(m.group(), currency) : null);
            }
        }
        return out;
    }

    /**
     * Whether a whole value is a word for an amount's size ("thousand", "k", "million", "lakh", "mm"), as an input next
     * to a number may hold one ("unit": "thousand"). A single letter other than "k" isn't counted: on its own it is
     * more often the size of something else (build order step 66).
     */
    public static boolean sizeWord(String value) {
        if (value == null) {
            return false;
        }
        String w = value.strip().toLowerCase(Locale.ROOT);
        return SCALES.containsKey(w) || UNCLEAR_SCALES.contains(w) && w.length() > 1;
    }

    // ── Helpers ──────────────────────────────────────────────────────────────────────────────────────

    /**
     * A place that may be an amount: its span, the sign, code or word, the number as written, the words for its size
     * (or null), whether the marker is a code and whether it comes after the number.
     */
    private record Candidate(int start, int end, String marker, String number, String scale, boolean code,
                             boolean markerAfter) {
    }

    private static void collect(List<Candidate> out, Matcher m, boolean code, boolean markerAfter) {
        while (m.find()) {
            String marker = m.group("marker");
            if (code && (WORD_CODES.contains(marker) || !Money.knownCurrency(marker))) {
                continue;
            }
            out.add(new Candidate(m.start(), m.end(), marker, m.group("number"), m.group("scale"), code,
                    markerAfter));
        }
    }

    /**
     * The power of ten the size words after a number stand for: 0 for none, the sum for several, null when one of
     * them is a short form with more than one meaning.
     */
    private static Integer power(String scale) {
        if (scale == null) {
            return 0;
        }
        int sum = 0;
        for (String w : scale.strip().split("\\s+")) {
            Integer p = SCALES.get(w.toLowerCase(Locale.ROOT));
            if (p == null) {
                return null;
            }
            sum += p;
        }
        return sum;
    }

    /**
     * Whether an amount's number goes on past the place read, so what was read may be only part of it: after it when
     * its sign or code comes first ("€12 000", "$1, 500", "$12 thousand five hundred"), before it when its sign, code
     * or word comes last ("12 000 €", "twelve thousand 500 euros"), unless those digits end a value of their own.
     */
    private static boolean goesOn(String words, Candidate c, List<int[]> values) {
        if (c.markerAfter) {
            String before = words.substring(Math.max(0, c.start - LIMIT_WINDOW), c.start);
            return GROUP_BEFORE.matcher(before).find() && !endsAnotherValue(words, c, values)
                    || WORD_BEFORE_AMOUNT.matcher(before).find();
        }
        String after = words.substring(c.end, Math.min(words.length(), c.end + LIMIT_WINDOW));
        return GROUP_AFTER.matcher(after).find() || WORD_AFTER_AMOUNT.matcher(after).find();
    }

    /**
     * Build order step 115: whether the digits right before an amount whose sign, code or word comes last end a value
     * of their own, so they aren't the start of its number: "PAY-90315, 120 euros" names a payment and 120 euros. They
     * do at the end of a given value that has letters ("BA 117, 450 euros"), or that has digits alone but more of them
     * than a group of a number ("4471, 120 euros"); and at the end of any written code with letters that ends in more
     * digits than that ("PAY-90315"), unless its letters are a currency's ("EUR12000 500 €"). An amount that starts
     * with a zero ("T-12 000 €") is a group of digits, never an amount of its own.
     */
    private static boolean endsAnotherValue(String words, Candidate c, List<int[]> values) {
        if (c.number.length() > 1 && c.number.charAt(0) == '0' && Character.isDigit(c.number.charAt(1))) {
            return false;
        }
        int from = Math.max(0, c.start - GAP_WINDOW);
        Matcher gap = GAP_BEFORE.matcher(words.substring(from, c.start));
        if (!gap.find()) {
            return false;
        }
        int end = from + gap.start();
        for (int[] v : values) {
            if (v[0] < end && end <= v[1]) {
                String value = words.substring(v[0], end);
                if (value.chars().anyMatch(Character::isLetter) || lastDigits(value) > GROUP_MOST) {
                    return true;
                }
            }
        }
        int start = end;
        while (start > 0 && end - start < CODE_MOST && ofCode(words.charAt(start - 1))) {
            start--;
        }
        if (end - start >= CODE_MOST) {
            return false;
        }
        String code = words.substring(start, end);
        String letters = code.replaceAll("[^\\p{L}]", "").toUpperCase(Locale.ROOT);
        return !letters.isEmpty() && !Money.knownCurrency(letters) && lastDigits(code) > GROUP_MOST;
    }

    /** How many digits a text ends in. */
    private static int lastDigits(String text) {
        int digits = 0;
        while (digits < text.length() && Character.isDigit(text.charAt(text.length() - 1 - digits))) {
            digits++;
        }
        return digits;
    }

    /** A character a written code has: a letter, a digit, or a mark that joins its parts ("PAY-90315", "#4471"). */
    private static boolean ofCode(char c) {
        return Character.isLetterOrDigit(c) || "-_#/:".indexOf(c) >= 0;
    }

    /** The currency an ISO code names, or null. */
    private static String code(String marker) {
        return Money.knownCurrency(marker) ? marker : null;
    }

    /** The currencies a sign or word may be. */
    private static Set<String> family(String marker) {
        Set<String> s = SIGNS.get(marker);
        if (s == null) {
            s = WORDS.get(marker.toLowerCase(Locale.ROOT));
        }
        return s == null ? Set.of() : s;
    }

    /** One currency of the family: the only one, else the door's, else the gateway's, else none. */
    static String resolve(Set<String> family, String doorCurrency, String baseCurrency) {
        if (family.size() == 1) {
            return family.iterator().next();
        }
        if (doorCurrency != null && family.contains(doorCurrency)) {
            return doorCurrency;
        }
        if (baseCurrency != null && family.contains(baseCurrency)) {
            return baseCurrency;
        }
        return null;
    }

    /**
     * The place an amount takes in the words together with the limit word that makes it "at most" ("at most $900",
     * "900 dollars max"): that limit word is the amount's, so a quantity next to it isn't read as a limit.
     */
    public static int[] placeWithLimit(String words, Money m) {
        int start = m.start();
        int end = m.end();
        if (m.op() == Money.Op.LE) {
            int from = Math.max(0, m.start() - LIMIT_WINDOW);
            Matcher b = LIMIT_BEFORE.matcher(words.substring(from, m.start()));
            if (b.find()) {
                start = from + b.start();
            }
            Matcher a = LIMIT_AFTER.matcher(words.substring(m.end(), Math.min(words.length(), m.end() + LIMIT_WINDOW)));
            if (a.find()) {
                end = m.end() + a.end();
            }
        }
        return new int[]{start, end};
    }

    private static boolean limitNear(String words, int start, int end) {
        String before = words.substring(Math.max(0, start - LIMIT_WINDOW), start);
        String after = words.substring(end, Math.min(words.length(), end + LIMIT_WINDOW));
        return LIMIT_BEFORE.matcher(before).find() || LIMIT_AFTER.matcher(after).find();
    }

    private static boolean overlaps(int start, int end, List<int[]> spans) {
        for (int[] t : spans) {
            if (start < t[1] && t[0] < end) {
                return true;
            }
        }
        return false;
    }

    /** The currencies the gateway knows whose English name has this word ("Dollar": USD, CAD, AUD...). */
    private static Set<String> named(String word) {
        Set<String> out = new TreeSet<>();
        for (Currency c : Currency.getAvailableCurrencies()) {
            if (c.getDefaultFractionDigits() >= 0 && c.getDisplayName(Locale.ENGLISH).contains(word)) {
                out.add(c.getCurrencyCode());
            }
        }
        return Set.copyOf(out);
    }

    private static Set<String> union(Set<String> a, Set<String> b) {
        Set<String> out = new TreeSet<>(a);
        out.addAll(b);
        return Set.copyOf(out);
    }

    private static String alternatives(Set<String> keys) {
        List<String> sorted = new ArrayList<>(keys);
        sorted.sort((x, y) -> Integer.compare(y.length(), x.length()));
        StringBuilder sb = new StringBuilder();
        for (String k : sorted) {
            if (sb.length() > 0) {
                sb.append('|');
            }
            sb.append(Pattern.quote(k));
        }
        return sb.toString();
    }
}
