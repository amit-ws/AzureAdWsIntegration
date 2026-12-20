package com.ws.wsAgenticSecurityGateway.intent.capture;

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
 */
final class AmountReader {

    /** What was read, and what wasn't kept and why. */
    record Found(List<Money> amounts, List<String> drops) {
    }

    /** At most this many amounts are kept for one request; past it the rest are noted, not kept. */
    static final int MOST = 20;

    /**
     * A number as people write an amount: digits, with group commas, and a decimal part. It ends with a digit, so a
     * comma after it ("$900, then") is the sentence's, not the number's.
     */
    private static final String NUMBER = "(\\d(?:[\\d,]*\\d)?(?:\\.\\d+)?)";
    /** The same number, checked whole: plain, grouped in threes, or grouped in twos then three. */
    private static final Pattern PLAIN_NUMBER = Pattern.compile(
            "^(\\d+|\\d{1,3}(,\\d{3})+|\\d{1,2}(,\\d{2})*,\\d{3})(\\.\\d+)?$");
    /** Nothing that continues a number or a word right after it. */
    private static final String NUMBER_END = "(?![\\p{L}\\p{N}]|[.,]\\d)";

    /** Signs written with one currency only, longest first so "US$" is read before "$". */
    private static final Map<String, Set<String>> SIGNS = new LinkedHashMap<>();
    /** Currency words written after a number, and the currencies each may be. */
    private static final Map<String, Set<String>> WORDS = new LinkedHashMap<>();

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
    }

    /**
     * Codes of real currencies that are also everyday words in capitals ("TOP 10", "ALL 3"): never read as a currency
     * next to a number. Their signs still read.
     */
    static final Set<String> WORD_CODES = Set.of("ALL", "BOB", "CUP", "MAD", "MOP", "PEN", "SOS", "TOP", "TRY");

    private static final Pattern SIGN_BEFORE = Pattern.compile("(?<![\\p{L}\\p{N}$])(" + alternatives(SIGNS.keySet())
            + ")\\s{0,2}" + NUMBER + NUMBER_END);
    private static final Pattern SIGN_AFTER = Pattern.compile("(?<![\\p{L}\\p{N}.,])" + NUMBER + "\\s{0,2}("
            + alternatives(SIGNS.keySet()) + ")(?![\\p{L}\\p{N}])");
    private static final Pattern CODE_BEFORE = Pattern.compile("(?<![\\p{L}\\p{N}])([A-Z]{3})\\s{0,2}" + NUMBER
            + NUMBER_END);
    private static final Pattern CODE_AFTER = Pattern.compile("(?<![\\p{L}\\p{N}.,])" + NUMBER
            + "\\s{0,2}([A-Z]{3})(?![\\p{L}\\p{N}])");
    private static final Pattern WORD_AFTER = Pattern.compile("(?iu)(?<![\\p{L}\\p{N}.,])" + NUMBER + "\\s{0,2}("
            + alternatives(WORDS.keySet()) + ")(?![\\p{L}\\p{N}])");

    /** A limit word right before an amount: "up to", "at most", "no more than", "max", "under", "a budget of"... */
    private static final Pattern LIMIT_BEFORE = Pattern.compile(
            "(?iu)(?<![\\p{L}])(?:up\\s*to|at\\s+most|no\\s+more\\s+than|not\\s+more\\s+than|max(?:imum)?(?:\\s+of)?"
                    + "|less\\s+than|under|below|within|budget(?:\\s+(?:of|is))?|cap(?:ped)?\\s+(?:of|at))\\s*:?\\s*$");
    /** A limit word right after an amount: "max", "at most", "tops", "or less". */
    private static final Pattern LIMIT_AFTER = Pattern.compile(
            "(?iu)^\\s*(?:at\\s+most|max(?:imum)?|tops|or\\s+(?:less|under|below))(?![\\p{L}])");
    private static final int LIMIT_WINDOW = 32;

    private AmountReader() {
    }

    /**
     * The amounts of money the words name.
     *
     * @param words        the person's exact words
     * @param doorCurrency the currency the door's config pack reads amounts in, or null
     * @param baseCurrency the gateway's own currency, or null
     * @param skip         places in the words that belong to other values (what the request is about, how many, who it
     *                     goes to): an amount there isn't read
     */
    static Found read(String words, String doorCurrency, String baseCurrency, List<int[]> skip) {
        List<Money> amounts = new ArrayList<>();
        List<String> drops = new ArrayList<>();
        if (words == null || words.isEmpty()) {
            return new Found(amounts, drops);
        }
        List<Candidate> found = new ArrayList<>();
        collect(found, SIGN_BEFORE.matcher(words), 2, 1, false);
        collect(found, SIGN_AFTER.matcher(words), 1, 2, false);
        collect(found, CODE_BEFORE.matcher(words), 2, 1, true);
        collect(found, CODE_AFTER.matcher(words), 1, 2, true);
        collect(found, WORD_AFTER.matcher(words), 1, 2, false);
        found.sort((a, b) -> a.start != b.start ? Integer.compare(a.start, b.start) : Integer.compare(b.end, a.end));

        List<int[]> taken = new ArrayList<>(skip == null ? List.of() : skip);
        for (Candidate c : found) {
            if (overlaps(c.start, c.end, taken)) {
                continue;
            }
            taken.add(new int[]{c.start, c.end});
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
            if (!PLAIN_NUMBER.matcher(c.number).matches()) {
                drops.add("amount: not a plain number");
                continue;
            }
            BigInteger minor;
            try {
                minor = new BigDecimal(number).movePointRight(
                        Math.max(0, Currency.getInstance(currency).getDefaultFractionDigits())).toBigIntegerExact();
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
        return new Found(List.copyOf(amounts), List.copyOf(drops));
    }

    // ── Helpers ──────────────────────────────────────────────────────────────────────────────────────

    /** A place that may be an amount: its span, the sign, code or word, the number as written, and which it is. */
    private record Candidate(int start, int end, String marker, String number, boolean code) {
    }

    private static void collect(List<Candidate> out, Matcher m, int numberGroup, int markerGroup, boolean code) {
        while (m.find()) {
            String marker = m.group(markerGroup);
            if (code && (WORD_CODES.contains(marker) || !Money.knownCurrency(marker))) {
                continue;
            }
            out.add(new Candidate(m.start(), m.end(), marker, m.group(numberGroup), code));
        }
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
    static int[] placeWithLimit(String words, Money m) {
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
