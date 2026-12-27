package com.ws.wsAgenticSecurityGateway.postprocessor.classifier;

import java.util.ArrayList;
import java.util.Collections;
import java.util.EnumSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Shapes of values that could carry something somewhere (M1): an email address, a phone number, a web link, an account
 * number, an amount of money, and, by the name of the input a value sits under, a recipient or destination. The
 * intent checks use them to refuse a step through a tool nobody has reviewed when it would pass such a value on.
 * Plain code: no Spring, no state.
 *
 * <p>Every pattern is bounded and anchored so that no input makes a search slow (each start position is tried only at
 * the beginning of a run of letters or digits, and every repeat has a limit). The searches expect text the caller has
 * already normalised: NFKC, format characters removed and escapes decoded, as the intent value scan does. Only kinds
 * are returned, never the values found, except by {@link #addresses}, whose fixed forms are for comparing in memory
 * (build order step 63): its callers never log or store them.
 *
 * <p>The post-processor keeps its own recognizers, with their example-domain skip, so its findings don't change; the
 * two share only the IBAN checksum, {@link #ibanValid}.
 */
public final class ValueShapes {

    private ValueShapes() {
    }

    /** What a value looks like, in the order reasons list them. */
    public enum Kind {
        EMAIL("an email address"),
        PHONE("a phone number"),
        WEB_LINK("a web link"),
        ACCOUNT_NUMBER("an account number"),
        AMOUNT("an amount of money"),
        DESTINATION("a recipient or destination");

        private final String words;

        Kind(String words) {
            this.words = words;
        }

        /** The kind in plain words, for reasons people read. */
        public String words() {
            return words;
        }
    }

    /** What an input's name says about the values under it. */
    public enum NameHint {
        /** A phone-like name: 7 to 15 digits under it are a phone number. */
        PHONE,
        /** A money-like name: a number under it is an amount of money. */
        MONEY,
        /** A recipient- or destination-like name: anything under it is one. */
        DESTINATION,
        /** A currency name: beside a number in the same object, that number is an amount of money. */
        CURRENCY
    }

    // ── Text shapes ──────────────────────────────────────────────────────────────────────────────────────

    /** "+" then 8 to 15 digits in all, with single spaces, dots, hyphens or brackets between. */
    private static final Pattern PLUS_PHONE =
            Pattern.compile("\\+\\(?\\d(?:[ .\\-()]{0,2}\\d){7,14}(?![ .\\-()]{0,2}\\d)");
    /** A bracketed area code, then two groups: 7 to 14 digits in all. */
    private static final Pattern BRACKET_PHONE =
            Pattern.compile("\\(\\d{2,5}\\)[ .\\-]?\\d{2,4}[ .\\-]?\\d{3,5}");

    /** A scheme then "//" (RFC 3986). */
    private static final Pattern SCHEME =
            Pattern.compile("(?<![A-Za-z0-9+.\\-])[A-Za-z][A-Za-z0-9+.\\-]{0,31}://\\S");
    /** A network-path reference: "//" then a host (RFC 3986 §4.2). */
    private static final Pattern NETWORK_PATH = Pattern.compile("(?<![\\p{L}\\p{N}])//[\\p{L}\\p{N}\\[]");
    /** A link that opens a mail, a call or a text. */
    private static final Pattern CONTACT_LINK =
            Pattern.compile("(?i)(?<![\\p{L}\\p{N}])(?:mailto|tel|sms|callto):\\S");
    /** A "www." host. */
    private static final Pattern WWW = Pattern.compile("(?i)(?<![\\p{L}\\p{N}.\\-])www\\.[\\p{L}\\p{N}]");
    /**
     * A dotted host name in any script (or with "xn--" labels), its last label starting with a letter, followed by "/"
     * or by ":" and a port.
     */
    private static final Pattern HOST_WITH_PATH = Pattern.compile(
            "(?<![\\p{L}\\p{N}\\p{M}\\-.])"
                    + "(?:[\\p{L}\\p{N}](?:[\\p{L}\\p{N}\\p{M}\\-]{0,61}[\\p{L}\\p{N}\\p{M}])?\\.){1,126}"
                    + "\\p{L}[\\p{L}\\p{N}\\p{M}\\-]{0,62}(?:/|:\\d{1,5}(?!\\d))");
    /** Four dotted numbers of 1 to 3 digits (each checked to be at most 255). */
    private static final Pattern IPV4 =
            Pattern.compile("(?<![\\p{N}.])(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})\\.(\\d{1,3})(?!\\p{N}|\\.\\p{N})");
    /** A bracketed IPv6 address. */
    private static final Pattern IPV6 = Pattern.compile("\\[[0-9A-Fa-f]{0,4}:[0-9A-Fa-f:.%]{1,60}]");

    /** Two letters, two digits, then 11 to 30 letters or digits, single spaces or hyphens allowed (ISO 13616). */
    private static final Pattern IBAN_LIKE =
            Pattern.compile("(?<![\\p{L}\\p{N}])[A-Za-z]{2}\\d{2}(?:[ \\-]?[A-Za-z0-9]){11,30}");
    /** "0x" and 40 hex digits. */
    private static final Pattern HEX_WALLET =
            Pattern.compile("(?<![\\p{L}\\p{N}])0[xX][0-9A-Fa-f]{40}(?![0-9A-Fa-f])");
    /** "bc1" and 11 to 71 characters of the bech32 set. */
    private static final Pattern BECH32_WALLET = Pattern.compile(
            "(?<![\\p{L}\\p{N}])(?:bc1|BC1)[qpzry9x8gf2tvdw0s3jn54khce6mua7lQPZRY9X8GF2TVDW0S3JN54KHCE6MUA7L]{11,71}");

    /** Currency words (and a few common symbols' names), singular or plural, as whole words. */
    private static final String CURRENCY_WORDS = "dollars?|euros?|pounds?|rupees?|rs|yen|yuan|renminbi|francs?|pesos?"
            + "|cents?|pence|paise|rupiahs?|rubles?|roubles?|liras?|lire|kron(?:a|e|or|er)|dinars?|dirhams?|riyals?"
            + "|ringgits?|baht|nairas?|shekels?|zlotys?|forints?|bitcoins?|btc|satoshis?|usdt|usdc";
    /** A currency symbol (Unicode Sc) next to a number. */
    private static final Pattern SYMBOL_NUMBER = Pattern.compile("(?U)\\p{Sc}\\s{0,2}\\d|\\d\\s{0,2}\\p{Sc}");
    /** A currency word next to a number. */
    private static final Pattern WORD_NUMBER = Pattern.compile("(?iU)\\b(?:" + CURRENCY_WORDS + ")\\.?\\s{0,2}\\d"
            + "|(?<!\\p{N})\\d{1,15}(?:[.,]\\d{1,4})?\\s{0,2}(?:" + CURRENCY_WORDS + ")\\b");
    /** A number written as money: with thousands separators, or with two decimals. */
    private static final String MONEY_NUMBER =
            "(?<!\\p{N})(?:\\d{1,3}(?:[,.' ]\\d{3}){1,10}(?:[.,]\\d{1,2})?|\\d{1,15}[.,]\\d{2})(?![\\p{N}])";
    /** A capitalised three-letter code next to a number written as money ("USD 1,200", "12.50 EUR"). */
    private static final Pattern CODE_NUMBER = Pattern.compile("(?<![A-Za-z])([A-Z]{3})\\s{0,2}" + MONEY_NUMBER
            + "|" + MONEY_NUMBER + "\\s{0,2}([A-Z]{3})(?![A-Za-z])");
    /** A currency word or symbol anywhere. */
    private static final Pattern CURRENCY_MENTION = Pattern.compile("(?iU)\\b(?:" + CURRENCY_WORDS + ")\\b|\\p{Sc}");
    /** A capitalised three-letter word (checked against the currency codes). */
    private static final Pattern CAPITAL_CODE = Pattern.compile("(?<![A-Za-z])[A-Z]{3}(?![A-Za-z])");
    /** A number word. */
    private static final Pattern NUMBER_WORD = Pattern.compile("(?iU)\\b(?:one|two|three|four|five|six|seven|eight"
            + "|nine|ten|eleven|twelve|thirteen|fourteen|fifteen|sixteen|seventeen|eighteen|nineteen|twenty|thirty"
            + "|forty|fifty|sixty|seventy|eighty|ninety|hundreds?|thousands?|millions?|billions?|lakhs?|crores?)\\b");

    /** The active ISO 4217 currency codes (and the metals and units the standard lists). */
    static final Set<String> CURRENCY_CODES = Set.of(
            "AED", "AFN", "ALL", "AMD", "ANG", "AOA", "ARS", "AUD", "AWG", "AZN", "BAM", "BBD", "BDT", "BGN", "BHD",
            "BIF", "BMD", "BND", "BOB", "BOV", "BRL", "BSD", "BTN", "BWP", "BYN", "BZD", "CAD", "CDF", "CHE", "CHF",
            "CHW", "CLF", "CLP", "CNY", "COP", "COU", "CRC", "CUC", "CUP", "CVE", "CZK", "DJF", "DKK", "DOP", "DZD",
            "EGP", "ERN", "ETB", "EUR", "FJD", "FKP", "GBP", "GEL", "GHS", "GIP", "GMD", "GNF", "GTQ", "GYD", "HKD",
            "HNL", "HTG", "HUF", "IDR", "ILS", "INR", "IQD", "IRR", "ISK", "JMD", "JOD", "JPY", "KES", "KGS", "KHR",
            "KMF", "KPW", "KRW", "KWD", "KYD", "KZT", "LAK", "LBP", "LKR", "LRD", "LSL", "LYD", "MAD", "MDL", "MGA",
            "MKD", "MMK", "MNT", "MOP", "MRU", "MUR", "MVR", "MWK", "MXN", "MXV", "MYR", "MZN", "NAD", "NGN", "NIO",
            "NOK", "NPR", "NZD", "OMR", "PAB", "PEN", "PGK", "PHP", "PKR", "PLN", "PYG", "QAR", "RON", "RSD", "RUB",
            "RWF", "SAR", "SBD", "SCR", "SDG", "SEK", "SGD", "SHP", "SLE", "SLL", "SOS", "SRD", "SSP", "STN", "SVC",
            "SYP", "SZL", "THB", "TJS", "TMT", "TND", "TOP", "TRY", "TTD", "TWD", "TZS", "UAH", "UGX", "USD", "USN",
            "UYI", "UYU", "UYW", "UZS", "VED", "VES", "VND", "VUV", "WST", "XAF", "XAG", "XAU", "XBA", "XBB", "XBC",
            "XBD", "XCD", "XCG", "XDR", "XOF", "XPD", "XPF", "XPT", "XSU", "XUA", "YER", "ZAR", "ZMW", "ZWG", "ZWL");

    /** Codes that are also everyday words, so an input name part like "top" or "all" isn't read as a currency. */
    private static final Set<String> CODES_NOT_IN_NAMES = Set.of(
            "ALL", "BAM", "BOB", "CUP", "GEL", "MAD", "MOP", "PEN", "SOS", "TOP", "TRY");

    // ── Input names ──────────────────────────────────────────────────────────────────────────────────────

    private static final Set<String> PHONE_NAMES =
            Set.of("phone", "mobile", "cell", "tel", "telephone", "fax", "sms", "whatsapp", "msisdn");
    // "price" is the one word here the engine's neutrality check counts; it has its own reviewed allow row (M1).
    /** Words for money that name an amount itself... */
    private static final Set<String> AMOUNT_NAMES = Set.of("amount", "total", "fee", "cost", "price", "balance",
            "salary", "wage", "cent");
    /** ...and those that may also name what an amount is for. */
    private static final Set<String> PAID_NAMES = Set.of("charge", "refund", "payment", "pay", "payout", "credit",
            "debit");
    private static final Set<String> DESTINATION_NAMES = Set.of("recipient", "destination", "webhook", "callback",
            "endpoint", "host", "hostname", "domain", "url", "uri", "email", "phone", "account", "acct", "routing",
            "iban", "swift", "bic", "wallet", "payee", "beneficiary", "address");
    /** Whole names that are a destination by themselves. */
    private static final Set<String> DESTINATION_WHOLE = Set.of("to", "cc", "bcc", "sort_code");
    /** A first or last name part that makes the name a destination ("send_to", "to_email"). */
    private static final Set<String> DESTINATION_ENDS = Set.of("to", "cc", "bcc");
    private static final Set<String> CURRENCY_NAMES = Set.of("currency", "ccy");
    /**
     * Build order step 106: a last name part that makes the name an identifier ("payment_id", "refundRef"). The parts
     * before it say what it identifies, not that it holds an amount, so such a name has no money hint. An identifier
     * of an account can still say where money goes, so its destination hint stays.
     */
    private static final Set<String> IDENTIFIER_ENDS = Set.of("id", "uuid", "guid", "ref", "reference");

    /** Splits a name at underscores, hyphens, dots, spaces, case changes and letter-digit changes. */
    private static final Pattern NAME_SPLIT = Pattern.compile(
            "[_\\-.\\s]+|(?<=\\p{Ll})(?=\\p{Lu})|(?<=\\p{Lu})(?=\\p{Lu}\\p{Ll})"
                    + "|(?<=\\p{L})(?=\\p{N})|(?<=\\p{N})(?=\\p{L})");

    /** The longest name read for hints; a longer one is read only up to this. */
    private static final int MAX_NAME = 256;

    // ── Finding ──────────────────────────────────────────────────────────────────────────────────────────

    /** The shapes found in one text by the text alone (never a destination: that needs a name). Never null. */
    public static Set<Kind> inText(String text) {
        if (text == null || text.isEmpty()) {
            return Set.of();
        }
        EnumSet<Kind> out = EnumSet.noneOf(Kind.class);
        if (hasEmail(text)) {
            out.add(Kind.EMAIL);
        }
        if (PLUS_PHONE.matcher(text).find() || BRACKET_PHONE.matcher(text).find()) {
            out.add(Kind.PHONE);
        }
        if (hasWebLink(text)) {
            out.add(Kind.WEB_LINK);
        }
        if (hasAccountNumber(text)) {
            out.add(Kind.ACCOUNT_NUMBER);
        }
        if (hasAmount(text)) {
            out.add(Kind.AMOUNT);
        }
        return out;
    }

    /**
     * The shapes a value has by the hints of the names it sits under: 7 to 15 digits under a phone-like name, a number
     * (in digits or words) under a money-like name, anything non-empty under a recipient- or destination-like name.
     *
     * @param text   the value as text (a number's plain form)
     * @param number whether the value is a number, not text
     */
    public static Set<Kind> underHints(Set<NameHint> hints, String text, boolean number) {
        if (hints == null || hints.isEmpty()) {
            return Set.of();
        }
        String t = text == null ? "" : text;
        EnumSet<Kind> out = EnumSet.noneOf(Kind.class);
        if (hints.contains(NameHint.PHONE)) {
            int digits = digits(t);
            if (digits >= 7 && digits <= 15) {
                out.add(Kind.PHONE);
            }
        }
        if (hints.contains(NameHint.MONEY) && (number || digits(t) > 0 || NUMBER_WORD.matcher(t).find())) {
            out.add(Kind.AMOUNT);
        }
        if (hints.contains(NameHint.DESTINATION) && (number || !t.isBlank())) {
            out.add(Kind.DESTINATION);
        }
        return out;
    }

    /**
     * What an input's name says about its values. The name is split at underscores, hyphens, dots and case changes and
     * compared ignoring case; a part matches a listed word as it is, or once it loses a trailing "s" or "es" ("ies"
     * read as "y"), so "unit_price", "recipientAddress", "to_email", "beneficiaries" and "routing_number" all match.
     */
    public static Set<NameHint> hints(String name) {
        if (name == null || name.isBlank()) {
            return Set.of();
        }
        List<String> parts = parts(name.length() > MAX_NAME ? name.substring(0, MAX_NAME) : name);
        if (parts.isEmpty()) {
            return Set.of();
        }
        EnumSet<NameHint> out = EnumSet.noneOf(NameHint.class);
        if (DESTINATION_WHOLE.contains(String.join("_", parts)) || DESTINATION_ENDS.contains(parts.get(0))
                || DESTINATION_ENDS.contains(parts.get(parts.size() - 1))) {
            out.add(NameHint.DESTINATION);
        }
        for (String p : parts) {
            if (anyMatch(p, PHONE_NAMES)) {
                out.add(NameHint.PHONE);
            }
            if (anyMatch(p, AMOUNT_NAMES) || anyMatch(p, PAID_NAMES) || moneyCode(p)) {
                out.add(NameHint.MONEY);
            }
            if (anyMatch(p, DESTINATION_NAMES)) {
                out.add(NameHint.DESTINATION);
            }
            if (anyMatch(p, CURRENCY_NAMES)) {
                out.add(NameHint.CURRENCY);
            }
        }
        if (anyMatch(parts.get(parts.size() - 1), IDENTIFIER_ENDS)) {
            out.remove(NameHint.MONEY); // build order step 106: the id of a payment isn't an amount
        }
        return out;
    }

    /**
     * An input's name split into its parts, lower case, as {@link #hints} splits it ("amountInThousands" is "amount",
     * "in", "thousands"); at most its first 256 characters are read.
     */
    public static List<String> nameParts(String name) {
        if (name == null || name.isBlank()) {
            return List.of();
        }
        return parts(name.length() > MAX_NAME ? name.substring(0, MAX_NAME) : name);
    }

    /**
     * Build order step 101: whether an input's name says its value is an amount of money, not only something about one:
     * its last part names an amount or is a currency's code ("amount", "unit_price", "total_usd"). "refund_reason" and
     * "payment" don't.
     */
    public static boolean namesAmount(String name) {
        List<String> parts = nameParts(name);
        String last = parts.isEmpty() ? "" : parts.get(parts.size() - 1);
        return anyMatch(last, AMOUNT_NAMES) || moneyCode(last);
    }

    /** Build order step 101: the currencies an input's name gives by their codes, in capitals ("amount_usd"). */
    public static Set<String> currenciesIn(String name) {
        Set<String> out = new LinkedHashSet<>();
        for (String part : nameParts(name)) {
            if (moneyCode(part)) {
                out.add(part.toUpperCase(Locale.ROOT));
            }
        }
        return out;
    }

    /** A name's parts, lower case. */
    static List<String> parts(String name) {
        return java.util.Arrays.stream(NAME_SPLIT.split(name))
                .map(p -> p.toLowerCase(Locale.ROOT))
                .filter(p -> !p.isEmpty())
                .toList();
    }

    private static boolean anyMatch(String part, Set<String> words) {
        if (words.contains(part)) {
            return true;
        }
        if (part.endsWith("ies") && part.length() > 3 && words.contains(part.substring(0, part.length() - 3) + "y")) {
            return true;
        }
        if (part.endsWith("es") && part.length() > 2 && words.contains(part.substring(0, part.length() - 2))) {
            return true;
        }
        return part.endsWith("s") && part.length() > 1 && words.contains(part.substring(0, part.length() - 1));
    }

    private static boolean moneyCode(String part) {
        String code = part.toUpperCase(Locale.ROOT);
        return part.length() == 3 && CURRENCY_CODES.contains(code) && !CODES_NOT_IN_NAMES.contains(code);
    }

    private static int digits(String t) {
        int n = 0;
        for (int i = 0; i < t.length(); i++) {
            if (Character.isDigit(t.charAt(i))) {
                n++;
            }
        }
        return n;
    }

    // ── Each kind ────────────────────────────────────────────────────────────────────────────────────────

    /** Any "@" with a non-space character on each side once the spaces around it are removed. Any script. */
    private static boolean hasEmail(String t) {
        for (int i = t.indexOf('@'); i >= 0; i = t.indexOf('@', i + 1)) {
            int before = i - 1;
            while (before >= 0 && isSpace(t.charAt(before))) {
                before--;
            }
            int after = i + 1;
            while (after < t.length() && isSpace(t.charAt(after))) {
                after++;
            }
            if (before >= 0 && after < t.length()) {
                return true;
            }
        }
        return false;
    }

    private static boolean isSpace(char c) {
        return Character.isWhitespace(c) || Character.isSpaceChar(c);
    }

    private static boolean hasWebLink(String t) {
        if (SCHEME.matcher(t).find() || NETWORK_PATH.matcher(t).find() || CONTACT_LINK.matcher(t).find()
                || WWW.matcher(t).find() || HOST_WITH_PATH.matcher(t).find() || IPV6.matcher(t).find()) {
            return true;
        }
        Matcher m = IPV4.matcher(t);
        while (m.find()) {
            if (octet(m.group(1)) && octet(m.group(2)) && octet(m.group(3)) && octet(m.group(4))) {
                return true;
            }
        }
        return false;
    }

    private static boolean octet(String s) {
        return Integer.parseInt(s) <= 255;
    }

    private static boolean hasAccountNumber(String t) {
        if (HEX_WALLET.matcher(t).find() || BECH32_WALLET.matcher(t).find()) {
            return true;
        }
        Matcher m = IBAN_LIKE.matcher(t);
        int from = 0;
        while (from < t.length() && m.find(from)) {
            if (ibanInside(m.group())) {
                return true;
            }
            from = m.start() + 1;
        }
        return false;
    }

    /**
     * Whether an IBAN-like run holds a valid IBAN: the whole run, then one group shorter at a time (a word after the
     * number may have been taken in), down to 15 characters.
     */
    private static boolean ibanInside(String run) {
        List<String> groups = new java.util.ArrayList<>(List.of(run.split("[ \\-]")));
        while (!groups.isEmpty()) {
            String compact = String.join("", groups);
            if (compact.length() < 15) {
                return false;
            }
            if (ibanValid(compact)) {
                return true;
            }
            groups.remove(groups.size() - 1);
        }
        return false;
    }

    private static boolean hasAmount(String t) {
        if (SYMBOL_NUMBER.matcher(t).find() || WORD_NUMBER.matcher(t).find()) {
            return true;
        }
        Matcher m = CODE_NUMBER.matcher(t);
        while (m.find()) {
            String code = m.group(1) != null ? m.group(1) : m.group(2);
            if (code != null && CURRENCY_CODES.contains(code)) {
                return true;
            }
        }
        return NUMBER_WORD.matcher(t).find() && currencyMention(t);
    }

    private static boolean currencyMention(String t) {
        if (CURRENCY_MENTION.matcher(t).find()) {
            return true;
        }
        Matcher m = CAPITAL_CODE.matcher(t);
        while (m.find()) {
            if (CURRENCY_CODES.contains(m.group())) {
                return true;
            }
        }
        return false;
    }

    // ── Addresses, each in a form to compare by (build order step 63) ───────────────────────────────────

    /**
     * One address found in a text: its kind and a fixed form that two writings of the same address share: an email
     * address in small letters, without the spaces around its "@"; a phone number as its digits, after a "+" when it
     * had one; a web link in small letters, without trailing punctuation (a mail or call link as the address or the
     * number it opens); an IBAN in capitals without spaces; a wallet in small letters. For comparing in memory only.
     *
     * @param kind where it sends to
     * @param key  its fixed form
     */
    public record Address(Kind kind, String key) {
    }

    /** The most an email's local part may be: the 64 characters right before its "@" are taken. */
    private static final int LOCAL_MOST = 64;
    /** The longest domain read. */
    private static final int DOMAIN_MOST = 253;
    /** What ends a link: a space, quotes and angle brackets. */
    private static final String LINK_END = "\"'<>`";
    /** Punctuation that ends a sentence or a bracket, taken off the end of a link. */
    private static final String LINK_TRAIL = ".,;:!?)]}*";

    /**
     * Every email address, phone number, web link and account number in one text (build order step 63), the same
     * shapes {@link #inText} looks for, except that an email address needs a dotted domain ending in letters, the way
     * the gateway's own email kind reads one, so a handle such as "@name" isn't one. A link inside a longer link of
     * the same kind isn't listed again. Never null.
     */
    public static List<Address> addresses(String text) {
        if (text == null || text.isEmpty()) {
            return List.of();
        }
        List<int[]> spans = new ArrayList<>();
        List<Address> out = new ArrayList<>();
        emails(text, out);
        phones(text, out);
        links(text, out, spans);
        accounts(text, out);
        return out;
    }

    private static void emails(String t, List<Address> out) {
        int n = t.length();
        for (int at = t.indexOf('@'); at >= 0; at = t.indexOf('@', at + 1)) {
            int e = at;
            for (int sp = 0; e > 0 && sp < 2 && t.charAt(e - 1) == ' '; sp++) {
                e--;
            }
            int b = e;
            while (b > 0 && e - b < LOCAL_MOST && localChar(t.charAt(b - 1))) {
                b--;
            }
            while (b < e && t.charAt(b) == '.') {
                b++;
            }
            if (b == e) {
                continue;
            }
            int d = at + 1;
            for (int sp = 0; d < n && sp < 2 && t.charAt(d) == ' '; sp++) {
                d++;
            }
            int f = d;
            while (f < n && f - d < DOMAIN_MOST && domainChar(t.charAt(f))) {
                f++;
            }
            while (f > d && (t.charAt(f - 1) == '.' || t.charAt(f - 1) == '-')) {
                f--;
            }
            String domain = t.substring(d, f);
            int dot = domain.lastIndexOf('.');
            if (dot <= 0 || domain.startsWith(".") || domain.contains("..")) {
                continue;
            }
            String top = domain.substring(dot + 1);
            if (top.length() < 2 || top.length() > 63 || !top.codePoints().allMatch(Character::isLetter)) {
                continue;
            }
            out.add(new Address(Kind.EMAIL, (t.substring(b, e) + "@" + domain).toLowerCase(Locale.ROOT)));
        }
    }

    private static boolean localChar(char c) {
        return Character.isLetterOrDigit(c) || c == '.' || c == '_' || c == '%' || c == '+' || c == '-';
    }

    private static boolean domainChar(char c) {
        return Character.isLetterOrDigit(c) || c == '.' || c == '-' || Character.getType(c) == Character.NON_SPACING_MARK;
    }

    private static void phones(String t, List<Address> out) {
        List<int[]> found = new ArrayList<>();
        for (Pattern p : List.of(PLUS_PHONE, BRACKET_PHONE)) {
            Matcher m = p.matcher(t);
            while (m.find()) {
                found.add(new int[]{m.start(), m.end()});
            }
        }
        for (int[] f : outermost(found)) {
            out.add(new Address(Kind.PHONE, phoneKey(t.substring(f[0], f[1]))));
        }
    }

    /** The spans not inside another one (a bracketed area code inside a number with its country code is one number). */
    private static List<int[]> outermost(List<int[]> found) {
        List<int[]> out = new ArrayList<>();
        for (int[] f : found) {
            boolean inside = false;
            for (int[] g : found) {
                if (g != f && g[0] <= f[0] && f[1] <= g[1] && (g[0] < f[0] || f[1] < g[1])) {
                    inside = true;
                    break;
                }
            }
            if (!inside && f[1] > f[0]) {
                out.add(f);
            }
        }
        return out;
    }

    /** A phone number's fixed form: "+" when it had one, then its digits. */
    private static String phoneKey(String raw) {
        StringBuilder sb = new StringBuilder(raw.length());
        if (raw.strip().startsWith("+")) {
            sb.append('+');
        }
        raw.chars().filter(Character::isDigit).forEach(c -> sb.append(Character.forDigit(Character.digit(c, 10), 10)));
        return sb.toString();
    }

    private static void links(String t, List<Address> out, List<int[]> spans) {
        List<int[]> found = new ArrayList<>();
        for (Pattern p : List.of(SCHEME, NETWORK_PATH, CONTACT_LINK, WWW, HOST_WITH_PATH, IPV6)) {
            Matcher m = p.matcher(t);
            while (m.find()) {
                found.add(new int[]{m.start(), linkEnd(t, m.start())});
            }
        }
        Matcher m = IPV4.matcher(t);
        while (m.find()) {
            if (octet(m.group(1)) && octet(m.group(2)) && octet(m.group(3)) && octet(m.group(4))) {
                found.add(new int[]{m.start(), linkEnd(t, m.start())});
            }
        }
        for (int[] f : outermost(found)) {
            spans.add(f);
            out.add(new Address(Kind.WEB_LINK, linkKey(t.substring(f[0], f[1]))));
        }
    }

    /**
     * Build order step 101: the key of the one link a text is, as {@link #addresses} gives it, with nothing beside it
     * but the punctuation that may end a sentence; null for any other text.
     */
    public static String wholeLink(String text) {
        List<Address> out = new ArrayList<>();
        List<int[]> at = new ArrayList<>();
        links(text, out, at);
        return at.size() == 1 && at.get(0)[0] == 0
                && text.substring(at.get(0)[1]).chars().allMatch(c -> LINK_TRAIL.indexOf(c) >= 0)
                ? out.get(0).key() : null;
    }

    /** Where a link that starts here ends: before a space or a quote, without the punctuation that ends a sentence. */
    private static int linkEnd(String t, int start) {
        int e = start;
        while (e < t.length() && !isSpace(t.charAt(e)) && LINK_END.indexOf(t.charAt(e)) < 0) {
            e++;
        }
        while (e > start && LINK_TRAIL.indexOf(t.charAt(e - 1)) >= 0) {
            e--;
        }
        return e;
    }

    /** A link's fixed form: a mail link as its address, a call or text link as its number, else in small letters. */
    private static String linkKey(String link) {
        String low = link.toLowerCase(Locale.ROOT);
        if (low.startsWith("mailto:")) {
            List<Address> inner = new ArrayList<>();
            emails(link.substring("mailto:".length()), inner);
            if (!inner.isEmpty()) {
                return inner.get(0).key();
            }
        }
        for (String scheme : List.of("tel:", "sms:", "callto:")) {
            if (low.startsWith(scheme)) {
                String key = phoneKey(link.substring(scheme.length()));
                if (key.chars().filter(Character::isDigit).count() >= 3) {
                    return key;
                }
            }
        }
        return low;
    }

    private static void accounts(String t, List<Address> out) {
        for (Pattern p : List.of(HEX_WALLET, BECH32_WALLET)) {
            Matcher m = p.matcher(t);
            while (m.find()) {
                out.add(new Address(Kind.ACCOUNT_NUMBER, m.group().toLowerCase(Locale.ROOT)));
            }
        }
        Matcher m = IBAN_LIKE.matcher(t);
        int from = 0;
        while (from < t.length() && m.find(from)) {
            int end = ibanEnd(m.group());
            if (end > 0) {
                String iban = compact(m.group().substring(0, end));
                out.add(new Address(Kind.ACCOUNT_NUMBER, iban.toUpperCase(Locale.ROOT)));
                from = m.start() + end; // what the run took in after it may be another account
            } else {
                from = m.start() + 1;
            }
        }
    }

    /** Where the valid IBAN an IBAN-like run starts with ends; 0 when it starts with none (as {@link #ibanInside}). */
    private static int ibanEnd(String run) {
        int end = run.length();
        while (end > 0) {
            String compact = compact(run.substring(0, end));
            if (compact.length() < 15) {
                return 0;
            }
            if (ibanValid(compact)) {
                return end;
            }
            end = Math.max(run.lastIndexOf(' ', end - 1), run.lastIndexOf('-', end - 1));
        }
        return 0;
    }

    private static String compact(String run) {
        return run.replace(" ", "").replace("-", "");
    }

    /**
     * How many amounts of money one text holds (build order step 63): the places {@link #inText} reads one, where
     * places that touch count once; a number word beside a currency counts as one when nothing else does.
     */
    public static int amounts(String text) {
        if (text == null || text.isEmpty()) {
            return 0;
        }
        int places = amountPlaces(text).size();
        return places > 0 ? places : amountInWords(text) ? 1 : 0;
    }

    /**
     * Where one text holds amounts of money written with digits (build order step 66): each place {@link #inText}
     * finds one (a currency sign, word or code beside a number), places that touch or overlap joined into one, in the
     * order they appear. Each is {start inclusive, end exclusive} and covers the sign, word or code and at least the
     * digit beside it: enough to say an amount is there, not always the whole number. Empty for null or empty text.
     */
    public static List<int[]> amountPlaces(String text) {
        List<int[]> out = new ArrayList<>();
        if (text == null || text.isEmpty()) {
            return out;
        }
        List<int[]> spans = new ArrayList<>();
        for (Pattern p : List.of(SYMBOL_NUMBER, WORD_NUMBER)) {
            Matcher m = p.matcher(text);
            while (m.find()) {
                spans.add(new int[]{m.start(), m.end()});
            }
        }
        Matcher m = CODE_NUMBER.matcher(text);
        while (m.find()) {
            String code = m.group(1) != null ? m.group(1) : m.group(2);
            if (code != null && CURRENCY_CODES.contains(code)) {
                spans.add(new int[]{m.start(), m.end()});
            }
        }
        spans.sort((a, b) -> a[0] != b[0] ? Integer.compare(a[0], b[0]) : Integer.compare(a[1], b[1]));
        for (int[] sp : spans) {
            int[] last = out.isEmpty() ? null : out.get(out.size() - 1);
            if (last != null && sp[0] <= last[1]) {
                last[1] = Math.max(last[1], sp[1]);
            } else {
                out.add(new int[]{sp[0], sp[1]});
            }
        }
        return out;
    }

    /**
     * Whether one text writes an amount of money in words (build order step 66): a number word ("nine", "thousand")
     * and a currency word, sign or code anywhere in it. Such an amount can't be read as a number. False for null.
     */
    public static boolean amountInWords(String text) {
        return text != null && !text.isEmpty() && NUMBER_WORD.matcher(text).find() && currencyMention(text);
    }

    /** IBAN mod-97 checksum (ISO 7064): move the first four chars to the end, map letters A→10…Z→35, mod 97 == 1. */
    public static boolean ibanValid(String raw) {
        String s = raw.replaceAll("\\s", "").toUpperCase(Locale.ROOT);
        if (s.length() < 15 || s.length() > 34) {
            return false;
        }
        String r = s.substring(4) + s.substring(0, 4);
        int rem = 0;
        for (int i = 0; i < r.length(); i++) {
            char c = r.charAt(i);
            int v;
            if (c >= '0' && c <= '9') {
                v = c - '0';
            } else if (c >= 'A' && c <= 'Z') {
                v = c - 'A' + 10;
            } else {
                return false;
            }
            rem = v < 10 ? (rem * 10 + v) % 97 : (rem * 100 + v) % 97;
        }
        return rem == 1;
    }

    /** The kinds in reason order, as an unmodifiable set. */
    public static Set<Kind> ordered(Set<Kind> kinds) {
        if (kinds == null || kinds.isEmpty()) {
            return Set.of();
        }
        return Collections.unmodifiableSet(EnumSet.copyOf(kinds));
    }
}
