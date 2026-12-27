package com.ws.wsAgenticSecurityGateway.intent.kind;

import com.fasterxml.jackson.databind.JsonNode;
import java.math.BigDecimal;
import java.math.BigInteger;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.LocalTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Currency;
import java.util.Iterator;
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
 * One kind of value a config pack names (build order step 61), and how two values of it compare: the way the business
 * writes them, so "AI 202" and "AI-202" are one flight and USD 10.5 and USD 10.50 one amount. A value is read into a
 * key; two values are the same exactly when both are values of the kind and their keys are equal. A value that isn't
 * one of the kind has no key and matches nothing, not even itself.
 *
 * <p>The formats: a code with a shape (capitals, separators and zero padding as the pack says), a number, a whole
 * number, an amount of money in one currency (in its smallest unit, ISO 4217), an email address, one of a list of
 * choices, a date, a time of day and a date and time. Dates and times are read in the door's time zone.
 *
 * <p>Built from a config pack item the pack file already checked; it reads no settings and keeps no state.
 */
public final class ValueKind {

    /** How a kind's values are written. */
    public enum Format {
        /** A code with its own shape (no format in the pack). */
        CODE(null),
        NUMBER("number"),
        INTEGER("integer"),
        MONEY("money"),
        EMAIL("email"),
        CHOICE("choice"),
        DATE("date"),
        TIME("time"),
        DATE_TIME("date-time");

        private final String wire;

        Format(String wire) {
            this.wire = wire;
        }

        /** The name a pack writes, or null for a code (which has a shape instead). */
        public String wire() {
            return wire;
        }

        /** The format a pack names. */
        public static Optional<Format> of(String wire) {
            for (Format f : values()) {
                if (f.wire != null && f.wire.equals(wire)) {
                    return Optional.of(f);
                }
            }
            return Optional.empty();
        }

        /** Every name a pack may write. */
        public static Set<String> wires() {
            Set<String> out = new LinkedHashSet<>();
            for (Format f : values()) {
                if (f.wire != null) {
                    out.add(f.wire);
                }
            }
            return Collections.unmodifiableSet(out);
        }

        /** Whether its values are read in the door's time zone. */
        public boolean zoned() {
            return this == DATE || this == TIME || this == DATE_TIME;
        }
    }

    /**
     * Whether a value of the kind can be told apart in any text (STRONG), or could be an ordinary word or number, so
     * it is compared only where a tool names it (WEAK).
     */
    public enum Strength { STRONG, WEAK }

    /** A value read: the key it compares by, and how it is shown. */
    public record Read(String key, String shown) {
    }

    /** The characters a code's separators may be: space, dash, dot, slash, underscore and colon. */
    public static final String SEPARATOR_CHARS = " -./_:";
    /** The longest value read. */
    public static final int MAX_VALUE = 200;
    /** The most digits before the point a number may have, when its kind sets none. */
    public static final int DIGITS_MOST = 30;
    /** The most digits before the point an amount may have, when its kind sets none. */
    public static final int MONEY_DIGITS_MOST = 15;

    private static final Pattern CONTROL = Pattern.compile("\\p{Cntrl}");
    private static final Pattern DATE_ONLY = Pattern.compile("([0-9]{4}-[0-9]{2}-[0-9]{2})");
    private static final Pattern TIME_ONLY = Pattern.compile("([0-9]{2}:[0-9]{2}(?::[0-9]{2})?)");
    /** A date and time as a tool writes one: a "T" (or a space), seconds and their fraction optional, then an offset. */
    private static final Pattern DATE_AND_TIME = Pattern.compile(
            "([0-9]{4}-[0-9]{2}-[0-9]{2})[T ]([0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\\.[0-9]{1,9})?)?)(Z|[+-][0-9]{2}:[0-9]{2})?");
    /** An email address: a local part, an "@", and a domain whose last part is 2 to 63 letters. */
    public static final String EMAIL_SHAPE =
            "^[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(\\.[A-Za-z0-9-]{1,63}){0,3}\\.[A-Za-z]{2,63}$";
    private static final Pattern EMAIL = Pattern.compile(EMAIL_SHAPE);
    /** What a choice's name and words may be made of. */
    public static final Pattern CHOICE_WORD = Pattern.compile("[A-Za-z0-9][A-Za-z0-9 '-]{0,38}[A-Za-z0-9]|[A-Za-z0-9]");

    private final String key;
    private final String title;
    private final Format format;
    private final String shapeText;
    private final Pattern shape;
    private final boolean capitals;
    private final String separators;
    private final boolean zeroPadding;
    private final boolean nameMayBeRead;
    private final int digitsBefore;
    private final String currency;
    private final int minorUnits;
    private final Pattern amount;
    private final Map<String, String> choiceOf;
    private final Map<String, List<String>> choices;

    /** A choice's names, each with the words people write for it, in the pack's order; empty for any other kind. */
    public Map<String, List<String>> choices() {
        return choices;
    }

    private final Set<String> selfWords;
    private final Strength strength;
    private final String strengthWhy;
    private final String plural;
    private final Map<String, String> types;
    private final Set<String> nouns;

    private ValueKind(String key, String title, Format format, String shapeText, boolean capitals, String separators,
                      boolean zeroPadding, boolean nameMayBeRead, int digitsBefore, String currency,
                      Map<String, List<String>> choices, Set<String> selfWords, Strength strength,
                      String strengthWhy, String plural, Map<String, String> types, String valueName) {
        this.key = key;
        this.title = title;
        this.format = format;
        this.shapeText = shapeText;
        this.shape = shapeText == null ? null : Pattern.compile(shapeText);
        this.capitals = capitals;
        this.separators = separators == null ? "" : separators;
        this.zeroPadding = zeroPadding;
        this.nameMayBeRead = nameMayBeRead;
        this.digitsBefore = digitsBefore;
        this.currency = currency;
        this.minorUnits = currency == null ? 0 : Currency.getInstance(currency).getDefaultFractionDigits();
        this.amount = format == Format.NUMBER ? Pattern.compile("[0-9]{1," + digitsBefore + "}(\\.[0-9]{1,30})?")
                : format == Format.INTEGER ? Pattern.compile("[0-9]{1," + digitsBefore + "}")
                : format == Format.MONEY ? Pattern.compile("[0-9]{1," + digitsBefore + "}"
                        + (minorUnits > 0 ? "(\\.[0-9]{1," + minorUnits + "})?" : ""))
                : null;
        Map<String, String> of = new LinkedHashMap<>();
        Map<String, List<String>> kept = new LinkedHashMap<>();
        if (choices != null) {
            choices.forEach((name, words) -> {
                of.put(name.toLowerCase(Locale.ROOT), name);
                words.forEach(w -> of.put(w.toLowerCase(Locale.ROOT), name));
                kept.put(name, List.copyOf(words));
            });
        }
        this.choiceOf = Collections.unmodifiableMap(of);
        this.choices = Collections.unmodifiableMap(kept);
        Set<String> self = new LinkedHashSet<>();
        if (selfWords != null) {
            selfWords.forEach(w -> self.add(w.toLowerCase(Locale.ROOT)));
        }
        this.selfWords = Collections.unmodifiableSet(self);
        this.strength = strength == null ? Strength.WEAK : strength;
        this.strengthWhy = strengthWhy;
        this.plural = plural == null || plural.isBlank() ? null : plural.strip();
        this.types = types == null ? Map.of() : Collections.unmodifiableMap(new LinkedHashMap<>(types));
        this.nouns = nouns(title, this.plural, valueName, this.types.keySet());
    }

    /**
     * A kind from a config pack item's body, as the pack file checked it.
     *
     * @param key         the kind's key in its pack
     * @param title       its title, as people read it
     * @param body        its body
     * @param strength    whether it can be told apart in any text (worked out by the pack's checks)
     * @param strengthWhy why, in a few plain words, or null
     * @throws IllegalArgumentException when the body isn't a kind this version reads
     */
    public static ValueKind of(String key, String title, JsonNode body, Strength strength, String strengthWhy) {
        if (body == null || !body.isObject()) {
            throw new IllegalArgumentException("A kind needs a body.");
        }
        String shape = text(body, "shape");
        String formatName = text(body, "format");
        Format format;
        if (shape != null) {
            if (formatName != null) {
                throw new IllegalArgumentException("A kind has either a shape or a format.");
            }
            format = Format.CODE;
        } else {
            format = Format.of(formatName).orElseThrow(() -> new IllegalArgumentException(
                    "A kind's format must be one of " + Format.wires() + "."));
        }
        int digitsDefault = format == Format.MONEY ? MONEY_DIGITS_MOST : DIGITS_MOST;
        int digits = body.path("digitsBeforePointMost").isInt() ? body.path("digitsBeforePointMost").intValue()
                : digitsDefault;
        if (digits < 1 || digits > DIGITS_MOST) {
            throw new IllegalArgumentException("A kind's digits before the point must be from 1 to " + DIGITS_MOST + ".");
        }
        String currency = text(body, "currency");
        if (format == Format.MONEY && !knownCurrency(currency)) {
            throw new IllegalArgumentException("An amount of money needs a currency code the gateway knows.");
        }
        Map<String, List<String>> choices = null;
        if (format == Format.CHOICE) {
            choices = new LinkedHashMap<>();
            JsonNode c = body.path("choices");
            for (Iterator<Map.Entry<String, JsonNode>> it = c.fields(); it.hasNext(); ) {
                Map.Entry<String, JsonNode> e = it.next();
                List<String> words = new ArrayList<>();
                e.getValue().forEach(w -> words.add(w.asText()));
                choices.put(e.getKey(), words);
            }
            if (choices.isEmpty()) {
                throw new IllegalArgumentException("A choice needs its choices.");
            }
        }
        Set<String> self = new LinkedHashSet<>();
        body.path("selfWords").forEach(w -> self.add(w.asText()));
        Map<String, String> types = new LinkedHashMap<>();
        if (format == Format.CODE) {
            for (Iterator<Map.Entry<String, JsonNode>> it = body.path("types").fields(); it.hasNext(); ) {
                Map.Entry<String, JsonNode> e = it.next();
                types.put(e.getKey(), e.getValue().asText());
            }
        }
        return new ValueKind(key, title, format, shape, body.path("capitals").asBoolean(false),
                text(body, "separators"), body.path("zeroPadding").asBoolean(false),
                body.path("nameMayBeRead").asBoolean(false), digits, format == Format.MONEY ? currency : null, choices,
                self, strength, strengthWhy, text(body, "plural"), types, text(body, "valueName"));
    }

    /** Whether the gateway knows this ISO 4217 code and its minor unit. */
    public static boolean knownCurrency(String code) {
        if (code == null || !code.matches("[A-Z]{3}")) {
            return false;
        }
        try {
            return Currency.getInstance(code).getDefaultFractionDigits() >= 0;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    // ── Reading a value ─────────────────────────────────────────────────────────────────────────────────────

    /**
     * How a value of this kind reads in a door's time zone: its key and shown form, or empty when it isn't a value of
     * the kind.
     */
    public Optional<Read> read(String raw, ZoneId zone) {
        return Optional.ofNullable(readValue(raw, zone, capitals));
    }

    /**
     * How the request reader may take a value it was given for this kind (build order step 61). A kind whose values are
     * codes that a name may be written for (a name and the code it goes by) is read as written: a code in small letters
     * is the name copied, not the code, and reading it in capitals would turn a name into a well-formed but wrong code.
     */
    public Optional<Read> readAsWritten(String raw, ZoneId zone) {
        return Optional.ofNullable(readValue(raw, zone, capitals && !(format == Format.CODE && nameMayBeRead)));
    }

    /** Whether two values are the same value of this kind. A value that isn't one of the kind matches nothing. */
    public boolean same(String a, String b, ZoneId zone) {
        Read x = readValue(a, zone, capitals);
        Read y = readValue(b, zone, capitals);
        return x != null && y != null && x.key().equals(y.key());
    }

    /**
     * How big a value of a kind compared by its size is: the number, or an amount in the kind's currency's smallest
     * unit. Empty for a value that isn't one of the kind, and for every other kind.
     */
    public Optional<BigDecimal> size(String raw, ZoneId zone) {
        return switch (format) {
            case NUMBER, INTEGER -> read(raw, zone).map(r -> new BigDecimal(r.key()));
            case MONEY -> read(raw, zone).map(r -> new BigDecimal(r.key().substring(currency.length() + 1)));
            default -> Optional.empty();
        };
    }

    /** Whether the value is one of the words that mean the person themself ("me"). */
    public boolean isSelf(String raw) {
        return raw != null && !selfWords.isEmpty() && selfWords.contains(raw.strip().toLowerCase(Locale.ROOT));
    }

    private Read readValue(String raw, ZoneId zone, boolean folded) {
        if (raw == null) {
            return null;
        }
        String t = raw.strip();
        if (t.isEmpty() || t.length() > MAX_VALUE || CONTROL.matcher(t).find()) {
            return null;
        }
        ZoneId z = zone == null ? ZoneOffset.UTC : zone;
        try {
            return switch (format) {
                case CODE -> code(t, folded);
                case NUMBER -> number(t);
                case INTEGER -> integer(t);
                case MONEY -> money(t);
                case EMAIL -> EMAIL.matcher(t).matches() ? new Read(t.toLowerCase(Locale.ROOT), t) : null;
                case CHOICE -> {
                    String name = choiceOf.get(t.toLowerCase(Locale.ROOT));
                    yield name == null ? null : new Read(name, name);
                }
                case DATE -> date(t, z);
                case TIME -> time(t, z);
                case DATE_TIME -> dateTime(t, z);
            };
        } catch (java.time.DateTimeException | ArithmeticException | NumberFormatException e) {
            return null;
        }
    }

    private Read code(String t, boolean folded) {
        String written = folded ? asciiUpper(t) : t;
        String c = written;
        if (!separators.isEmpty()) {
            if (separators.indexOf(c.charAt(0)) >= 0 || separators.indexOf(c.charAt(c.length() - 1)) >= 0) {
                return null;
            }
            StringBuilder sb = new StringBuilder(c.length());
            for (int i = 0; i < c.length(); i++) {
                if (separators.indexOf(c.charAt(i)) < 0) {
                    sb.append(c.charAt(i));
                }
            }
            c = sb.toString();
        }
        if (c.isEmpty() || !shape.matcher(c).matches()) {
            return null;
        }
        return new Read(zeroPadding ? dropLeadingZeros(c) : c, written);
    }

    private Read number(String t) {
        if (!amount.matcher(t).matches()) {
            return null;
        }
        String k = new BigDecimal(t).stripTrailingZeros().toPlainString();
        return new Read(k, k);
    }

    private Read integer(String t) {
        if (!amount.matcher(t).matches()) {
            return null;
        }
        String k = new BigInteger(t).toString();
        return new Read(k, k);
    }

    private Read money(String t) {
        String up = asciiUpper(t);
        String a = up;
        if (up.startsWith(currency)) {
            a = up.substring(3);
            if (a.startsWith(" ")) {
                a = a.substring(1);
            }
        } else if (up.endsWith(currency)) {
            a = up.substring(0, up.length() - 3);
            if (a.endsWith(" ")) {
                a = a.substring(0, a.length() - 1);
            }
        }
        if (!amount.matcher(a).matches()) {
            return null;
        }
        BigDecimal v = new BigDecimal(a);
        BigInteger units = v.movePointRight(minorUnits).toBigIntegerExact();
        return new Read(currency + " " + units, currency + " " + v.setScale(minorUnits).toPlainString());
    }

    private Read date(String t, ZoneId zone) {
        if (DATE_ONLY.matcher(t).matches()) {
            String d = LocalDate.parse(t).toString();
            return new Read(d, d);
        }
        Matcher m = DATE_AND_TIME.matcher(t);
        if (!m.matches()) {
            return null;
        }
        LocalDateTime local = LocalDateTime.of(LocalDate.parse(m.group(1)), LocalTime.parse(m.group(2)));
        LocalDate d = m.group(3) == null ? local.toLocalDate()
                : local.atOffset(offset(m.group(3))).atZoneSameInstant(zone).toLocalDate();
        return new Read(d.toString(), d.toString());
    }

    private Read time(String t, ZoneId zone) {
        if (TIME_ONLY.matcher(t).matches()) {
            String s = LocalTime.parse(t).toString();
            return new Read(s, s);
        }
        Matcher m = DATE_AND_TIME.matcher(t);
        if (!m.matches()) {
            return null;
        }
        LocalDateTime local = LocalDateTime.of(LocalDate.parse(m.group(1)), LocalTime.parse(m.group(2)));
        LocalTime s = m.group(3) == null ? local.toLocalTime()
                : local.atOffset(offset(m.group(3))).atZoneSameInstant(zone).toLocalTime();
        return new Read(s.toString(), s.toString());
    }

    private Read dateTime(String t, ZoneId zone) {
        Matcher m = DATE_AND_TIME.matcher(t);
        if (!m.matches()) {
            return null;
        }
        LocalDateTime local = LocalDateTime.of(LocalDate.parse(m.group(1)), LocalTime.parse(m.group(2)));
        Instant at;
        if (m.group(3) == null) {
            // Read in the door's time zone. A time the clocks skip, or one they pass twice, isn't one moment: no key.
            if (zone.getRules().getValidOffsets(local).size() != 1) {
                return null;
            }
            at = local.atZone(zone).toInstant();
        } else {
            at = local.atOffset(offset(m.group(3))).toInstant();
        }
        LocalDateTime there = LocalDateTime.ofInstant(at, zone);
        return new Read(at.toString(), there.toString().replace('T', ' ') + " " + zone.getId());
    }

    private static ZoneOffset offset(String text) {
        return "Z".equals(text) ? ZoneOffset.UTC : ZoneOffset.of(text);
    }

    /** Leading zeros of every run of digits dropped, one kept: "T0042" reads as "T42", "000" as "0". */
    static String dropLeadingZeros(String c) {
        StringBuilder sb = new StringBuilder(c.length());
        int i = 0;
        while (i < c.length()) {
            char ch = c.charAt(i);
            if (ch >= '0' && ch <= '9') {
                int j = i;
                while (j < c.length() && c.charAt(j) >= '0' && c.charAt(j) <= '9') {
                    j++;
                }
                int k = i;
                while (k < j - 1 && c.charAt(k) == '0') {
                    k++;
                }
                sb.append(c, k, j);
                i = j;
            } else {
                sb.append(ch);
                i++;
            }
        }
        return sb.toString();
    }

    static String asciiUpper(String s) {
        StringBuilder sb = null;
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c >= 'a' && c <= 'z') {
                if (sb == null) {
                    sb = new StringBuilder(s);
                }
                sb.setCharAt(i, (char) (c - 32));
            }
        }
        return sb == null ? s : sb.toString();
    }

    // ── What people write, for the pack's checks ────────────────────────────────────────────────────────────

    /**
     * The shape of what people write for a value of this format, from {@code ^} to {@code $}, read in capitals when
     * {@link #writtenInCapitals} says so: a code's own shape; for the gateway's formats, the written form only (a
     * tool's ISO date and time is read too, but people don't write those in a request). Null for a code without a
     * shape.
     */
    public static String writtenShape(Format format, String shape, Integer digitsBeforePointMost, String currency,
                                      Map<String, List<String>> choices) {
        int d = digitsBeforePointMost == null ? (format == Format.MONEY ? MONEY_DIGITS_MOST : DIGITS_MOST)
                : Math.max(1, Math.min(DIGITS_MOST, digitsBeforePointMost));
        return switch (format) {
            case CODE -> shape;
            case NUMBER -> "^[0-9]{1," + d + "}(\\.[0-9]{1,30})?$";
            case INTEGER -> "^[0-9]{1," + d + "}$";
            case MONEY -> {
                if (!knownCurrency(currency)) {
                    yield null;
                }
                int m = Currency.getInstance(currency).getDefaultFractionDigits();
                String amount = "[0-9]{1," + d + "}" + (m > 0 ? "(\\.[0-9]{1," + m + "})?" : "");
                yield "^(" + currency + " ?" + amount + "|" + amount + "( ?" + currency + ")?)$";
            }
            case EMAIL -> EMAIL_SHAPE;
            case CHOICE -> {
                if (choices == null || choices.isEmpty()) {
                    yield null;
                }
                List<String> all = new ArrayList<>();
                // In capitals: the checks read a choice's words in any case (letters, digits, spaces, dashes and
                // apostrophes, each a plain character of a shape).
                choices.forEach((name, words) -> {
                    all.add(asciiUpper(name));
                    words.forEach(w -> all.add(asciiUpper(w)));
                });
                yield "^(" + String.join("|", all) + ")$";
            }
            case DATE -> "^[0-9]{4}-[0-9]{2}-[0-9]{2}$";
            case TIME -> "^[0-9]{2}:[0-9]{2}(:[0-9]{2})?$";
            case DATE_TIME -> "^[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}(:[0-9]{2})?(Z|[+-][0-9]{2}:[0-9]{2})?$";
        };
    }

    /** Whether people's values of this format are read in capitals (letters any case) by the pack's checks. */
    public static boolean writtenInCapitals(Format format, boolean capitals) {
        return format == Format.CODE ? capitals : format == Format.MONEY || format == Format.CHOICE;
    }

    /** Whether values of a format can be told apart in any text by their fixed pattern alone. */
    public static boolean fixedPattern(Format format) {
        return format == Format.EMAIL || format.zoned();
    }

    // ── In plain words ──────────────────────────────────────────────────────────────────────────────────────

    /** How values of this kind compare, in plain words, one sentence a line. */
    public List<String> compares() {
        List<String> out = new ArrayList<>();
        switch (format) {
            case CODE -> {
                out.add("A code: it must fit the pattern " + shapeText + (separators.isEmpty() ? "" : " once "
                        + separatorWords() + " are taken out") + ".");
                if (capitals) {
                    out.add("Capitals and small letters count as the same.");
                }
                if (!separators.isEmpty()) {
                    char first = separators.charAt(0);
                    String other = separators.length() > 1 ? "AB" + separators.charAt(1) + "12" : "AB12";
                    out.add(capitalise(separatorWords()) + " between its characters are left out, so \"AB" + first
                            + "12\" and \"" + other + "\" are the same when both fit.");
                }
                if (zeroPadding) {
                    out.add("Zeros at the start of a number inside it don't count, so \"0042\" and \"42\" are the "
                            + "same.");
                }
                if (nameMayBeRead) {
                    out.add("A name the person writes may be read as its code; the reader has to give the code "
                            + "itself, in its own letters.");
                }
            }
            case NUMBER -> out.add("A number, compared by its value: 10, 10.0 and 10.00 are the same. At most "
                    + digitsBefore + " digits before the point; no signs or thousands separators.");
            case INTEGER -> out.add("A whole number, compared by its value: 007 and 7 are the same. At most "
                    + digitsBefore + " digits.");
            case MONEY -> out.add("An amount in " + Currency.getInstance(currency).getDisplayName(Locale.ENGLISH)
                    + " (" + currency + "), compared in its smallest unit: " + (minorUnits == 0
                    ? "no digits after the point." : "at most " + minorUnits + " digit" + (minorUnits == 1 ? "" : "s")
                    + " after the point, so " + currency + " 10.5 and " + currency + " 10.50 are the same.")
                    + " The code may come before or after the amount.");
            case EMAIL -> out.add("An email address. Capitals and small letters count as the same; a character "
                    + "outside plain letters, digits and signs means a different address.");
            case CHOICE -> {
                List<String> parts = new ArrayList<>();
                choices.forEach((name, words) -> parts.add(name + (words.isEmpty() ? ""
                        : " (also " + String.join(", ", words) + ")")));
                out.add("One of: " + String.join("; ", parts) + ". Capitals and small letters count as the same.");
            }
            case DATE -> out.add("A date, written like 2026-12-24. A date and time from a tool counts as its date "
                    + "in the door's time zone.");
            case TIME -> out.add("A time of day, written like 18:30 or 18:30:15, in the door's time zone. A date and "
                    + "time from a tool counts as its time of day there.");
            case DATE_TIME -> out.add("A date and time, written like 2026-12-24 18:30 in the door's time zone, or "
                    + "with its offset (2026-12-24T13:00Z); two values are the same when they are the same moment. "
                    + "A time the clocks skip or pass twice there isn't one moment, so it matches nothing.");
        }
        if (!selfWords.isEmpty()) {
            out.add("Words that mean the person themself: " + String.join(", ", selfWords) + ".");
        }
        return List.copyOf(out);
    }

    /** Whether it can be told apart in any text, in plain words. */
    public String strengthText() {
        return strength == Strength.STRONG
                ? "Can be told apart in any text" + (strengthWhy == null ? "." : ": " + strengthWhy + ".")
                : "Could be an ordinary word or number, so it is compared only where a tool names it.";
    }

    private String separatorWords() {
        List<String> names = new ArrayList<>();
        for (char c : separators.toCharArray()) {
            names.add(switch (c) {
                case ' ' -> "spaces";
                case '-' -> "dashes";
                case '.' -> "dots";
                case '/' -> "slashes";
                case '_' -> "underscores";
                case ':' -> "colons";
                default -> "\"" + c + "\"";
            });
        }
        if (names.size() == 1) {
            return names.get(0);
        }
        return String.join(", ", names.subList(0, names.size() - 1)) + " and " + names.get(names.size() - 1);
    }

    private static String capitalise(String s) {
        return s.isEmpty() ? s : Character.toUpperCase(s.charAt(0)) + s.substring(1);
    }

    private static String text(JsonNode n, String field) {
        JsonNode v = n.get(field);
        return v != null && v.isTextual() ? v.textValue() : null;
    }

    // ── What it is ──────────────────────────────────────────────────────────────────────────────────────────

    public String key() {
        return key;
    }

    public String title() {
        return title;
    }

    /** The word for one of its values, from its title ("A flight": "flight"), or "value" (build order step 63). */
    public String one() {
        String w = oneOfTitle(title);
        return w == null ? "value" : w;
    }

    /** The words for several of its values, as its pack writes them ("flights"), or "values" (build order step 63). */
    public String plural() {
        return plural != null ? plural : oneOfTitle(title) == null ? "values" : one() + "s";
    }

    /** A kind's title names one of its values: "A flight", "An email address". */
    private static final Pattern ONE_TITLE = Pattern.compile("^(?:A|An) (\\S.*)$");

    /**
     * The word for one value of a kind with this title (build order step 62): "A flight" reads "flight", "An email
     * address" reads "email address", and an initialism keeps its capitals ("A PNR code"); null for a title that
     * doesn't name one value with "A" or "An".
     */
    public static String oneOfTitle(String title) {
        Matcher m = title == null ? null : ONE_TITLE.matcher(title.strip());
        if (m == null || !m.matches()) {
            return null;
        }
        String rest = m.group(1);
        // An initialism keeps its capitals; any other word starts small, as it reads mid-sentence.
        return rest.length() > 1 && Character.isUpperCase(rest.charAt(1)) ? rest
                : Character.toLowerCase(rest.charAt(0)) + rest.substring(1);
    }

    /** The types its pack tells its values apart by, each with how its values begin; empty for none (step 113). */
    public Map<String, String> types() {
        return types;
    }

    /**
     * What a value of this kind is, when its pack tells its values apart by how they begin ("order" for ORD-55120, in a
     * kind that covers tickets, orders and payments; build order step 113): the longest beginning that fits. Empty when
     * the kind has no types, or the value fits none of them.
     *
     * @param valueKey the value's key, as {@link #read} gives it
     */
    public Optional<String> typeOf(String valueKey) {
        String word = null;
        int longest = 0;
        if (valueKey != null) {
            for (Map.Entry<String, String> t : types.entrySet()) {
                if (t.getValue().length() > longest && valueKey.startsWith(t.getValue())) {
                    word = t.getKey();
                    longest = t.getValue().length();
                }
            }
        }
        return Optional.ofNullable(word);
    }

    /** The fewest letters one of the pack's words for a value has: shorter ones ("of", "or") only join others. */
    private static final int NOUN_LEAST = 3;

    /**
     * The words its pack uses for its values (build order step 113), one by one, in small letters, with an "s" and
     * without: its title's when that names one value, its plural's, what it calls a value, and its types' ("ticket",
     * "tickets"). They say what sort of thing is meant, never which one.
     */
    public Set<String> nouns() {
        return nouns;
    }

    private static Set<String> nouns(String title, String plural, String valueName, Set<String> types) {
        List<String> from = new ArrayList<>(types);
        if (valueName != null) {
            from.add(valueName);
        }
        String one = oneOfTitle(title);
        if (one != null) {
            from.add(one);
            if (plural != null) {
                from.add(plural);
            }
        }
        Set<String> out = new LinkedHashSet<>();
        for (String text : from) {
            for (String w : text.toLowerCase(Locale.ROOT).split("[^\\p{L}]+")) {
                if (w.length() >= NOUN_LEAST) {
                    out.add(w);
                    out.add(w.endsWith("s") ? w.substring(0, w.length() - 1) : w + "s");
                }
            }
        }
        return Collections.unmodifiableSet(out);
    }

    /** A code made of letters and then one number, whose number people also write by itself ("ticket 10482"). */
    private static final Pattern LETTERS_THEN_NUMBER = Pattern.compile("\\p{L}+([0-9]+)");

    /**
     * Whether these words write this code (build order step 113), so a code they don't write is never taken for one the
     * person named: with any separators and in any letter case, or, for a code of letters and then one number, by its
     * number alone ("ticket 10482" writes T-10482; "ticket 1048" and "PAY-10482" don't). Leading zeros count unless
     * the kind says they don't. True for any other kind of value: people write a date or a number in too many ways to
     * tell here.
     *
     * @param shown the code, as {@link #read} shows it
     */
    public boolean writes(String words, String shown) {
        if (format != Format.CODE) {
            return true;
        }
        String code = shown == null ? "" : unpadded(shown.replaceAll("[^\\p{L}\\p{N}]", ""));
        if (words == null || code.isEmpty()) {
            return false;
        }
        String said = unpadded(words);
        List<String> letters = code.codePoints().mapToObj(c -> Pattern.quote(Character.toString(c))).toList();
        if (Pattern.compile("(?<![\\p{L}\\p{N}])" + String.join("[ \\-./_:]?", letters) + "(?![\\p{L}\\p{N}])",
                Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE).matcher(said).find()) {
            return true;
        }
        Matcher m = LETTERS_THEN_NUMBER.matcher(code);
        return m.matches() && Pattern.compile("(?<![\\p{L}\\p{N}])(?<!\\p{L}[-./_])" + m.group(1)
                + "(?![\\p{L}\\p{N}])").matcher(said).find();
    }

    /** The text with no zeros before its numbers when this kind says they don't count, else as it is. */
    private String unpadded(String text) {
        return zeroPadding ? text.replaceAll("(?<![0-9])0+(?=[0-9])", "") : text;
    }

    public Format format() {
        return format;
    }

    /** The separators a code's values may be written with, as its pack gives them ("" for none). */
    public String separators() {
        return separators;
    }

    public Strength strength() {
        return strength;
    }

    public boolean nameMayBeRead() {
        return nameMayBeRead;
    }

    /** The most digits before the point, for numbers, whole numbers and amounts. */
    public int digitsBefore() {
        return digitsBefore;
    }

    /** The words that mean the person themself, in small letters. */
    public Set<String> selfWords() {
        return selfWords;
    }

    /** The currency of an amount, or null. */
    public String currency() {
        return currency;
    }
}
