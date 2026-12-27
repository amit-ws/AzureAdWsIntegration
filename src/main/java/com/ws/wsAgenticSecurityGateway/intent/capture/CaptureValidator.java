package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.ws.wsAgenticSecurityGateway.intent.kind.AmountReader;
import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.MessageScanner;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueAliases;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueKind;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.OfferCause;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;

import java.math.BigDecimal;
import java.time.ZoneId;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Checks the model's answer against the person's exact words (intent-authZ MVP, piece 4). Code, not the model,
 * decides what is kept:
 * <ul>
 *   <li>every value must point at words that really are in the message (whole words; exact case first, then any case);
 *       the positions are computed here, never taken from the model;</li>
 *   <li>a value must have its kind's shape, from the door's config pack; a value the model mapped from a name is
 *       allowed only through an alias the door approved, because the name is in the words;</li>
 *   <li>a direction must agree with one of that direction's words in its quote, as the door's pack lists them; a
 *       quantity is read from the quote by code and must be a plain positive number, kept as the most a change may be
 *       for, never as the number asked for, when a limit word is beside it ("up to 10"); a recipient must be one of its
 *       kind's words for the person or a value of its kind;</li>
 *   <li>a direction and a quantity count only for a change, a recipient only when a send was asked.</li>
 * </ul>
 * Anything that fails is dropped, never repaired. A dropped value makes the task open (reads allowed up to a limit,
 * changes still checked), so a mistake can't wrongly narrow the task. An answer that doesn't fit the output form at
 * all, or a model that says it can't tell, gives the fallback.
 *
 * <p>Since build order step 64 the checked reading is written as the request's parts ({@link ReadingMapper}), each
 * reason the request is open is kept by name ({@link OfferCause}), and the amounts of money the words name are read by
 * code ({@link AmountReader}), never by the model.
 *
 * <p>Since build order step 67 the negation part of the clause scanner ({@link ClauseScanner}) reads the words beside
 * the model for what the person asked not to be done and the values they left out, with the door's config pack's
 * action words; it only ever narrows the request (see {@link ReadingMapper}).
 *
 * <p>Since build order step 68 the same scanner also reads what the person only asked about ("did we pay it?") and
 * what they asked for only on a condition ("pay it if it's due"): neither ever acts without the person.
 *
 * <p>Since build order step 79 every word it reads comes from the door's config pack ({@link DoorWords}): the words
 * that ask for a send, each direction's words, and the words that open a request to values it doesn't name. It keeps
 * none of its own, so it reads any business by its pack.
 *
 * <p>Drop reasons name the slot and the reason only, never the person's words, so they can be logged.
 */
public final class CaptureValidator {

    /**
     * Version of these rules, recorded with every task. v2 (piece 12): a comparison in the words opens the task. v2.1
     * (build order step 67): what the person asked not to be done, and the values they left out, narrow the request.
     * v2.2 (build order step 68): what the person only asked about, or asked for only on a condition, is kept as such;
     * a number in a condition is never the quantity; and a change counts only with one of the door's words for a
     * change. v3 (build order step 78): every value quotes the person's words; names through approved aliases. v4
     * (build order step 79): the words for a send, a direction and a comparison come from the door's config pack. v5
     * (build order step 113): a word that only points at something said before ("it") names nothing. v6 (build order
     * step 115): the digits of a value right before an amount aren't the amount's, and a phrase that asks for a send
     * counts with the value it is about inside it. v7: a limit on how many ("up to 10") is kept as the most a change
     * may be for, where it was left out.
     */
    public static final String VERSION = "validator-v7";

    /** The most values one request may leave out; more can't be kept, so the request is unsure (the store's limit). */
    static final int MOST_EXCLUDED = 50;

    /** The result: a checked task, or a fallback cause; plus what was dropped and why. */
    /**
     * @param recipientName build order step 98: the recipient the person wrote as a name, which no word for them and
     *                      no value of its kind matched ("the finance team"), where it is in their words; null for none
     */
    public record Validated(TaskSpec spec, String fallbackCause, List<String> drops, TaskSlot recipientName) {
        public Validated(TaskSpec spec, String fallbackCause, List<String> drops) {
            this(spec, fallbackCause, drops, null);
        }
    }

    /** Why a recipient the person wrote was left out: neither one of the kind's words for them nor a value of it. */
    public static final String NOT_A_RECIPIENT = "recipient: not a word for the person or a value of its kind";
    /**
     * Build order step 113: why a value the model tied to words that only point at something said before ("it", "that
     * one") isn't kept: the request refers to a value it doesn't name, whatever value the model wrote for it.
     */
    static final String ONLY_POINTS = "target: its words only point at something said before";
    /** Build order step 113: why a code the model gave isn't kept when the message doesn't write it. */
    static final String NOT_WRITTEN = "target: the message doesn't write this code";
    /** Before a value written as a whole word or phrase. */
    private static final String WHOLE = "(?<![\\p{L}\\p{N}])";
    /** Words that say what pointing words mean, then only spaces, quotes, a bracket, a colon or a comma. */
    private static final String MEANS = "(?<![\\p{L}\\p{N}])(?:" + Grammar.english().clarifiers().stream()
            .map(p -> p.stream().map(w -> Pattern.quote(w).replace("'", "\\E['\u2019]\\Q"))
                    .collect(java.util.stream.Collectors.joining("\\s+")))
            .collect(java.util.stream.Collectors.joining("|")) + ")[\\s:,(\"'\u201c\u2018]+";
    /** One value written right after such words, as far as a space, a quote, a bracket, a comma or a semicolon. */
    private static final Pattern MEANT_ONE = Pattern.compile(MEANS + "([^\\s()\\[\\]<>\"'\u201c\u201d\u2018\u2019,;]+)",
            Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE);
    /** Build order step 98: the longest name a recipient written as a name may be, to be found in a directory. */
    static final int RECIPIENT_NAME_MOST = 80;

    private static final Set<String> MODES = Set.of(CaptureOutput.READ, CaptureOutput.CHANGE, CaptureOutput.UNCLEAR);
    private static final Pattern NUMBER = Pattern.compile(
            "^(\\d+|\\d{1,3}(,\\d{3})+|\\d{1,2}(,\\d{2})*,\\d{3})(\\.\\d+)?$");
    /** Any standalone number in the words (digits, with group commas and decimals), not part of a word or code. */
    private static final Pattern NUMBER_TOKEN = Pattern.compile(
            "(?<![\\p{L}\\p{N}.,])\\d[\\d,]*(?:\\.\\d+)?(?![\\p{L}\\p{N}]|[.,]\\d)");
    /** The words that make a number after them the most: "up to", "a maximum of", "at most", "less than"... */
    private static final String LIMIT_WORDS = "\\b(?:up\\s*to|at\\s+most|no\\s+more\\s+than|not\\s+more\\s+than"
            + "|max(?:imum)?|less\\s+than|fewer\\s+than|under|below)\\b";
    /** A limit word in the words just before a number. */
    private static final Pattern LIMIT_BEFORE = Pattern.compile("(?i)" + LIMIT_WORDS);
    /** A limit word right before a number, with nothing but a word like "about" between them. */
    private static final Pattern LIMIT_RIGHT_BEFORE = Pattern.compile(
            "(?i)" + LIMIT_WORDS + "\\s*[:.]?\\s*(?:(?:of|about|another)\\s+)*$");
    /** A no, and the words up to the one it is about, in the same part of the sentence. */
    private static final String A_NO = "(?:\\b(?:no|not|nothing|never|without|cannot|dont)\\b|n['\u2019]t\\b)"
            + "[^.,;:!?\\d]*\\b";
    /** "More than", or a word like it, right before a number, after a no: "don't take more than 10", "not over 10". */
    private static final Pattern NOT_OVER = Pattern.compile("(?i)" + A_NO
            + "(?:more\\s+than|over|above|beyond|past|exceed(?:ing)?)\\s+(?:about\\s+)?$");
    /** "Less than", or a word like it, right before a number, after a no: the least ("no less than 10"), no limit. */
    private static final Pattern NOT_UNDER = Pattern.compile("(?i)" + A_NO
            + "(?:less\\s+than|fewer\\s+than|under|below)\\s+(?:about\\s+)?$");
    /** A limit word just after a number: "10 at most", "10 seats max", "10 or less", "10 tops". */
    private static final Pattern LIMIT_AFTER = Pattern.compile(
            "(?i)\\b(?:at\\s+most|max(?:imum)?|tops|or\\s+(?:less|fewer))\\b");
    /** Why a quantity that is money, or a percentage, isn't kept. */
    private static final String MONEY_NOT_QUANTITY = "quantity: a money amount or percentage, not a count";
    /** Money or a percentage around a number: it isn't a count. */
    private static final Pattern MONEY_BEFORE = Pattern.compile("[$€£₹¥]\\s*$");
    private static final Pattern MONEY_AFTER = Pattern.compile(
            "(?i)^\\s*(?:%|percent\\b|per\\s+cent\\b|dollars?\\b|usd\\b|rupees?\\b|inr\\b|euros?\\b|eur\\b|pounds?\\b)");
    private static final int LIMIT_WINDOW = 24;
    /** How far before a number a no may be for "more than" after it to be a limit. */
    private static final int NO_WINDOW = 40;
    /** The words that may stand between a number and what it counts: "10 more seats", "10 of my seats". */
    private static final Pattern BEFORE_COUNTED = Pattern.compile("(?i)\\s+(?:(?:more|of|the|my|our)\\s+)*");
    /** One word. */
    private static final Pattern WORD = Pattern.compile("\\p{L}+");
    /**
     * Words a model writes for a value it couldn't tell, read in capitals. The model is told to leave such a value out
     * and say the request refers to values it doesn't name; one it ties to the person's words as a stand-in instead
     * ("its two closest peers" read as "UNKNOWN", seen in build order step 70's live check) names nothing. A language
     * list; it names no business data, and a value the person wrote as such is never dropped by it.
     */
    static final Set<String> STAND_INS = Set.of("UNKNOWN", "NONE", "NULL", "UNSPECIFIED", "UNNAMED", "UNDEFINED");

    /** The gateway's own currency when none is set: what a "$" amount reads as at a door whose pack names none. */
    public static final String BASE_CURRENCY = "USD";

    private final int maxTargets;
    private final String baseCurrency;
    private final ClauseScanner scanner;
    /** Build order step 84: the phrases that rule a value out, and those that only look like one, in small letters. */
    private final List<String> negations;
    private final List<String> notNegations;
    /**
     * Build order step 106: whether a word ends one part of a sentence before an action word (a list word or a one-word
     * boundary word of the grammar), and whether it is a filler read past between them.
     */
    private final java.util.function.Predicate<String> partJoiner;
    private final java.util.function.Predicate<String> filler;

    /** The fingerprint of the cue words the negation part reads with (build order step 67). */
    public String grammarDigest() {
        return scanner.grammar().digest();
    }

    public CaptureValidator(int maxTargets) {
        this(maxTargets, BASE_CURRENCY);
    }

    /**
     * @param maxTargets   the most values one request may name, at any door
     * @param baseCurrency the gateway's own currency (ISO 4217): what a sign or word several currencies share reads as
     *                     at a door whose config pack names no currency of that family; null for none
     */
    public CaptureValidator(int maxTargets, String baseCurrency) {
        if (baseCurrency != null && !com.ws.wsAgenticSecurityGateway.intent.model.Money.knownCurrency(baseCurrency)) {
            throw new IllegalStateException("ws.gateway.intent.capture.base-currency must be a currency code the "
                    + "gateway knows (ISO 4217, for example USD)");
        }
        this.maxTargets = maxTargets;
        this.baseCurrency = baseCurrency;
        // The cue words are checked here, as the gateway starts: a broken file stops it starting.
        this.scanner = ClauseScanner.english();
        Map<String, List<String>> cues = scanner.grammar().lists();
        List<String> ruleOut = new ArrayList<>(cues.getOrDefault("negators", List.of()));
        ruleOut.addAll(cues.getOrDefault("excluders", List.of()));
        this.negations = List.copyOf(ruleOut);
        this.notNegations = List.copyOf(cues.getOrDefault("notNegations", List.of()));
        Grammar grammar = scanner.grammar();
        java.util.Set<String> boundaryWords = new java.util.HashSet<>();
        grammar.boundaries().stream().filter(p -> p.size() == 1).forEach(p -> boundaryWords.add(p.get(0)));
        this.partJoiner = w -> grammar.listWord(w) || boundaryWords.contains(w);
        this.filler = grammar::filler;
    }

    /**
     * Checks an answer already read by the form it was written in (build order step 77): every door's form reads its
     * answer into the same parts ({@link CaptureForm#read}), so one set of checks serves every door. A null answer is
     * one that didn't fit its form.
     *
     * @param words     the person's exact words
     * @param o         the model's answer, as the door's form read it
     * @param info      how the task was captured (recorded with a valid task)
     * @param kinds     the kinds of value of the door the words came through (build order step 61): a value the model
     *                  gives for a part of a request is kept only when it is a value of the kind the door reads it as
     * @param namedMost the most values one request may name at the door (build order step 62): the door's limit, never
     *                  above the gateway's own; 0 for the gateway's own. An answer naming more doesn't fit
     * @param actions   each part of a request ("read", "change", "send") by the action of the door's one form in force
     *                  for it (build order step 64); a part with none is written with none
     * @param door      the words the door's config pack gives the reader (build order step 79): its actions' words,
     *                  which the negation part of the clause scanner also reads, and the words that open a request
     */
    public Validated validate(String words, CaptureOutput o, CaptureInfo info, DoorKinds kinds, int namedMost,
                              Map<String, String> actions, DoorWords door) {
        DoorWords d = door == null ? DoorWords.NONE : door;
        List<ClauseScanner.ActionWord> cues = d.actions();
        DoorKinds k = kinds == null ? DoorKinds.NONE : kinds;
        int most = namedMost >= 1 ? Math.min(namedMost, maxTargets) : maxTargets;
        List<String> drops = new ArrayList<>();
        if (o == null) {
            return new Validated(null, "invalid-output", List.of("answer: doesn't fit the output form"));
        }
        String shape = shapeProblem(o, most, d);
        if (shape != null) {
            return new Validated(null, "invalid-output", List.of("answer: " + shape));
        }
        if (CaptureOutput.UNCLEAR.equals(o.mode())) {
            return new Validated(null, "unsure", List.of());
        }

        TaskMode mode = CaptureOutput.CHANGE.equals(o.mode()) ? TaskMode.WRITE : TaskMode.READ;

        // A send counts only if the message itself has one of the send words the door's config pack lists. The model
        // has been seen to read "share me" / "give me" (answer here, in the chat) as a send, which would make the task
        // too broad. The words are read once before the slots (build order step 68), by the same scanner as below, so a
        // send word also counts with the value it is about inside it ("let the crew on BA117 know", build order step
        // 115).
        ValueKind targetKind = k.of(DoorKinds.TARGET).orElse(null);
        ClauseScanner.Result early = earlyRead(words, o.targets(), targetKind, k, d);
        boolean sendAsked = o.sendAsked();
        if (sendAsked && !d.asksSend(words) && !early.names(Clause.Effect.SEND)) {
            drops.add("send: no send word in the message");
            sendAsked = false;
        }

        TaskSlot recipient = null;
        TaskSlot recipientName = null;
        if (o.recipient() != null) {
            if (!sendAsked) {
                drops.add("recipient: no send was asked");
            } else {
                recipient = recipient(words, o.recipient().quote(), drops, k);
                if (recipient == null && !drops.isEmpty() && NOT_A_RECIPIENT.equals(drops.get(drops.size() - 1))) {
                    recipientName = nameSlot(words, o.recipient().quote()); // build order step 98
                }
            }
        }
        // Build order step 113: words that only point at someone ("her", "the same address"), or no one at all, with who
        // is meant written right after ("send it to her (I mean ana@example.com)"): that one, never a guess.
        if (sendAsked && recipient == null && (o.recipient() == null
                || recipientName != null && namesNone(recipientName.value(), k.nouns()))) {
            recipient = meantRecipient(words, k);
            if (recipient != null && recipientName != null) {
                recipientName = null;
                drops.remove(drops.size() - 1); // the words that point, now settled
            }
        }

        // The places in the words that are values of the door's kind for what a request is about, quoted as written
        // (a flight "AI 202", a ticket "T-0042"): their digits belong to the value, not to an amount, so they are
        // neither counted as numbers nor read as the quantity (build order step 61).
        List<int[]> valuePlaces = valuePlaces(words, o.targets(), targetKind, k.zone());
        // Build order step 84: the values a change sets ("gate B12") and the groups a send tells ("the crew"), found in
        // the words by the kinds the door's form reads them as, never by the model. Their digits are the value's too.
        List<MessageScanner.Place> newValuePlaces = kindPlaces(words, k, DoorKinds.NEW_VALUE, valuePlaces);
        List<MessageScanner.Place> audiencePlaces = kindPlaces(words, k, DoorKinds.AUDIENCE, valuePlaces);
        List<int[]> kindValuePlaces = new ArrayList<>();
        for (MessageScanner.Place p : newValuePlaces) {
            kindValuePlaces.add(new int[]{p.start(), p.end()});
        }
        for (MessageScanner.Place p : audiencePlaces) {
            kindValuePlaces.add(new int[]{p.start(), p.end()});
        }

        // The money amounts the words name (build order step 64), read once here to tell them from a quantity: a number
        // inside one ("$900") is an amount, never another change's quantity, and the limit word that makes it "at most"
        // ("at most $900", "900 dollars max") is the amount's, never the quantity's.
        String doorCurrency = k.of(DoorKinds.AMOUNT).map(ValueKind::currency).orElse(null);
        List<int[]> notAmounts = new ArrayList<>(valuePlaces);
        notAmounts.addAll(kindValuePlaces);
        if (recipient != null) {
            notAmounts.add(new int[]{recipient.start(), recipient.end()});
        }
        List<int[]> amountPlaces = new ArrayList<>();
        for (com.ws.wsAgenticSecurityGateway.intent.model.Money m
                : AmountReader.read(words, doorCurrency, baseCurrency, notAmounts).amounts()) {
            amountPlaces.add(AmountReader.placeWithLimit(words, m));
        }
        List<int[]> notQuantities = new ArrayList<>(valuePlaces);
        notQuantities.addAll(kindValuePlaces);
        notQuantities.addAll(amountPlaces);
        // A change counts only if the message has one of the door's words for a change, said or ruled out: the model
        // has been seen to read a send as a change. A door whose config pack lists no such words keeps the model's
        // reading.
        if (mode == TaskMode.WRITE && !early.failed()
                && cues.stream().anyMatch(c -> c.effect() == Clause.Effect.CHANGE)
                && !early.moods().containsKey(Clause.Effect.CHANGE)
                && !early.onlyNegatedEffects().contains(Clause.Effect.CHANGE)) {
            drops.add("mode: no word for a change in the message");
            mode = TaskMode.READ;
        }
        // What an action is asked on: a number in a condition ("book 2 seats if the fare drops below 400") is the
        // condition's, so it is never counted as another change's quantity, and a quantity quoted inside one is
        // dropped. A change left without a pinned quantity still asks a person.
        List<int[]> conditionPlaces = new ArrayList<>();
        for (TaskSlot c : early.conditions()) {
            conditionPlaces.add(new int[]{c.start(), c.end()});
        }
        notQuantities.addAll(conditionPlaces);

        // The places whose words set no limit on how many: an amount with its own limit word ("at most $900"), a
        // condition ("if it drops below 200") and a name the person typed ("Under Armour").
        List<int[]> notLimits = new ArrayList<>(amountPlaces);
        notLimits.addAll(conditionPlaces);
        for (CaptureOutput.Target t : o.targets()) {
            int[] named = find(words, t.quote());
            if (named != null) {
                notLimits.add(named);
            }
        }
        // How many the change is for, or the most it may be for ("up to 10"), which is never the number asked for.
        TaskSlot quantity = null;
        TaskSlot upTo = null;
        if (o.quantity() != null) {
            if (mode != TaskMode.WRITE) {
                drops.add("quantity: not a change");
            } else if (numbers(words, notQuantities).size() > 1) {
                // Several numbers (several changes, or a number repeated): one pinned quantity would wrongly block
                // the other changes. Leave it unpinned; every change still asks a person.
                drops.add("quantity: more than one number in the message");
            } else {
                HowMany many = quantity(words, o.quantity().quote(), drops, k, valuePlaces, amountPlaces,
                        conditionPlaces, notLimits);
                quantity = many != null && !many.limit() ? many.slot() : null;
                upTo = many != null && many.limit() ? many.slot() : null;
            }
        }
        if (mode == TaskMode.WRITE && quantity == null && upTo == null) {
            upTo = plainLimit(words, o.targets(), k, notQuantities, notLimits);
        }
        TaskSlot counted = quantity != null ? quantity : upTo;

        TaskSlot direction = null;
        if (o.direction() != null) {
            if (mode != TaskMode.WRITE) {
                drops.add("direction: not a change");
            } else if (d.directionsIn(words).size() > 1) {
                // Words for more than one direction in the message: one pinned direction would wrongly block the
                // other change.
                drops.add("direction: the message has words for more than one direction");
            } else {
                direction = way(words, o.direction(), drops, d);
            }
        }

        // The door's own words for its values, which never say which one is meant (build order step 113).
        Set<String> nouns = k.nouns();
        Map<String, TaskTarget> targets = new LinkedHashMap<>();
        // Every way the person wrote each value ("Paris", "PAR"), for the negation part to find each place it is named.
        Map<String, Set<String>> quotes = new LinkedHashMap<>();
        boolean anyDropped = false;
        // Build order step 113: whether a value the model gave only had words that point at something said before.
        boolean pointed = false;
        // Build order step 78: the names the person typed that no approved alias matched, each where they typed it.
        List<TaskSlot> unmatched = new ArrayList<>();
        List<int[]> taken = new ArrayList<>();
        if (counted != null) {
            taken.add(new int[]{counted.start(), counted.end()});
        }
        if (recipient != null) {
            taken.add(new int[]{recipient.start(), recipient.end()});
        }
        for (CaptureOutput.Target t : o.targets()) {
            // Read as the door's kind for what a request is about says (build order step 61). A kind whose names may be
            // read as codes is read as written: a value that isn't already in capitals is the name copied, not a
            // code, and upper-casing it would turn a name into a well-formed but wrong code and wrongly narrow the
            // task.
            String raw = t.value().trim();
            if (targetKind != null && targetKind.nameMayBeRead()) {
                if (named(words, t, k, d, targetKind, nouns, taken, targets, quotes, unmatched, drops)) {
                    boolean only = ONLY_POINTS.equals(drops.get(drops.size() - 1));
                    pointed |= only;
                    anyDropped |= !only;
                }
                continue;
            }
            Optional<ValueKind.Read> read = targetKind == null ? Optional.empty()
                    : targetKind.readAsWritten(raw, k.zone());
            if (read.isEmpty()) {
                boolean only = namesNone(t.quote(), nouns) && find(words, t.quote()) != null;
                drops.add(only ? ONLY_POINTS : "target: not a value of its kind");
                pointed |= only;
                anyDropped |= !only;
                continue;
            }
            String value = read.get().shown();
            // The first place the quote appears that isn't inside the quantity or recipient (a name can also appear
            // inside an email address).
            int[] span = find(words, t.quote(), taken);
            if (span == null) {
                drops.add(find(words, t.quote()) == null
                        ? "target: quote not in the words" : "target: only inside the quantity or recipient");
                anyDropped = true;
                continue;
            }
            String quoted = words.substring(span[0], span[1]);
            String quote = t.quote();
            String none = namesNothing(raw, quoted, d, nouns);
            int[] said = ONLY_POINTS.equals(none) ? meant(words, raw, taken, k, targetKind) : null;
            if (none == null && !targetKind.writes(quoted, value)) {
                // A code the quoted words don't write is the model's own guess, unless the message writes it elsewhere.
                said = written(words, new int[]{0, words.length()}, WHOLE, raw, taken, k, targetKind);
                none = NOT_WRITTEN;
            }
            if (said != null) {
                span = said;
                quoted = words.substring(span[0], span[1]);
                quote = quoted;
                none = null;
            }
            if (none != null) {
                drops.add(none);
                pointed |= none.equals(ONLY_POINTS);
                anyDropped |= !none.equals(ONLY_POINTS);
                continue;
            }
            TaskTarget.Provenance prov = quoted.equals(raw)
                    ? TaskTarget.Provenance.LITERAL : TaskTarget.Provenance.MAPPED;
            TaskTarget target = new TaskTarget(value, span[0], span[1], prov);
            String key = read.get().key();
            TaskTarget existing = targets.get(key);
            if (existing == null
                    || (existing.prov() != TaskTarget.Provenance.LITERAL && prov == TaskTarget.Provenance.LITERAL)) {
                targets.put(key, target);
            }
            quotes.computeIfAbsent(key, x -> new java.util.LinkedHashSet<>()).add(quote);
        }

        // Why the request is open, each reason by name (build order step 64). A comparison in the words opens it even
        // when the model didn't say so: the words the door's config pack lists for that (build order step 79).
        Set<OfferCause> offer = EnumSet.noneOf(OfferCause.class);
        if (targets.isEmpty()) {
            offer.add(OfferCause.NOTHING_NAMED);
        }
        if (o.unnamedTargets() || pointed) {
            offer.add(OfferCause.UNNAMED);
        }
        if (anyDropped) {
            offer.add(OfferCause.DROPPED);
        }
        if (d.opens(words)) {
            offer.add(OfferCause.COMPARISON);
        }

        // The amounts of money the words name, read by code (build order step 64). Never inside another value: what
        // the request is about (as the door's kind writes it, or as quoted), how many, or who it goes to.
        List<int[]> otherValues = new ArrayList<>(valuePlaces);
        otherValues.addAll(kindValuePlaces);
        targets.values().forEach(t -> otherValues.add(new int[]{t.start(), t.end()}));
        if (counted != null) {
            otherValues.add(new int[]{counted.start(), counted.end()});
        }
        if (recipient != null) {
            otherValues.add(new int[]{recipient.start(), recipient.end()});
        }
        AmountReader.Found amounts = AmountReader.read(words, doorCurrency, baseCurrency, otherValues);
        drops.addAll(amounts.drops());

        // What the person asked not to be done and the values they left out (build order step 67), read by code beside
        // the model's reading: it only ever takes something out of the request.
        List<ClauseScanner.Value> values = new ArrayList<>();
        Map<TaskTarget, String> keys = new LinkedHashMap<>();
        targets.forEach((key, t) -> {
            for (String quote : quotes.getOrDefault(key, Set.of())) {
                values.add(new ClauseScanner.Value(key, t, quote));
            }
            keys.put(t, key);
        });
        ClauseScanner.Result negation = scanner.scan(words, values, cues, targetKind, k.zone());
        drops.addAll(negation.drops());
        if (negation.failed()) {
            // What the words rule out is unknown, so nothing they ask may be taken as asked.
            return new Validated(null, "unsure", List.copyOf(drops));
        }
        if (negation.excluded().size() > MOST_EXCLUDED) {
            // More values left out than a request keeps: dropping any would let it through, so the request is unsure.
            drops.add("negation: more values left out than a request keeps");
            return new Validated(null, "unsure", List.copyOf(drops));
        }

        // Build order step 84: which value each change sets and which group each send tells, for which targets, read
        // in the words beside every place the person typed each target (never inside another value, an amount or a
        // condition), so a target named in two sentences is read in both.
        List<int[]> notTied = new ArrayList<>(conditionPlaces);
        notTied.addAll(amountPlaces);
        if (counted != null) {
            notTied.add(new int[]{counted.start(), counted.end()});
        }
        if (recipient != null) {
            notTied.add(new int[]{recipient.start(), recipient.end()});
        }
        Map<TaskTarget, TaskTarget> mentionOf = mentions(words, targets, quotes, targetKind, k.zone(), notTied);
        Map<TaskTarget, String> mentionKeys = new LinkedHashMap<>();
        mentionOf.forEach((m, t) -> {
            mentionKeys.put(m, keys.get(t));
            notTied.add(new int[]{m.start(), m.end()});
        });
        // Build order step 106: a sentence asking for two actions is read one part at a time, each part starting at one
        // of the door's action words right after a comma, a list word or a boundary word.
        List<Integer> partStarts = ValuePairs.clauseStarts(words,
                cues.stream().map(ClauseScanner.ActionWord::phrase).toList(), negation.splitPhrases(), partJoiner,
                filler);
        List<ValuePairs.Pair> newValues = asTargets(ValuePairs.pair(words, mentionOf.keySet(), mentionKeys,
                outside(newValuePlaces, notTied), negations, notNegations, true, partStarts), mentionOf);
        List<ValuePairs.Pair> audiences = asTargets(ValuePairs.pair(words, mentionOf.keySet(), mentionKeys,
                outside(audiencePlaces, notTied), negations, notNegations, false, partStarts), mentionOf);

        // Build order step 86: the words that ask for data about no one value, never inside a value, an amount or the
        // recipient: what a read about no one value may cover.
        List<int[]> notWide = new ArrayList<>(notAmounts);
        notWide.addAll(amountPlaces);
        targets.values().forEach(t -> notWide.add(new int[]{t.start(), t.end()}));
        TaskSlot scope = wideScope(words, d, notWide);
        TaskSpec spec = ReadingMapper.map(new ReadingMapper.Reading(mode, List.copyOf(targets.values()), direction,
                quantity, sendAsked, recipient, offer, amounts.amounts(), newValues, audiences, scope, upTo), actions,
                info, negation, keys)
                .withUnmatched(unmatched);
        return new Validated(spec, null, List.copyOf(drops), recipientName);
    }

    /**
     * Build order step 86: the first place the person typed words that ask for data about no one value, as the door's
     * config pack lists them ("all open tickets", "the departures board"), as a read's scope, written as typed; null
     * when there is none. Words in a sentence that says not to do something, or to leave something out, before them
     * ("this one only, not all open tickets") never count: such words may not ask for that data, so a read about no
     * one value asks the person instead of running. The words are what the person typed (pasted parts are blanked), and each
     * place is outside {@code taken}.
     */
    private TaskSlot wideScope(String words, DoorWords d, List<int[]> taken) {
        for (int[] span : d.wide(words, taken)) {
            if (!ruledOutBefore(words, span[0])) {
                return new TaskSlot(words.substring(span[0], span[1]), span[0], span[1]);
            }
        }
        return null;
    }

    /** Characters that end a sentence, for {@link #ruledOutBefore}. */
    private static final String SENTENCE_ENDS = ".!?;\n";

    /**
     * Whether the sentence the place {@code at} is in says, before it, not to do something or to leave something out:
     * one of the grammar's words for a no ("not", "don't") or for leaving out ("except", "without").
     */
    private boolean ruledOutBefore(String words, int at) {
        int from = 0;
        for (int i = at - 1; i >= 0; i--) {
            if (SENTENCE_ENDS.indexOf(words.charAt(i)) >= 0) {
                from = i + 1;
                break;
            }
        }
        List<String> tokens = new ArrayList<>();
        for (String t : words.substring(from, at).replace('\u2019', '\'').toLowerCase(Locale.ROOT)
                .split("[^\\p{L}\\p{N}']+")) {
            if (!t.isEmpty()) {
                tokens.add(t);
            }
        }
        Grammar g = scanner.grammar();
        for (List<List<String>> phrases : List.of(g.negators(), g.excluders())) {
            for (List<String> phrase : phrases) {
                if (!phrase.isEmpty() && java.util.Collections.indexOfSubList(tokens, phrase) >= 0) {
                    return true;
                }
            }
        }
        return false;
    }

    /** The most words a name the person typed has, for it to be kept as a name no alias matched (step 78). */
    static final int MOST_NAME_WORDS = 5;

    /**
     * One value the model read for a kind whose names may be read as values (build order step 78). Its value comes
     * from the person's words, never from what the model remembers: the words it quotes are a name an approved alias
     * gives a value, or the value itself as the kind writes it. A name no alias matches gives nothing: it is kept as a
     * name the request couldn't match, so a card that asks to add a value can say so. The model's own value only
     * shows, in the drops, when the words gave another.
     *
     * @return whether the model's value was dropped, so the request may offer to add values
     */
    private static boolean named(String words, CaptureOutput.Target t, DoorKinds k, DoorWords d, ValueKind kind,
                                 Set<String> nouns, List<int[]> taken,
                                 Map<String, TaskTarget> targets, Map<String, Set<String>> quotes,
                                 List<TaskSlot> unmatched, List<String> drops) {
        String raw = t.value().trim();
        int[] span = find(words, t.quote(), taken);
        if (span == null) {
            drops.add(find(words, t.quote()) == null
                    ? "target: quote not in the words" : "target: only inside the quantity or recipient");
            return true;
        }
        String quoted = words.substring(span[0], span[1]);
        String quote = t.quote();
        Resolved found = resolve(quoted, k, kind);
        if (found == null) {
            // A quote that says more than the value (the model quoted "ABC and 20"): the model's value as the kind
            // writes it, or one of its approved names, written inside the quote.
            int[] inner = inside(words, span, raw, k, kind);
            int[] said = inner == null && namesNone(quoted, nouns) ? meant(words, raw, taken, k, kind) : null;
            if (inner != null || said != null) {
                span = inner != null ? inner : said;
                quoted = words.substring(span[0], span[1]);
                quote = said != null ? quoted : quote;
                found = resolve(quoted, k, kind);
            }
        }
        if (found == null) {
            String why = namesNothing(raw, quoted, d, nouns);
            if (why == null && d.opens(quoted)) {
                // Words that refer to values the person didn't name ("its biggest competitor") are no name.
                why = "target: its words refer to values the request doesn't name";
            }
            if (why == null && namesNone(quoted, nouns)) {
                why = ONLY_POINTS; // the model copied the words themselves ("it") as the value
            }
            drops.add(why != null ? why : "target: no approved alias for the name");
            String name = ValueAliases.name(quoted);
            if (why == null && ValueAliases.NAME.matcher(quoted).matches() && !quoted.contains("  ")
                    && quoted.split(" ").length <= MOST_NAME_WORDS
                    && unmatched.stream().noneMatch(u -> ValueAliases.name(u.value()).equals(name))) {
                unmatched.add(new TaskSlot(quoted, span[0], span[1]));
            }
            return true;
        }
        Optional<ValueKind.Read> modelRead = kind.readAsWritten(raw, k.zone());
        if (modelRead.isEmpty() || !modelRead.get().key().equals(found.read().key())) {
            drops.add(found.alias() ? "target: the model's value replaced by the approved alias"
                    : "target: the model's value replaced by the value the words write");
        }
        TaskTarget.Provenance prov = found.alias() && !found.read().shown().equals(quoted)
                ? TaskTarget.Provenance.MAPPED : TaskTarget.Provenance.LITERAL;
        String key = found.read().key();
        TaskTarget target = new TaskTarget(found.read().shown(), span[0], span[1], prov);
        TaskTarget existing = targets.get(key);
        if (existing == null
                || (existing.prov() != TaskTarget.Provenance.LITERAL && prov == TaskTarget.Provenance.LITERAL)) {
            targets.put(key, target);
        }
        quotes.computeIfAbsent(key, x -> new java.util.LinkedHashSet<>()).add(quote);
        return false;
    }

    /** The value the person's words give: through an approved alias, or written as the kind writes it (step 78). */
    private record Resolved(ValueKind.Read read, boolean alias) {
    }

    /** What these words give as a value of the kind, or null: an approved alias first, then the value as written. */
    private static Resolved resolve(String quoted, DoorKinds k, ValueKind kind) {
        Optional<String> alias = k.alias(kind.key(), quoted);
        if (alias.isPresent()) {
            return kind.readAsWritten(alias.get(), k.zone()).map(r -> new Resolved(r, true)).orElse(null);
        }
        return kind.readAsWritten(quoted, k.zone()).map(r -> new Resolved(r, false)).orElse(null);
    }

    /**
     * Where, inside a quote that gives no value, the model's value is written as the kind writes it or as one of its
     * approved names, as a whole word or phrase, so the value still comes from the person's words: the first place
     * that gives a value, or null. Never for a stand-in or a value that isn't one of the kind.
     */
    private static int[] inside(String words, int[] span, String raw, DoorKinds k, ValueKind kind) {
        return written(words, span, WHOLE, raw, List.of(), k, kind);
    }

    /**
     * Build order step 113: where the person wrote what their pointing words mean, right after words that say so
     * ("cancel it (I mean ABC)"): the model's value as its kind writes it, or one of its approved names. Null when it
     * isn't written there: a value the model ties to words that only point is otherwise its own guess.
     */
    private static int[] meant(String words, String raw, List<int[]> taken, DoorKinds k, ValueKind kind) {
        return written(words, new int[]{0, words.length()}, MEANS, raw, taken, k, kind);
    }

    /**
     * Build order step 113: who the person says a send is for, right after words that say who is meant ("I mean
     * ana@example.com"): a value of the recipient's kind, or a word for themself, as they wrote it. Null when there is
     * none, or when the message writes any other such value: then they haven't said which.
     */
    private static TaskSlot meantRecipient(String words, DoorKinds k) {
        Optional<ValueKind> kind = k.of(DoorKinds.RECIPIENT);
        TaskSlot found = null;
        Matcher m = MEANT_ONE.matcher(words);
        while (kind.isPresent() && m.find()) {
            int end = m.end(1);
            while (end > m.start(1) + 1 && words.charAt(end - 1) == '.') {
                end--; // the sentence's full stop, not the address's
            }
            String text = words.substring(m.start(1), end);
            boolean self = kind.get().isSelf(text);
            if (!self && !k.valid(DoorKinds.RECIPIENT, text)) {
                continue;
            }
            TaskSlot said = new TaskSlot(self ? kind.get().selfWords().iterator().next() : text, m.start(1), end);
            if (found != null && !found.value().equalsIgnoreCase(said.value())) {
                return null;
            }
            found = found == null ? said : found;
        }
        if (found != null) {
            for (MessageScanner.Place p : kindPlaces(words, k, DoorKinds.RECIPIENT, List.of())) {
                if (!words.substring(p.start(), p.end()).equalsIgnoreCase(found.value())) {
                    return null;
                }
            }
        }
        return found;
    }

    /** Where, in this part of the words, the model's value is written after {@code before}, outside what is taken. */
    private static int[] written(String words, int[] span, String before, String raw, List<int[]> taken, DoorKinds k,
                                 ValueKind kind) {
        if (raw.isEmpty() || STAND_INS.contains(raw.toUpperCase(Locale.ROOT))) {
            return null;
        }
        Optional<ValueKind.Read> modelRead = kind.readAsWritten(raw, k.zone());
        if (modelRead.isEmpty()) {
            return null;
        }
        String quoted = words.substring(span[0], span[1]);
        List<String> ways = new ArrayList<>();
        ways.add(raw);
        ways.addAll(k.aliases().namesOf(kind.key(), modelRead.get().shown()));
        for (String way : ways) {
            String regex = before + "(" + Pattern.quote(way).replace(" ", "\\E\\s+\\Q")
                    + ")(?![\\p{L}\\p{N}])";
            Matcher m = Pattern.compile(regex, Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE).matcher(quoted);
            while (m.find()) {
                int[] at = {span[0] + m.start(1), span[0] + m.end(1)};
                if (taken.stream().noneMatch(x -> at[0] < x[1] && x[0] < at[1])
                        && resolve(words.substring(at[0], at[1]), k, kind) != null) {
                    return at;
                }
            }
        }
        return null;
    }

    // ── Slots ────────────────────────────────────────────────────────────────────────────────────────

    /**
     * The direction of a change, as the person said it (build order step 79): the quote must hold words of exactly one
     * of the door's directions, and that direction must be the model's. Nothing else is guessed.
     */
    private static TaskSlot way(String words, CaptureOutput.Pick s, List<String> drops, DoorWords d) {
        int[] span = find(words, s.quote());
        if (span == null) {
            drops.add("direction: quote not in the words");
            return null;
        }
        Set<String> said = d.directionsIn(words.substring(span[0], span[1]));
        if (said.size() != 1) {
            drops.add("direction: no one direction's word in the quote");
            return null;
        }
        String way = said.iterator().next();
        if (!way.equals(s.value())) {
            drops.add("direction: doesn't match the word quoted");
            return null;
        }
        return new TaskSlot(way, span[0], span[1]);
    }

    /** How many, where the words say it: this many, or at most this many ("up to 10"). */
    private record HowMany(TaskSlot slot, boolean limit) {
    }

    /**
     * How many the model's quote says, checked. A limit word near the number makes it the most and never the number
     * asked for: whichever of the two the person meant, more than that is never what they asked for.
     *
     * @param notLimits the places whose words set no limit on how many
     */
    private static HowMany quantity(String words, String quote, List<String> drops, DoorKinds kinds,
                                    List<int[]> valuePlaces, List<int[]> amountPlaces, List<int[]> conditionPlaces,
                                    List<int[]> notLimits) {
        List<int[]> skip = new ArrayList<>(valuePlaces);
        skip.addAll(conditionPlaces);
        int[] span = findNumber(words, quote, skip);
        if (span == null) {
            drops.add(findNumber(words, quote, valuePlaces) != null ? "quantity: part of a condition"
                    : "quantity: quote not in the words as a whole number");
            return null;
        }
        String text = words.substring(span[0], span[1]).trim();
        if (!NUMBER.matcher(text).matches()) {
            drops.add("quantity: not a plain number");
            return null;
        }
        if (overlaps(span[0], span[1], amountPlaces)) {
            drops.add(MONEY_NOT_QUANTITY);
            return null;
        }
        // The words around it, with each money amount and its own limit word blanked (build order step 64), and every
        // other place whose words set no limit on how many.
        String around = blanked(words, notLimits);
        if (moneyBeside(around, span)) {
            drops.add(MONEY_NOT_QUANTITY);
            return null;
        }
        if (near(NOT_UNDER, around, span[0] - NO_WINDOW, span[0])) {
            drops.add("quantity: the least, not an amount");
            return null;
        }
        TaskSlot slot = count(text, span, kinds);
        if (slot == null) {
            drops.add("quantity: out of range");
            return null;
        }
        return new HowMany(slot, near(LIMIT_BEFORE, around, span[0] - LIMIT_WINDOW, span[0])
                || near(LIMIT_AFTER, around, span[1], span[1] + LIMIT_WINDOW)
                || near(NOT_OVER, around, span[0] - NO_WINDOW, span[0]));
    }

    /**
     * The most a change may be for, read by code when the model gave no number it could use ("fewer than 10 seats"):
     * the one number in the words, with a limit word right before it or just after it, and right after it what it
     * counts: the door's word for that ("seats"), or a value the model quoted. A number that may be something else
     * ("under 200", "at most 5 minutes") is left alone, as a limit refuses steps, and so is the least ("no fewer than
     * 10 seats"). Null for none.
     *
     * @param notLimits the places whose words set no limit on how many
     */
    private static TaskSlot plainLimit(String words, List<CaptureOutput.Target> targets, DoorKinds kinds,
                                       List<int[]> notQuantities, List<int[]> notLimits) {
        List<int[]> numbers = numbers(words, notQuantities);
        if (numbers.size() != 1) {
            return null;
        }
        int[] span = numbers.get(0);
        String text = words.substring(span[0], span[1]);
        String around = blanked(words, notLimits);
        if (!NUMBER.matcher(text).matches() || moneyBeside(around, span)
                || !countsNamed(words, span[1], targets, kinds)
                || near(NOT_UNDER, around, span[0] - NO_WINDOW, span[0])
                || !near(LIMIT_RIGHT_BEFORE, around, span[0] - NO_WINDOW, span[0])
                && !near(NOT_OVER, around, span[0] - NO_WINDOW, span[0])
                && !near(LIMIT_AFTER, around, span[1], span[1] + LIMIT_WINDOW)) {
            return null;
        }
        return count(text, span, kinds);
    }

    /** Whether what follows a number says what it counts: the door's word for it, or a value the model quoted. */
    private static boolean countsNamed(String words, int end, List<CaptureOutput.Target> targets, DoorKinds kinds) {
        Matcher gap = BEFORE_COUNTED.matcher(words).region(end, words.length());
        if (!gap.lookingAt()) {
            return false;
        }
        int at = gap.end();
        Matcher word = WORD.matcher(words).region(at, words.length());
        if (word.lookingAt() && kinds.of(DoorKinds.QUANTITY).map(ValueKind::nouns).orElse(Set.of())
                .contains(word.group().toLowerCase(Locale.ROOT))) {
            return true;
        }
        for (CaptureOutput.Target t : targets) {
            String quote = t == null || t.quote() == null ? "" : t.quote().trim();
            int stop = at + quote.length();
            if (!quote.isEmpty() && words.regionMatches(true, at, quote, 0, quote.length())
                    && (stop == words.length() || !Character.isLetterOrDigit(words.charAt(stop)))) {
                return true;
            }
        }
        return false;
    }

    /** Whether a sign or a word right beside a number makes it money or a percentage. */
    private static boolean moneyBeside(String around, int[] span) {
        return near(MONEY_BEFORE, around, span[0] - LIMIT_WINDOW, span[0])
                || near(MONEY_AFTER, around, span[1], span[1] + LIMIT_WINDOW);
    }

    /** Whether a pattern is found between two places, whole words only: it sees the words around them. */
    private static boolean near(Pattern p, String words, int from, int to) {
        return p.matcher(words).region(Math.max(0, from), Math.min(words.length(), to)).useTransparentBounds(true)
                .find();
    }

    /**
     * A plain number as a value of the door's quantity kind (build order step 61), where it is in the words; null when
     * it isn't one, or isn't more than nothing.
     */
    private static TaskSlot count(String text, int[] span, DoorKinds kinds) {
        BigDecimal n = new BigDecimal(text.replace(",", ""));
        Optional<ValueKind.Read> read = n.signum() <= 0 ? Optional.empty()
                : kinds.read(DoorKinds.QUANTITY, n.stripTrailingZeros().toPlainString());
        return read.map(r -> new TaskSlot(r.shown(), span[0], span[1])).orElse(null);
    }

    /**
     * The clause scanner's reading of the words before the change's slots are checked (build order step 68): which
     * actions the words name and where they set conditions. Each value is placed where the model first quoted it, so a
     * word inside a value is never read as an action or a condition.
     */
    private ClauseScanner.Result earlyRead(String words, List<CaptureOutput.Target> targets, ValueKind kind,
                                           DoorKinds k, DoorWords d) {
        ZoneId zone = k.zone();
        List<ClauseScanner.Value> values = new ArrayList<>();
        if (kind != null) {
            Set<String> nouns = k.nouns();
            for (CaptureOutput.Target t : targets) {
                Optional<ValueKind.Read> read = kind.readAsWritten(t.value().trim(), zone);
                int[] span = find(words, t.quote());
                String quoted = span == null ? null : words.substring(span[0], span[1]);
                if (read.isPresent() && span != null && namesNothing(t.value().trim(), quoted, d, nouns) == null
                        && (kind.nameMayBeRead() || kind.writes(quoted, read.get().shown()))) {
                    values.add(new ClauseScanner.Value(read.get().key(), new TaskTarget(read.get().shown(), span[0],
                            span[1], TaskTarget.Provenance.MAPPED), t.quote()));
                }
            }
        }
        return scanner.scan(words, values, d.actions(), kind, zone);
    }

    /**
     * Why a value the model tied to words that don't write it names nothing, or null when it may name one: a stand-in
     * the model wrote for a value it couldn't tell, or words the door's config pack lists as referring to values the
     * person didn't name (a comparison), so the model's own pick of such a value never counts as named by the person.
     * A value the person wrote as such is never dropped here. Found in build order step 70's live check. Since build
     * order step 113 also words that only point at something said before ("it", "that one"), or only say what sort of
     * thing is meant in the door's own words ("the ticket"): the model reads one message, so a value it gives for them
     * is its own guess.
     *
     * @param nouns the door's own words for its values
     */
    static String namesNothing(String raw, String quoted, DoorWords door, Set<String> nouns) {
        if (raw == null || quoted == null || quoted.equals(raw)) {
            return null;
        }
        if (namesNone(quoted, nouns)) {
            return ONLY_POINTS;
        }
        if (STAND_INS.contains(raw.toUpperCase(Locale.ROOT))) {
            return "target: a stand-in for a value the model couldn't tell";
        }
        if (door != null && door.opens(quoted)) {
            return "target: its words refer to values the request doesn't name";
        }
        return null;
    }

    /** Build order step 113: whether these words only point at something said before, so they name nothing. */
    private static boolean namesNone(String quoted, Set<String> nouns) {
        return Grammar.english().namesNone(quoted, nouns);
    }

    private static TaskSlot recipient(String words, String quote, List<String> drops, DoorKinds kinds) {
        int[] span = find(words, quote);
        if (span == null) {
            drops.add("recipient: quote not in the words");
            return null;
        }
        String text = words.substring(span[0], span[1]).trim();
        // One of the recipient kind's words for the person ("me"), kept as the kind's first such word, or a value of
        // the kind kept as written (build order step 61).
        Optional<ValueKind> kind = kinds.of(DoorKinds.RECIPIENT);
        if (kind.isPresent() && kind.get().isSelf(text)) {
            return new TaskSlot(kind.get().selfWords().iterator().next(), span[0], span[1]);
        }
        if (kinds.valid(DoorKinds.RECIPIENT, text)) {
            return new TaskSlot(text, span[0], span[1]);
        }
        drops.add(NOT_A_RECIPIENT);
        return null;
    }

    /**
     * Build order step 98: a recipient the person wrote as a name, trimmed, where it is in their words: a few words
     * with a letter in them and no address; null for anything else.
     */
    static TaskSlot nameSlot(String words, String quote) {
        int[] span = find(words, quote);
        if (span == null) {
            return null;
        }
        int start = span[0];
        int end = span[1];
        while (start < end && Character.isWhitespace(words.charAt(start))) {
            start++;
        }
        while (end > start && Character.isWhitespace(words.charAt(end - 1))) {
            end--;
        }
        String text = words.substring(start, end);
        if (text.isEmpty() || text.length() > RECIPIENT_NAME_MOST || text.indexOf('@') >= 0
                || text.chars().noneMatch(Character::isLetter) || text.chars().anyMatch(Character::isISOControl)) {
            return null;
        }
        return new TaskSlot(text, start, end);
    }

    // ── Helpers ──────────────────────────────────────────────────────────────────────────────────────

    /**
     * Where the quote appears in the words, as a whole word or phrase: exact case first, then any case. Positions are
     * Java string indices into the exact words (the same units the task store checks). Null if it isn't there.
     */
    static int[] find(String words, String quote) {
        return find(words, quote, List.of());
    }

    /** As {@link #find(String, String)}, skipping any place that overlaps one of the {@code taken} spans. */
    static int[] find(String words, String quote, List<int[]> taken) {
        return findWith(words, quote, "(?<![\\p{L}\\p{N}])", "(?![\\p{L}\\p{N}])", taken);
    }

    /**
     * Where a number quote appears as a whole number: not part of a word, and not a piece of a longer number
     * ("10" is not found in "10.5" or in "1,000").
     */
    static int[] findNumber(String words, String quote) {
        return findNumber(words, quote, List.of());
    }

    /** As {@link #findNumber(String, String)}, skipping any place that overlaps one of the {@code taken} spans. */
    static int[] findNumber(String words, String quote, List<int[]> taken) {
        return findWith(words, quote, "(?<![\\p{L}\\p{N}.,])", "(?![\\p{L}\\p{N}]|[.,]\\p{N})", taken);
    }

    /**
     * Build order step 84: every place the person typed each of the request's targets, each mapped to the target it
     * names: the target's own place, the places the door's kind reads as that value ("AI-202" for AI 202), and the
     * places the reader's quotes for it are typed as whole words ("the 7 am flight"). None inside a value of another
     * part, an amount or a condition, and none overlapping another.
     */
    static Map<TaskTarget, TaskTarget> mentions(String words, Map<String, TaskTarget> targets,
                                                Map<String, Set<String>> quotes, ValueKind kind, ZoneId zone,
                                                List<int[]> notIn) {
        Map<TaskTarget, TaskTarget> out = new LinkedHashMap<>();
        List<int[]> taken = new ArrayList<>(notIn);
        targets.values().forEach(t -> {
            out.put(t, t);
            taken.add(new int[]{t.start(), t.end()});
        });
        if (words == null) {
            return out;
        }
        if (kind != null) {
            for (MessageScanner.Place p : MessageScanner.places(kind, words, zone)) {
                TaskTarget t = targets.get(p.key());
                if (t != null && free(p.start(), p.end(), taken)) {
                    out.put(new TaskTarget(t.value(), p.start(), p.end(), t.prov()), t);
                    taken.add(new int[]{p.start(), p.end()});
                }
            }
        }
        targets.forEach((key, t) -> {
            for (String q : quotes.getOrDefault(key, Set.of())) {
                for (int[] at : ClauseScanner.wholeWords(words, q == null ? null : q.strip(), false)) {
                    if (free(at[0], at[1], taken)) {
                        out.put(new TaskTarget(t.value(), at[0], at[1], t.prov()), t);
                        taken.add(at);
                    }
                }
            }
        });
        return out;
    }

    private static boolean free(int start, int end, List<int[]> taken) {
        for (int[] t : taken) {
            if (start < t[1] && end > t[0]) {
                return false;
            }
        }
        return true;
    }

    /** The ties with each place a target was typed put back as the target it names, each once (build order step 84). */
    static List<ValuePairs.Pair> asTargets(List<ValuePairs.Pair> pairs, Map<TaskTarget, TaskTarget> mentionOf) {
        List<ValuePairs.Pair> out = new ArrayList<>();
        for (ValuePairs.Pair p : pairs) {
            List<TaskTarget> named = new ArrayList<>();
            for (TaskTarget m : p.targets()) {
                TaskTarget t = mentionOf.getOrDefault(m, m);
                if (!named.contains(t)) {
                    named.add(t);
                }
            }
            out.add(new ValuePairs.Pair(named, p.value(), p.key()));
        }
        return List.copyOf(out);
    }

    /**
     * Build order step 84: the places of the values of the kind the door's form reads a part as ("new-value",
     * "audience"), none inside a place of what the request is about. None when the door reads no such part.
     */
    static List<MessageScanner.Place> kindPlaces(String words, DoorKinds kinds, String role, List<int[]> notIn) {
        Optional<ValueKind> kind = kinds.of(role);
        if (kind.isEmpty() || words == null) {
            return List.of();
        }
        return outside(MessageScanner.places(kind.get(), words, kinds.zone()), notIn);
    }

    /** The places that overlap none of these. */
    static List<MessageScanner.Place> outside(List<MessageScanner.Place> places, List<int[]> taken) {
        List<MessageScanner.Place> out = new ArrayList<>();
        for (MessageScanner.Place p : places) {
            boolean free = true;
            for (int[] t : taken) {
                free &= p.end() <= t[0] || p.start() >= t[1];
            }
            if (free) {
                out.add(p);
            }
        }
        return out;
    }

    /**
     * Every place in the words where the model quotes a value of the door's kind for what a request is about, written
     * as that very value: the quote, read as written, has the value's key (build order step 61). A quote that is a
     * name the value goes by, or any other text, is no such place, so a quote can't hide a number.
     * Exact case first, then any case, as quotes are found.
     */
    static List<int[]> valuePlaces(String words, List<CaptureOutput.Target> targets, ValueKind kind, ZoneId zone) {
        List<int[]> out = new ArrayList<>();
        if (words == null || targets == null || kind == null) {
            return out;
        }
        for (CaptureOutput.Target t : targets) {
            if (t == null || t.value() == null || t.quote() == null || t.quote().isBlank()) {
                continue;
            }
            String q = t.quote().trim();
            Optional<String> value = kind.readAsWritten(t.value().trim(), zone).map(ValueKind.Read::key);
            if (value.isEmpty() || !value.equals(kind.readAsWritten(q, zone).map(ValueKind.Read::key))) {
                continue;
            }
            String regex = "(?<![\\p{L}\\p{N}])" + Pattern.quote(q) + "(?![\\p{L}\\p{N}])";
            int before = out.size();
            addAll(out, Pattern.compile(regex).matcher(words));
            if (out.size() == before) {
                addAll(out, Pattern.compile(regex, Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE).matcher(words));
            }
        }
        return out;
    }

    private static void addAll(List<int[]> out, Matcher m) {
        while (m.find()) {
            out.add(new int[]{m.start(), m.end()});
        }
    }

    private static int[] findWith(String words, String quote, String before, String after, List<int[]> taken) {
        if (words == null || quote == null) {
            return null;
        }
        String q = quote.trim();
        if (q.isEmpty()) {
            return null;
        }
        String regex = before + Pattern.quote(q) + after;
        int[] hit = firstFree(Pattern.compile(regex).matcher(words), taken);
        if (hit != null) {
            return hit;
        }
        return firstFree(Pattern.compile(regex, Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE).matcher(words), taken);
    }

    private static int[] firstFree(Matcher m, List<int[]> taken) {
        while (m.find()) {
            if (!overlaps(m.start(), m.end(), taken)) {
                return new int[]{m.start(), m.end()};
            }
        }
        return null;
    }

    /** Whether the span from {@code start} to {@code end} overlaps one of the spans. */
    private static boolean overlaps(int start, int end, List<int[]> spans) {
        for (int[] t : spans) {
            if (start < t[1] && t[0] < end) {
                return true;
            }
        }
        return false;
    }

    /** The words with these places blanked, each character a space, so every other place keeps its position. */
    private static String blanked(String words, List<int[]> places) {
        StringBuilder out = new StringBuilder(words);
        for (int[] p : places) {
            for (int i = Math.max(0, p[0]); i < Math.min(words.length(), p[1]); i++) {
                out.setCharAt(i, ' ');
            }
        }
        return out.toString();
    }

    /** The standalone numbers in the words outside the given places (values that have digits), each by its place. */
    private static List<int[]> numbers(String words, List<int[]> outside) {
        List<int[]> out = new ArrayList<>();
        Matcher m = NUMBER_TOKEN.matcher(words);
        while (m.find()) {
            if (!overlaps(m.start(), m.end(), outside)) {
                out.add(new int[]{m.start(), m.end()});
            }
        }
        return out;
    }

    /** Null when the answer fits the output form; otherwise a short reason (no words from the message). */
    private String shapeProblem(CaptureOutput o, int most, DoorWords d) {
        if (o == null || o.mode() == null || !MODES.contains(o.mode())) {
            return "mode missing or unknown";
        }
        if (o.targets() == null || o.unnamedTargets() == null || o.sendAsked() == null) {
            return "a required field is missing";
        }
        if (o.targets().size() > most) {
            return "too many targets";
        }
        for (CaptureOutput.Target t : o.targets()) {
            if (t == null || !len(t.value(), CaptureForm.VALUE_MOST) || !len(t.quote(), CaptureForm.QUOTE_MOST)) {
                return "a target is malformed";
            }
        }
        CaptureOutput.Pick way = o.direction();
        if (way != null && (!len(way.quote(), CaptureForm.PICK_QUOTE_MOST)
                || !d.directions().contains(way.value()))) {
            return "direction is malformed";
        }
        if (o.quantity() != null && !len(o.quantity().quote(), CaptureForm.COUNT_QUOTE_MOST)) {
            return "quantity is malformed";
        }
        if (o.recipient() != null && !len(o.recipient().quote(), CaptureForm.RECIPIENT_QUOTE_MOST)) {
            return "recipient is malformed";
        }
        return null;
    }

    private static boolean len(String s, int max) {
        return s != null && !s.isEmpty() && s.length() <= max;
    }
}
