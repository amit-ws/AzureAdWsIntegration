package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.ws.wsAgenticSecurityGateway.intent.kind.AmountReader;
import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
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
 *   <li>a company code must have the ticker shape; a company the model mapped from a name ("tesla") is allowed,
 *       because the name is in the words;</li>
 *   <li>a side must agree with a buy/sell word in its quote; a quantity is read from the quote by code and must be a
 *       plain positive number with no "up to" in front; a recipient must be "me"/"myself" or an email address;</li>
 *   <li>side and quantity count only for an order, a recipient only when a send was asked.</li>
 * </ul>
 * Anything that fails is dropped, never repaired. A dropped company makes the task open (reads allowed up to a limit,
 * changes still checked), so a mistake can't wrongly narrow the task. An answer that doesn't fit the output form at
 * all, or a model that says it can't tell, gives the fallback.
 *
 * <p>Since build order step 64 the checked reading is written as the request's parts ({@link LegacyFormMapper}), each
 * reason the request is open is kept by name ({@link OfferCause}), and the amounts of money the words name are read by
 * code ({@link AmountReader}), never by the model.
 *
 * <p>Since build order step 67 the negation part of the clause scanner ({@link ClauseScanner}) reads the words beside
 * the model for what the person asked not to be done and the values they left out, with the door's config pack's
 * action words; it only ever narrows the request (see {@link LegacyFormMapper}).
 *
 * <p>Since build order step 68 the same scanner also reads what the person only asked about ("did we pay it?") and
 * what they asked for only on a condition ("pay it if it's due"): neither ever acts without the person.
 *
 * <p>Drop reasons name the slot and the reason only, never the person's words, so they can be logged.
 */
public final class CaptureValidator {

    /**
     * Version of these rules, recorded with every task. v2 (piece 12): a comparison in the words opens the task. v2.1
     * (build order step 67): what the person asked not to be done, and the values they left out, narrow the request.
     * v2.2 (build order step 68): what the person only asked about, or asked for only on a condition, is kept as such;
     * a number in a condition is never the quantity; and an order counts only with one of the door's words for a change.
     */
    public static final String VERSION = "validator-v3";

    /** The most values one request may leave out; more can't be kept, so the request is unsure (the store's limit). */
    static final int MOST_EXCLUDED = 50;

    /** The result: a checked task, or a fallback cause; plus what was dropped and why. */
    public record Validated(TaskSpec spec, String fallbackCause, List<String> drops) {
    }

    private static final Set<String> MODES = Set.of(CaptureOutput.READ, CaptureOutput.CHANGE, CaptureOutput.UNCLEAR);
    static final Set<String> BUY_CUES = Set.of("buy", "buying", "purchase", "purchasing");
    static final Set<String> SELL_CUES = Set.of("sell", "selling");
    private static final Pattern WORD = Pattern.compile("[\\p{L}]+");
    private static final Pattern NUMBER = Pattern.compile(
            "^(\\d+|\\d{1,3}(,\\d{3})+|\\d{1,2}(,\\d{2})*,\\d{3})(\\.\\d+)?$");
    /** Any standalone number in the words (digits, with group commas and decimals), not part of a word or code. */
    private static final Pattern NUMBER_TOKEN = Pattern.compile(
            "(?<![\\p{L}\\p{N}.,])\\d[\\d,]*(?:\\.\\d+)?(?![\\p{L}\\p{N}]|[.,]\\d)");
    /** A limit word in the words just before a number: "up to", "a maximum of", "at most", "less than"... */
    private static final Pattern LIMIT_BEFORE = Pattern.compile(
            "(?i)\\b(?:up\\s*to|at\\s+most|no\\s+more\\s+than|not\\s+more\\s+than|max(?:imum)?|less\\s+than"
                    + "|fewer\\s+than|under|below)\\b");
    /** A limit word just after a number: "10 at most", "10 shares max", "10 or less", "10 tops". */
    private static final Pattern LIMIT_AFTER = Pattern.compile(
            "(?i)\\b(?:at\\s+most|max(?:imum)?|tops|or\\s+(?:less|fewer))\\b");
    /** Why a quantity that is money, or a percentage, isn't kept. */
    private static final String MONEY_NOT_QUANTITY = "quantity: a money amount or percentage, not shares";
    /** Money or a percentage around a number: it isn't a number of shares. */
    private static final Pattern MONEY_BEFORE = Pattern.compile("[$€£₹¥]\\s*$");
    private static final Pattern MONEY_AFTER = Pattern.compile(
            "(?i)^\\s*(?:%|percent\\b|per\\s+cent\\b|dollars?\\b|usd\\b|rupees?\\b|inr\\b|euros?\\b|eur\\b|pounds?\\b)");
    /**
     * Words that ask for something to be sent (English, any form), as whole words. A language cue list, like the
     * buy/sell words; it names no business data. "share me" / "give me" / "tell me" are deliberately not here: in the
     * console they mean "answer here".
     */
    static final Pattern SEND_WORD = Pattern.compile(
            "(?iu)(?<![\\p{L}\\p{N}])(e-?mail(?:s|ed|ing)?|mail(?:s|ed|ing)?|send(?:s|ing)?|sent|forward(?:s|ed|ing)?)"
                    + "(?![\\p{L}\\p{N}])");
    /**
     * Words that invite a comparison with companies the person didn't name (English, as whole words): "versus",
     * "vs", "compare", "rivals", "competitors", "the competition", "peers", "stack up", "other … makers". The model
     * is asked to mark these as unnamed companies but has been seen not to ("the competition", "its rivals", "other
     * drink makers"), so code decides, as it does for send words: the task is opened, which allows reads of other
     * companies up to the open-task limit. Orders and sends still need a company the person named. Whole words only;
     * a hyphen joins words ("peer-reviewed" is not "peer"). A language cue list, like the buy/sell words; it names
     * no business data.
     */
    static final Pattern COMPARISON_WORD = Pattern.compile(
            "(?iu)(?<![\\p{L}\\p{N}-])(?:versus|vs|compare[sd]?|comparing|comparisons?|rivals?|competitors?"
                    + "|competition|peers?|stack(?:s|ed|ing)?\\s+up"
                    + "|other\\s+(?:[\\p{L}-]+\\s+){0,2}(?:makers|manufacturers|companies|firms|stocks|players"
                    + "|brands|names))(?![\\p{L}\\p{N}-])");
    private static final int LIMIT_WINDOW = 24;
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
    }

    /**
     * @param words   the person's exact words
     * @param content the model's answer text
     * @param info    how the task was captured (recorded with a valid task)
     * @param kinds   the kinds of value of the door the words came through (build order step 61): a value the model
     *                gives for a part of a request is kept only when it is a value of the kind the door reads it as
     */
    public Validated validate(String words, String content, CaptureInfo info, DoorKinds kinds) {
        return validate(words, content, info, kinds, maxTargets);
    }

    /**
     * As above, with the most values one request may name at the door the words came through (build order step 62):
     * the door's limit, never above the gateway's own. An answer naming more doesn't fit, so the request falls back.
     */
    public Validated validate(String words, String content, CaptureInfo info, DoorKinds kinds, int namedMost) {
        return validate(words, content, info, kinds, namedMost, Map.of());
    }

    /**
     * As above, naming each part of the request by the action of the door's one form in force for it (build order step
     * 64): {@code actions} maps a part ("read", "change", "send") to its action; a part with none is written with none.
     */
    public Validated validate(String words, String content, CaptureInfo info, DoorKinds kinds, int namedMost,
                              Map<String, String> actions) {
        return validate(words, content, info, kinds, namedMost, actions, List.of());
    }

    /**
     * As above, with the words the door's config pack lists for its actions (build order step 67), which the negation
     * part of the clause scanner reads for what the person asked not to be done.
     */
    public Validated validate(String words, String content, CaptureInfo info, DoorKinds kinds, int namedMost,
                              Map<String, String> actions, List<ClauseScanner.ActionWord> cues) {
        // An answer written in the legacy form's names (build order step 77): read by that form, then checked.
        return validate(words, CaptureFormGenerator.readLegacy(content), info, kinds, namedMost, actions, cues);
    }

    /**
     * The same checks on an answer already read by the form it was written in (build order step 77): every form reads
     * its answer into the same parts ({@link CaptureForm#read}), so one set of checks serves the legacy form and every
     * door's generated one. A null answer is one that didn't fit its form.
     */
    public Validated validate(String words, CaptureOutput o, CaptureInfo info, DoorKinds kinds, int namedMost,
                              Map<String, String> actions, List<ClauseScanner.ActionWord> cues) {
        DoorKinds k = kinds == null ? DoorKinds.NONE : kinds;
        int most = namedMost >= 1 ? Math.min(namedMost, maxTargets) : maxTargets;
        List<String> drops = new ArrayList<>();
        if (o == null) {
            return new Validated(null, "invalid-output", List.of("answer: doesn't fit the output form"));
        }
        String shape = shapeProblem(o, most);
        if (shape != null) {
            return new Validated(null, "invalid-output", List.of("answer: " + shape));
        }
        if (CaptureOutput.UNCLEAR.equals(o.mode())) {
            return new Validated(null, "unsure", List.of());
        }

        TaskMode mode = CaptureOutput.CHANGE.equals(o.mode()) ? TaskMode.WRITE : TaskMode.READ;

        // A send counts only if the message itself has a send word. The model has been seen to read "share me" /
        // "give me" (answer here, in the chat) as a send, which would make the task too broad.
        boolean sendAsked = o.sendAsked();
        if (sendAsked && !SEND_WORD.matcher(words).find()) {
            drops.add("send: no send word in the message");
            sendAsked = false;
        }

        TaskSlot recipient = null;
        if (o.recipient() != null) {
            if (!sendAsked) {
                drops.add("recipient: no send was asked");
            } else {
                recipient = recipient(words, o.recipient().quote(), drops, k);
            }
        }

        // The places in the words that are values of the door's kind for what a request is about, quoted as written
        // (a flight "AI 202", a ticket "T-0042"): their digits belong to the value, not to an amount, so they are
        // neither counted as numbers nor read as the quantity (build order step 61).
        ValueKind targetKind = k.of(DoorKinds.TARGET).orElse(null);
        List<int[]> valuePlaces = valuePlaces(words, o.targets(), targetKind, k.zone());

        // The money amounts the words name (build order step 64), read once here to tell them from a quantity: a number
        // inside one ("$900") is an amount, never another order's quantity, and the limit word that makes it "at most"
        // ("at most $900", "900 dollars max") is the amount's, never the quantity's.
        String doorCurrency = k.of(DoorKinds.AMOUNT).map(ValueKind::currency).orElse(null);
        List<int[]> notAmounts = new ArrayList<>(valuePlaces);
        if (recipient != null) {
            notAmounts.add(new int[]{recipient.start(), recipient.end()});
        }
        List<int[]> amountPlaces = new ArrayList<>();
        for (com.ws.wsAgenticSecurityGateway.intent.model.Money m
                : AmountReader.read(words, doorCurrency, baseCurrency, notAmounts).amounts()) {
            amountPlaces.add(AmountReader.placeWithLimit(words, m));
        }
        List<int[]> notQuantities = new ArrayList<>(valuePlaces);
        notQuantities.addAll(amountPlaces);
        // The words read once before the order's slots (build order step 68), by the same scanner as below.
        ClauseScanner.Result early = earlyRead(words, o.targets(), targetKind, k.zone(), cues);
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
        // condition's, so it is never counted as another order's quantity, and a quantity quoted inside one is
        // dropped. An order left without a pinned quantity still asks a person.
        List<int[]> conditionPlaces = new ArrayList<>();
        for (TaskSlot c : early.conditions()) {
            conditionPlaces.add(new int[]{c.start(), c.end()});
        }
        notQuantities.addAll(conditionPlaces);

        TaskSlot quantity = null;
        if (o.quantity() != null) {
            if (mode != TaskMode.WRITE) {
                drops.add("quantity: not an order");
            } else if (countNumbers(words, notQuantities) > 1) {
                // Several numbers (several orders, or a number repeated): one pinned quantity would wrongly block
                // the other orders. Leave it unpinned; every order still asks a person.
                drops.add("quantity: more than one number in the message");
            } else {
                quantity = quantity(words, o.quantity().quote(), drops, k, valuePlaces, amountPlaces, conditionPlaces);
            }
        }

        TaskSlot side = null;
        if (o.direction() != null) {
            if (mode != TaskMode.WRITE) {
                drops.add("side: not an order");
            } else if (hasCue(words, BUY_CUES) && hasCue(words, SELL_CUES)) {
                // Both buy and sell in the message: one pinned side would wrongly block the other order.
                drops.add("side: the message has both buy and sell");
            } else {
                side = way(words, o.direction(), drops);
            }
        }

        Map<String, TaskTarget> targets = new LinkedHashMap<>();
        // Every way the person wrote each value ("Paris", "PAR"), for the negation part to find each place it is named.
        Map<String, Set<String>> quotes = new LinkedHashMap<>();
        boolean anyDropped = false;
        // Build order step 78: the names the person typed that no approved alias matched, each where they typed it.
        List<TaskSlot> unmatched = new ArrayList<>();
        List<int[]> taken = new ArrayList<>();
        if (quantity != null) {
            taken.add(new int[]{quantity.start(), quantity.end()});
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
                anyDropped |= named(words, t, k, targetKind, taken, targets, quotes, unmatched, drops);
                continue;
            }
            Optional<ValueKind.Read> read = targetKind == null ? Optional.empty()
                    : targetKind.readAsWritten(raw, k.zone());
            if (read.isEmpty()) {
                drops.add("target: not a value of its kind");
                anyDropped = true;
                continue;
            }
            String value = read.get().shown();
            // The first place the quote appears that isn't inside the quantity or recipient (a company name can
            // also appear inside an email address).
            int[] span = find(words, t.quote(), taken);
            if (span == null) {
                drops.add(find(words, t.quote()) == null
                        ? "target: quote not in the words" : "target: only inside the quantity or recipient");
                anyDropped = true;
                continue;
            }
            String quoted = words.substring(span[0], span[1]);
            String none = namesNothing(raw, quoted);
            if (none != null) {
                drops.add(none);
                anyDropped = true;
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
            quotes.computeIfAbsent(key, x -> new java.util.LinkedHashSet<>()).add(t.quote());
        }

        // Why the request is open, each reason by name (build order step 64). A comparison in the words opens it even
        // when the model didn't say so (see COMPARISON_WORD).
        Set<OfferCause> offer = EnumSet.noneOf(OfferCause.class);
        if (targets.isEmpty()) {
            offer.add(OfferCause.NOTHING_NAMED);
        }
        if (o.unnamedTargets()) {
            offer.add(OfferCause.UNNAMED);
        }
        if (anyDropped) {
            offer.add(OfferCause.DROPPED);
        }
        if (COMPARISON_WORD.matcher(words).find()) {
            offer.add(OfferCause.COMPARISON);
        }

        // The amounts of money the words name, read by code (build order step 64). Never inside another value: what
        // the request is about (as the door's kind writes it, or as quoted), how many, or who it goes to.
        List<int[]> otherValues = new ArrayList<>(valuePlaces);
        targets.values().forEach(t -> otherValues.add(new int[]{t.start(), t.end()}));
        if (quantity != null) {
            otherValues.add(new int[]{quantity.start(), quantity.end()});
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

        TaskSpec spec = LegacyFormMapper.map(new LegacyFormMapper.Reading(mode, List.copyOf(targets.values()), side,
                quantity, sendAsked, recipient, offer, amounts.amounts()), actions, info, negation, keys)
                .withUnmatched(unmatched);
        return new Validated(spec, null, List.copyOf(drops));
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
    private static boolean named(String words, CaptureOutput.Target t, DoorKinds k, ValueKind kind, List<int[]> taken,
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
        Resolved found = resolve(quoted, k, kind);
        if (found == null) {
            // A quote that says more than the value (the model quoted "ABC and 20"): the model's value as the kind
            // writes it, or one of its approved names, written inside the quote.
            int[] inner = inside(words, span, raw, k, kind);
            if (inner != null) {
                span = inner;
                quoted = words.substring(span[0], span[1]);
                found = resolve(quoted, k, kind);
            }
        }
        if (found == null) {
            String why = namesNothing(raw, quoted);
            if (why == null && COMPARISON_WORD.matcher(quoted).find()) {
                // Words that refer to values the person didn't name ("its biggest competitor") are no name.
                why = "target: its words refer to values the request doesn't name";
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
        quotes.computeIfAbsent(key, x -> new java.util.LinkedHashSet<>()).add(t.quote());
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
            String regex = "(?<![\\p{L}\\p{N}])" + Pattern.quote(way).replace(" ", "\\E\\s+\\Q")
                    + "(?![\\p{L}\\p{N}])";
            Matcher m = Pattern.compile(regex, Pattern.CASE_INSENSITIVE | Pattern.UNICODE_CASE).matcher(quoted);
            while (m.find()) {
                int[] at = {span[0] + m.start(), span[0] + m.end()};
                if (resolve(words.substring(at[0], at[1]), k, kind) != null) {
                    return at;
                }
            }
        }
        return null;
    }

    // ── Slots ────────────────────────────────────────────────────────────────────────────────────────

    private static TaskSlot way(String words, CaptureOutput.Pick s, List<String> drops) {
        int[] span = find(words, s.quote());
        if (span == null) {
            drops.add("side: quote not in the words");
            return null;
        }
        boolean buy = false;
        boolean sell = false;
        Matcher m = WORD.matcher(words.substring(span[0], span[1]).toLowerCase(Locale.ROOT));
        while (m.find()) {
            buy |= BUY_CUES.contains(m.group());
            sell |= SELL_CUES.contains(m.group());
        }
        if (buy == sell) {
            drops.add("side: no clear buy or sell word");
            return null;
        }
        String cue = buy ? "BUY" : "SELL";
        if (!cue.equals(s.value())) {
            drops.add("side: doesn't match the word quoted");
            return null;
        }
        return new TaskSlot(cue, span[0], span[1]);
    }

    private static TaskSlot quantity(String words, String quote, List<String> drops, DoorKinds kinds,
                                     List<int[]> valuePlaces, List<int[]> amountPlaces, List<int[]> conditionPlaces) {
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
        // The words around it, with each money amount and its own limit word blanked (build order step 64).
        String around = blanked(words, amountPlaces);
        String before = around.substring(Math.max(0, span[0] - LIMIT_WINDOW), span[0]);
        String after = around.substring(span[1], Math.min(around.length(), span[1] + LIMIT_WINDOW));
        if (LIMIT_BEFORE.matcher(before).find() || LIMIT_AFTER.matcher(after).find()) {
            drops.add("quantity: a limit, not an amount");
            return null;
        }
        if (MONEY_BEFORE.matcher(before).find() || MONEY_AFTER.matcher(after).find()) {
            drops.add(MONEY_NOT_QUANTITY);
            return null;
        }
        BigDecimal n = new BigDecimal(text.replace(",", ""));
        // In range when it is a value of the door's quantity kind (build order step 61), and more than nothing.
        Optional<ValueKind.Read> read = n.signum() <= 0 ? Optional.empty()
                : kinds.read(DoorKinds.QUANTITY, n.stripTrailingZeros().toPlainString());
        if (read.isEmpty()) {
            drops.add("quantity: out of range");
            return null;
        }
        return new TaskSlot(read.get().shown(), span[0], span[1]);
    }

    /**
     * The clause scanner's reading of the words before the order's slots are checked (build order step 68): which
     * actions the words name and where they set conditions. Each value is placed where the model first quoted it, so a
     * word inside a value is never read as an action or a condition.
     */
    private ClauseScanner.Result earlyRead(String words, List<CaptureOutput.Target> targets, ValueKind kind,
                                           ZoneId zone, List<ClauseScanner.ActionWord> cues) {
        List<ClauseScanner.Value> values = new ArrayList<>();
        if (kind != null) {
            for (CaptureOutput.Target t : targets) {
                Optional<ValueKind.Read> read = kind.readAsWritten(t.value().trim(), zone);
                int[] span = find(words, t.quote());
                if (read.isPresent() && span != null
                        && namesNothing(t.value().trim(), words.substring(span[0], span[1])) == null) {
                    values.add(new ClauseScanner.Value(read.get().key(), new TaskTarget(read.get().shown(), span[0],
                            span[1], TaskTarget.Provenance.MAPPED), t.quote()));
                }
            }
        }
        return scanner.scan(words, values, cues, kind, zone);
    }

    /**
     * Why a value the model tied to words that don't write it names nothing, or null when it may name one: a stand-in
     * the model wrote for a value it couldn't tell, or words that refer to values the person didn't name ("its two
     * closest peers", "the competition"), so the model's own pick of such a value never counts as named by the person.
     * A value the person wrote as such is never dropped here. Found in build order step 70's live check.
     */
    static String namesNothing(String raw, String quoted) {
        if (raw == null || quoted == null || quoted.equals(raw)) {
            return null;
        }
        if (STAND_INS.contains(raw.toUpperCase(Locale.ROOT))) {
            return "target: a stand-in for a value the model couldn't tell";
        }
        if (COMPARISON_WORD.matcher(quoted).find()) {
            return "target: its words refer to values the request doesn't name";
        }
        return null;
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
        drops.add("recipient: not a word for the person or a value of its kind");
        return null;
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

    /** How many standalone numbers the words contain outside the given places (values that have digits). */
    private static int countNumbers(String words, List<int[]> outside) {
        int n = 0;
        Matcher m = NUMBER_TOKEN.matcher(words);
        while (m.find()) {
            if (!overlaps(m.start(), m.end(), outside)) {
                n++;
            }
        }
        return n;
    }

    /** True when the words contain one of these cue words, as a whole word, in any case. */
    private static boolean hasCue(String words, Set<String> cues) {
        Matcher m = WORD.matcher(words.toLowerCase(Locale.ROOT));
        while (m.find()) {
            if (cues.contains(m.group())) {
                return true;
            }
        }
        return false;
    }

    /** Null when the answer fits the output form; otherwise a short reason (no words from the message). */
    private String shapeProblem(CaptureOutput o, int most) {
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
                || !("BUY".equals(way.value()) || "SELL".equals(way.value())))) {
            return "side is malformed";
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
