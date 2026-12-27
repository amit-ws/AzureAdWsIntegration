package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueKind;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.Money;
import com.ws.wsAgenticSecurityGateway.intent.model.PlanState;
import com.ws.wsAgenticSecurityGateway.intent.model.RequestPlan;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;
import com.ws.wsAgenticSecurityGateway.intent.money.MoneyTotals;

import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * The captured task in safe, plain pieces for screens (intent-authZ MVP, piece 13): the person's own chat and the
 * dashboard's task card. Never the person's words, offsets into them, capture internals (model, fallback cause), the
 * owner's email or a recipient's address. Values are listed only when they are values of the kind the door reads them
 * as (build order step 61), in the kind's own form; others are only counted. A change's direction is shown only as a
 * code (as a config pack names its directions), a quantity, or the most it may be, only when it is a value of the
 * door's quantity kind.
 *
 * <p>Format 2 (build order step 54) names its pieces in the engine's own words: the request's kind ("read" or
 * "change"), the values it names and a change's direction. People read a request as one line the gateway words from
 * the door's wording ({@link RequestLines}); a summary kept before step 54 (format 1) has no line from the gateway, and
 * the screens word it as they did before.
 *
 * <p>Since build order step 64 it also lists each part of the request ({@link #PARTS}) with the same safe pieces: its
 * action and effect, whether it was asked to be done and how, the values it names, a change's direction and quantity,
 * an amount, and who a send goes to (you, someone named, or no one named); new values, dates, groups and scopes only as
 * flags, never their text. The amounts the request names ({@link #CEILINGS}) and why it may offer to add values
 * ({@link #OFFER}) are listed as codes.
 *
 * <p>Since build order step 66 each part, and the request's amounts, also say what the gateway does with each piece
 * ({@link #CHECKS}), so the person sees what is enforced today and what is only kept: {@value #CHECKED} (every step is
 * checked against it) or {@value #RECORDED} (kept with the request, not checked yet). A summary recorded before the
 * checks of build order step 101 were named here may also say "handovers" for an amount: checked when work is handed to
 * another assistant.
 *
 * <p>Since build order step 67 a part may be asked not to be done ({@link #ASKED} false), and the values a request
 * leaves out are listed ({@link #EXCLUDED}: the values of the door's kind by name, the rest only counted; null when it
 * leaves none out), checked on every step. A request that leaves out a value the kind can't read isn't open: any value
 * it doesn't name might be that one.
 *
 * <p>Since build order step 68 a change or a send may be only asked about ({@link #MOOD} "question") or asked for only
 * on a condition ("condition"), checked on every step: a step doing it asks the person first. The condition's words are
 * never in a summary: only the person's own card shows them.
 */
final class TaskSummary {

    /**
     * At most this many values are listed by name in a summary, the rest only counted. One number for every summary
     * (the person's own view and the recorded one), so each screen words the same request the same way.
     */
    static final int LISTED_MOST = 10;

    // The summary's pieces (format 2), as every reader of a summary reads them.
    static final String KIND = "kind";
    static final String READ = "read";
    static final String CHANGE = "change";
    static final String NAMED = "named";
    static final String MORE_NAMED = "moreNamed";
    static final String OPEN = "open";
    static final String OPEN_LIMIT = "openLimit";
    static final String FALLBACK = "fallback";
    static final String DIRECTION = "direction";
    static final String QUANTITY = "quantity";
    /** The most a change may be for ("up to 10"), on a summary only when the request sets such a limit. */
    static final String QUANTITY_MOST = "quantityMost";
    static final String SEND = "send";
    static final String TO = "to";
    // Build order step 64: each part of the request, the amounts it names and why it may offer to add values.
    static final String PARTS = "parts";
    static final String CEILINGS = "ceilings";
    static final String OFFER = "offer";
    static final String ACTION = "action";
    static final String EFFECT = "effect";
    static final String ASKED = "asked";
    static final String MOOD = "mood";
    static final String AMOUNT = "amount";
    static final String MORE_TO = "moreTo";
    static final String NEW_VALUES = "newValues";
    static final String DATED = "dated";
    static final String TO_GROUP = "toGroup";
    static final String SCOPED = "scoped";
    static final String CURRENCY = "currency";
    static final String VALUE = "value";
    static final String OP = "op";
    // Build order step 66: what the gateway does with each piece of a request.
    static final String CHECKS = "checks";
    static final String CHECKED = "checked";
    static final String RECORDED = "recorded";
    // Build order step 67: the values the request leaves out.
    static final String EXCLUDED = "excluded";
    // Build order step 114: the plan the person hasn't confirmed for the request yet, by its name.
    static final String PLAN = "plan";

    /** The most parts a summary lists; the store keeps at most this many. */
    static final int PARTS_MOST = 20;
    /** A config pack's action name, as shown. */
    static final Pattern ACTION_NAME = Pattern.compile("[a-z0-9][a-z0-9-]{0,39}");

    /** A direction as a config pack names one: a code. */
    static final Pattern DIRECTION_CODE = Pattern.compile("[A-Z][A-Z0-9_]{0,19}");


    private TaskSummary() {
    }

    /**
     * @param spec        the verified typed task
     * @param ownerEmail  the task owner's email from the verified task, to recognise "send it to me"; may be null
     * @param iat         when the task was created (epoch seconds)
     * @param exp         when it ends (epoch seconds)
     * @param kinds       the kinds of value of the door the request came through: what may be listed, and how
     * @param listedMost  at most this many values are listed; the rest are counted
     * @param openLimit   how many values an open or fallback task may look up
     */
    static Map<String, Object> of(TaskSpec spec, String ownerEmail, long iat, long exp, DoorKinds kinds,
                                  int listedMost, int openLimit) {
        boolean fallback = spec.capture() != null && spec.capture().method() == CaptureMethod.FALLBACK;
        DoorKinds k = kinds == null ? DoorKinds.NONE : kinds;
        boolean open = IntentFactsService.open(spec, fallback, k);

        Named named = named(spec.targets(), k, listedMost);
        boolean change = spec.mode() == TaskMode.WRITE;
        Map<String, Object> out = new LinkedHashMap<>();
        out.put(KIND, change ? CHANGE : READ);
        out.put(NAMED, named.shown());
        out.put(MORE_NAMED, named.more());
        out.put(OPEN, open);
        out.put(OPEN_LIMIT, open ? openLimit : null);
        out.put(FALLBACK, fallback);
        out.put(DIRECTION, change ? direction(spec.direction()) : null);
        out.put(QUANTITY, change ? quantity(spec.quantity(), k) : null);
        if (change && spec.quantityMost() != null) {
            out.put(QUANTITY_MOST, quantity(spec.quantityMost(), k));
        }
        out.put(SEND, spec.sendAsked() ? Map.of(TO, recipient(spec.recipient(), ownerEmail, k)) : null);
        out.put(PARTS, parts(spec, ownerEmail, k, listedMost));
        out.put(CEILINGS, spec.ceilings() == null ? List.of()
                : spec.ceilings().stream().limit(PARTS_MOST).map(TaskSummary::money).toList());
        out.put(OFFER, spec.offer() == null ? List.of() : spec.offer().stream().map(TaskSummary::code).toList());
        Map<String, Object> checks = new LinkedHashMap<>();
        if (spec.ceilings() != null && !spec.ceilings().isEmpty()) {
            checks.put(CEILINGS, amountCheck(spec));
        }
        Map<String, Object> leftOut = null;
        if (spec.excluded() != null && !spec.excluded().isEmpty()) {
            Named left = excluded(spec, k, listedMost);
            leftOut = new LinkedHashMap<>();
            leftOut.put(NAMED, left.shown());
            leftOut.put(MORE_NAMED, left.more());
            checks.put(EXCLUDED, CHECKED);
        }
        out.put(EXCLUDED, leftOut);
        out.put(CHECKS, checks);
        out.put("createdAt", Instant.ofEpochSecond(iat).toString());
        out.put("expiresAt", Instant.ofEpochSecond(exp).toString());
        return out;
    }

    /**
     * Build order step 114: names, on a request's summary, the plan the person hasn't confirmed for it. Nothing of the
     * request runs until they do, so every screen shows it by that name and not by what was read of the message. A plan
     * made of the message's own parts has no name: what the message asks for stays.
     */
    static void namePlan(Map<String, Object> summary, RequestPlan plan, PlanState state) {
        if (plan != null && plan.title() != null && (state == null || !state.confirmed())) {
            summary.put(PLAN, plan.title());
        }
    }

    /** The values listed by name, and how many more there are. */
    private record Named(List<String> shown, int more) {
    }

    /** Each value once: by its key when it is a value of the kind, else as written; listed only when of the kind. */
    private static Named named(List<TaskTarget> targets, DoorKinds k, int listedMost) {
        Map<String, Optional<ValueKind.Read>> all = new LinkedHashMap<>();
        if (targets != null) {
            for (TaskTarget t : targets) {
                if (t != null && t.value() != null && !t.value().isBlank()) {
                    Optional<ValueKind.Read> read = k.read(DoorKinds.TARGET, t.value());
                    all.putIfAbsent(read.map(r -> "k" + r.key()).orElse("w" + t.value().trim()), read);
                }
            }
        }
        List<String> shown = new ArrayList<>();
        int more = 0;
        for (Optional<ValueKind.Read> read : all.values()) {
            if (shown.size() < listedMost && read.isPresent()) {
                shown.add(read.get().shown());
            } else {
                more++;
            }
        }
        return new Named(shown, more);
    }

    /**
     * The values a request leaves out (build order step 67): by name when the door's kind reads them, else only
     * counted, as they are the person's own words.
     */
    private static Named excluded(TaskSpec spec, DoorKinds k, int listedMost) {
        // Read as written, the way the request reader read them: a name in small letters is never shown as a code.
        Map<String, Optional<ValueKind.Read>> all = new LinkedHashMap<>();
        for (com.ws.wsAgenticSecurityGateway.intent.model.ExcludedValue x : spec.excluded()) {
            if (x != null && x.value() != null && !x.value().isBlank()) {
                Optional<ValueKind.Read> read = k.readAsWritten(DoorKinds.TARGET, x.value());
                all.putIfAbsent(read.map(r -> "k" + r.key()).orElse("w" + x.value().trim()), read);
            }
        }
        List<String> shown = new ArrayList<>();
        int more = 0;
        for (Optional<ValueKind.Read> read : all.values()) {
            if (shown.size() < listedMost && read.isPresent()) {
                shown.add(read.get().shown());
            } else {
                more++;
            }
        }
        return new Named(shown, more);
    }

    /** Each part of the request in safe pieces (build order step 64). */
    private static List<Map<String, Object>> parts(TaskSpec spec, String ownerEmail, DoorKinds k, int listedMost) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (spec.clauses() == null) {
            return out;
        }
        for (Clause c : spec.clauses()) {
            if (c == null || c.effect() == null || out.size() >= PARTS_MOST) {
                continue;
            }
            Named named = named(c.targets(), k, listedMost);
            Map<String, Object> p = new LinkedHashMap<>();
            p.put(ACTION, c.action() != null && ACTION_NAME.matcher(c.action()).matches() ? c.action() : null);
            p.put(EFFECT, code(c.effect()));
            p.put(ASKED, c.polarity() == Clause.Polarity.DO);
            p.put(MOOD, c.mood() == null ? null : code(c.mood()));
            p.put(NAMED, named.shown());
            p.put(MORE_NAMED, named.more());
            if (c.direction() != null) {
                p.put(DIRECTION, direction(c.direction()));
            }
            if (c.quantity() != null) {
                p.put(QUANTITY, quantity(c.quantity(), k));
            }
            if (c.quantityMost() != null) {
                p.put(QUANTITY_MOST, quantity(c.quantityMost(), k));
            }
            if (c.amount() != null) {
                p.put(AMOUNT, money(c.amount()));
            }
            if (c.effect() == Clause.Effect.SEND) {
                List<TaskSlot> to = c.recipients() == null ? List.of() : c.recipients();
                p.put(TO, recipient(to.isEmpty() ? null : to.get(0), ownerEmail, k));
                p.put(MORE_TO, Math.max(0, to.size() - 1));
            }
            if (c.newValues() != null && !c.newValues().isEmpty()) {
                p.put(NEW_VALUES, c.newValues().size());
            }
            if (c.date() != null) {
                p.put(DATED, true);
            }
            if (c.audience() != null) {
                p.put(TO_GROUP, true);
            }
            if (c.scope() != null) {
                p.put(SCOPED, true);
            }
            p.put(CHECKS, checks(p, spec));
            out.add(p);
        }
        return out;
    }

    /**
     * What the gateway does with each piece of one part (build order step 66), for the pieces the part has. Checked on
     * every step: what it does (a change in a request that only reads, or a send it didn't ask for, is refused, and a
     * change or a send asks the person first), the values it names (a step about another one is refused), a change's
     * direction, how many or the most it may be, and the new value it sets (when the tool's review names the input that
     * carries them), who a send goes to and which group it tells (build order step 84). An amount is checked on every
     * step that moves money in a request that changes something, and kept otherwise. A date is kept, not checked yet.
     * What a read covers is checked (build order step 86): a read about no one value runs only in a request whose read
     * part says what it covers.
     */
    private static Map<String, Object> checks(Map<String, Object> part, TaskSpec spec) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put(EFFECT, CHECKED);
        // A change or a send asked to be done that was only asked about, or asked for only on a condition, asks the
        // person first (build order step 68).
        if (Boolean.TRUE.equals(part.get(ASKED)) && (code(Clause.Mood.QUESTION).equals(part.get(MOOD))
                || code(Clause.Mood.CONDITION).equals(part.get(MOOD)))) {
            out.put(MOOD, CHECKED);
        }
        if (!((List<?>) part.getOrDefault(NAMED, List.of())).isEmpty()
                || part.get(MORE_NAMED) instanceof Integer more && more > 0) {
            out.put(NAMED, CHECKED);
        }
        for (String piece : List.of(DIRECTION, QUANTITY, QUANTITY_MOST, TO)) {
            if (part.get(piece) != null) {
                out.put(piece, CHECKED);
            }
        }
        if (part.containsKey(AMOUNT)) {
            out.put(AMOUNT, amountCheck(spec));
        }
        for (String piece : List.of(NEW_VALUES, DATED, TO_GROUP)) {
            if (part.containsKey(piece)) {
                out.put(piece, DATED.equals(piece) ? RECORDED : CHECKED);
            }
        }
        if (part.containsKey(SCOPED)) {
            out.put(SCOPED, code(Clause.Effect.READ).equals(part.get(EFFECT)) ? CHECKED : RECORDED);
        }
        return out;
    }

    /**
     * What the gateway does with the amounts a request names (build order step 66): in a request that changes
     * something, every step that moves money counts against them (build order step 101), and an amount handed to
     * another assistant that none of them allows is refused; in one that only reads, nothing it asks for can move
     * money, so they are kept, as is an amount with no number of its own ("in full").
     */
    private static String amountCheck(TaskSpec spec) {
        return spec.mode() == TaskMode.WRITE && !MoneyTotals.limits(spec.ceilings()).isEmpty() ? CHECKED : RECORDED;
    }

    /** An amount as codes: its currency, its value in the currency's own form and how it was asked; never the words. */
    private static Map<String, Object> money(Money m) {
        Map<String, Object> out = new LinkedHashMap<>();
        if (m == null || m.op() == null) {
            return out;
        }
        out.put(OP, code(m.op()));
        if (m.op() != Money.Op.FULL && m.problem() == null) {
            String shown = m.shown();
            out.put(CURRENCY, m.currency());
            out.put(VALUE, shown.substring(shown.indexOf(' ') + 1));
        }
        return out;
    }

    /** An engine code as screens read it: lower case, words joined by dashes ("NOTHING_NAMED": "nothing-named"). */
    private static String code(Enum<?> e) {
        return e.name().toLowerCase(Locale.ROOT).replace('_', '-');
    }

    private static String direction(TaskSlot slot) {
        String v = slot != null && slot.value() != null ? slot.value().trim().toUpperCase(Locale.ROOT) : null;
        return v != null && DIRECTION_CODE.matcher(v).matches() ? v : null;
    }
    /** A quantity in its kind's own form, when it is a value of the door's quantity kind; else not shown. */
    private static String quantity(TaskSlot slot, DoorKinds kinds) {
        String v = slot != null && slot.value() != null ? slot.value().trim() : null;
        return v == null ? null : kinds.read(DoorKinds.QUANTITY, v).map(ValueKind.Read::shown).orElse(null);
    }

    /** "you" (the person themselves), "named" (any other address, never shown) or "unnamed". */
    private static String recipient(TaskSlot slot, String ownerEmail, DoorKinds kinds) {
        String v = slot != null && slot.value() != null ? slot.value().trim() : "";
        if (v.isEmpty()) {
            return "unnamed";
        }
        return isOwner(v, ownerEmail, kinds) ? "you" : "named";
    }

    /**
     * Whether a recipient is the person who asked: one of the words the door's recipient kind has for the person
     * ("me"), or their own address, compared as the kind compares it (build order step 61). One rule for every screen,
     * so the request box and an approval card say "you" for the same recipients.
     */
    static boolean isOwner(String recipient, String ownerEmail, DoorKinds kinds) {
        String v = recipient != null ? recipient.trim() : "";
        DoorKinds k = kinds == null ? DoorKinds.NONE : kinds;
        return !v.isEmpty() && (k.isSelf(DoorKinds.RECIPIENT, v)
                || (ownerEmail != null && !ownerEmail.isBlank() && k.same(DoorKinds.RECIPIENT, v, ownerEmail)));
    }
}
