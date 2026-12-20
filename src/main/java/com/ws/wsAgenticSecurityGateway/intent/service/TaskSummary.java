package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueKind;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.Money;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;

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
 * code (as a config pack names its directions), a quantity only when it is a value of the door's quantity kind.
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
        boolean open = spec.mayOffer() || fallback;
        DoorKinds k = kinds == null ? DoorKinds.NONE : kinds;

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
        out.put(SEND, spec.sendAsked() ? Map.of(TO, recipient(spec.recipient(), ownerEmail, k)) : null);
        out.put(PARTS, parts(spec, ownerEmail, k, listedMost));
        out.put(CEILINGS, spec.ceilings() == null ? List.of()
                : spec.ceilings().stream().limit(PARTS_MOST).map(TaskSummary::money).toList());
        out.put(OFFER, spec.offer() == null ? List.of() : spec.offer().stream().map(TaskSummary::code).toList());
        out.put("createdAt", Instant.ofEpochSecond(iat).toString());
        out.put("expiresAt", Instant.ofEpochSecond(exp).toString());
        return out;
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
            out.add(p);
        }
        return out;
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
