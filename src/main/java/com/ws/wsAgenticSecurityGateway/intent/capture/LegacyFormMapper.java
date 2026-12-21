package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.ExcludedValue;
import com.ws.wsAgenticSecurityGateway.intent.model.Money;
import com.ws.wsAgenticSecurityGateway.intent.model.OfferCause;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;

import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * Writes today's reading of a request as the request record's parts (build order step 64), until the engine plan's M12
 * reads each part itself. Today's reader gives one list of named values for the whole request, so every part it writes
 * carries all of them: a read or a change (with which way it goes and how many), and a send (with who it goes to) when
 * one was asked. Nothing it can't tell is guessed: a part is asked outright. Why the request may reach values it
 * doesn't name is kept as a signal ({@link OfferCause}), never as a permission to change or send.
 *
 * <p>Since build order step 67 it also writes what the negation part of the clause scanner found ({@link
 * ClauseScanner}), and only ever narrows the request with it: a value left out leaves every part and is kept as
 * excluded; a value named only where an action is ruled out leaves the parts asked to be done, and stays readable
 * unless a read of it is ruled out; a change or a send whose every word in the message is ruled out is no longer asked;
 * and each action ruled out becomes a part asked not to be done. The reasons the request may reach values it doesn't
 * name stay as read: a value taken out never opens a request.
 */
public final class LegacyFormMapper {

    /** The part of a request a door's form reads for a read, a change and a send (a config pack's form "part"). */
    public static final String READ = "read";
    public static final String CHANGE = "change";
    public static final String SEND = "send";
    /** The part of a request an excluded value is for: what a request is about. */
    public static final String TARGET = "target";
    /** The most parts a request record keeps (the store's limit). */
    static final int MOST_PARTS = 20;

    /**
     * Today's reading of a request, as the reader's checks keep it.
     *
     * @param mode      read only, or a change
     * @param targets   what the person named
     * @param direction which way the change goes, or null
     * @param quantity  how many, for a change, or null
     * @param sendAsked whether a send was asked
     * @param recipient who the send goes to, or null
     * @param offer     why the request may reach values it doesn't name
     * @param ceilings  the amounts of money the words name
     */
    public record Reading(TaskMode mode, List<TaskTarget> targets, TaskSlot direction, TaskSlot quantity,
                          boolean sendAsked, TaskSlot recipient, Set<OfferCause> offer, List<Money> ceilings) {
    }

    private LegacyFormMapper() {
    }

    /**
     * The request record for today's reading.
     *
     * @param r       what was read
     * @param actions the config pack action of the door's form in force for each part ("read", "change", "send"); a
     *                part with none gets no action
     * @param capture how it was written
     */
    public static TaskSpec map(Reading r, Map<String, String> actions, CaptureInfo capture) {
        return map(r, actions, capture, ClauseScanner.Result.NONE, Map.of());
    }

    /**
     * The request record for today's reading, narrowed by what the negation part of the clause scanner found (build
     * order step 67).
     *
     * @param r        what was read
     * @param actions  the config pack action of the door's form in force for each part
     * @param capture  how it was written
     * @param negation what the person asked not to be done and the values they left out
     * @param keys     the key of each of the reading's targets in the door's kind, as the scanner names them
     */
    public static TaskSpec map(Reading r, Map<String, String> actions, CaptureInfo capture,
                               ClauseScanner.Result negation, Map<TaskTarget, String> keys) {
        Map<String, String> a = actions == null ? Map.of() : actions;
        ClauseScanner.Result neg = negation == null ? ClauseScanner.Result.NONE : negation;
        Map<TaskTarget, String> keyOf = keys == null ? Map.of() : keys;
        // A missing value means nothing, so it is left out rather than failing the whole request.
        List<TaskTarget> targets = r.targets() == null ? List.of()
                : r.targets().stream().filter(Objects::nonNull).toList();
        Set<String> excluded = neg.excludedKeys();
        List<TaskTarget> asked = new ArrayList<>();
        List<TaskTarget> readable = new ArrayList<>();
        for (TaskTarget t : targets) {
            String key = keyOf.get(t);
            if (key != null && excluded.contains(key)) {
                continue; // left out: in no part, ever
            }
            if (key != null && neg.negatedOnly().contains(key)) {
                // Named only where an action is ruled out ("don't cancel BA117 yet"): not asked to be changed or sent,
                // still looked up as before, unless a read of it is ruled out too.
                if (!neg.readNegated().contains(key)) {
                    readable.add(t);
                }
                continue;
            }
            asked.add(t);
        }
        // A change or a send whose every word in the message is ruled out was never asked ("don't cancel yet").
        boolean change = r.mode() == TaskMode.WRITE && !neg.onlyNegatedEffects().contains(Clause.Effect.CHANGE);
        boolean send = r.sendAsked() && !neg.onlyNegatedEffects().contains(Clause.Effect.SEND);
        List<Clause> clauses = new ArrayList<>();
        if (change) {
            clauses.add(new Clause(a.get(CHANGE), Clause.Effect.CHANGE, Clause.Polarity.DO, Clause.Mood.PLAIN,
                    asked, r.direction(), null, r.quantity(), null, List.of(), List.of(), null, null));
            if (!readable.isEmpty()) {
                clauses.add(read(a, readable));
            }
        } else {
            List<TaskTarget> read = new ArrayList<>(asked);
            read.addAll(readable);
            clauses.add(read(a, read));
        }
        if (send) {
            clauses.add(new Clause(a.get(SEND), Clause.Effect.SEND, Clause.Polarity.DO, Clause.Mood.PLAIN, asked,
                    null, null, null, null, List.of(),
                    r.recipient() == null ? List.of() : List.of(r.recipient()), null, null));
        }
        clauses.addAll(notToDo(neg.negated(), MOST_PARTS - clauses.size()));
        List<ExcludedValue> left = new ArrayList<>();
        for (ClauseScanner.Excluded x : neg.excluded()) {
            left.add(new ExcludedValue(TARGET, x.value(), x.start(), x.end()));
        }
        return new TaskSpec(List.copyOf(clauses), List.copyOf(left),
                r.ceilings() == null ? List.of() : r.ceilings().stream().filter(Objects::nonNull).toList(),
                causes(r.offer()), capture);
    }

    private static Clause read(Map<String, String> a, List<TaskTarget> targets) {
        return new Clause(a.get(READ), Clause.Effect.READ, Clause.Polarity.DO, Clause.Mood.PLAIN, List.copyOf(targets),
                null, null, null, null, List.of(), List.of(), null, null);
    }

    /**
     * The parts asked not to be done, each once. When there are more than the record has room for, each effect's are
     * written as one part ruling out that effect for every value and every way: wider, never narrower, than what the
     * person said.
     */
    static List<Clause> notToDo(List<ClauseScanner.NegatedAction> negated, int room) {
        Map<String, Clause> each = new LinkedHashMap<>();
        for (ClauseScanner.NegatedAction n : negated) {
            if (n == null || n.effect() == null) {
                continue;
            }
            Clause c = new Clause(n.action(), n.effect(), Clause.Polarity.DO_NOT, Clause.Mood.PLAIN,
                    n.targets() == null ? List.of() : List.copyOf(n.targets()), n.direction(), null, null, null,
                    List.of(), List.of(), null, null);
            each.putIfAbsent(n.effect() + "\u0000" + (n.direction() == null ? "" : n.direction().value()) + "\u0000"
                    + c.targets().stream().map(TaskTarget::value).sorted().toList(), c);
        }
        if (each.size() <= room) {
            return List.copyOf(each.values());
        }
        Map<Clause.Effect, Clause> byEffect = new LinkedHashMap<>();
        for (Clause c : each.values()) {
            byEffect.putIfAbsent(c.effect(), new Clause(null, c.effect(), Clause.Polarity.DO_NOT, Clause.Mood.PLAIN,
                    List.of(), null, null, null, null, List.of(), List.of(), null, null));
        }
        return List.copyOf(byEffect.values());
    }

    /** The record of a request that couldn't be read: no parts, so only the safe defaults apply. */
    public static TaskSpec notRead(CaptureInfo capture) {
        return new TaskSpec(List.of(), List.of(), List.of(), List.of(OfferCause.NOT_READ), capture);
    }

    /** Each cause once, in one fixed order, so the same reading always gives the same bytes. */
    static List<OfferCause> causes(Set<OfferCause> offer) {
        if (offer == null || offer.isEmpty()) {
            return List.of();
        }
        return List.copyOf(EnumSet.copyOf(offer));
    }
}
