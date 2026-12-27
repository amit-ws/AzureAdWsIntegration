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
 * Writes the reader's checked reading of a request as the request record's parts (build order step 64), until the
 * engine plan's M12 reads each part itself. Every door's form is read into the same reading, so one mapper serves every
 * door (named for the hand-written form it first served until build order step 79 removed that form). Today's reader
 * gives one list of named values for the whole request, so every part it writes carries all of them: a read or a
 * change (with which way it goes and how many), and a send (with who it goes to) when one was asked. Nothing it can't
 * tell is guessed: a part is asked outright. Why the request may reach values it doesn't name is kept as a signal
 * ({@link OfferCause}), never as a permission to change or send.
 *
 * <p>Since build order step 67 it also writes what the negation part of the clause scanner found ({@link
 * ClauseScanner}), and only ever narrows the request with it: a value left out leaves every part and is kept as
 * excluded; a value named only where an action is ruled out leaves the parts asked to be done, and stays readable
 * unless a read of it is ruled out; a change or a send whose every word in the message is ruled out is no longer asked;
 * and each action ruled out becomes a part asked not to be done. The reasons the request may reach values it doesn't
 * name stay as read: a value taken out never opens a request.
 *
 * <p>Since build order step 68 it also writes how each change and send was asked, again only ever narrowing: a change
 * or a send only asked about ("did we rebook BA117?") is kept as a part asked about, never asked, and its values stay
 * readable; one asked only on a condition ("rebook BA117 if it's late") stays asked, with the conditions as the person
 * wrote them; and beside a part asked outright, each action asked about or on a condition is kept as a part of its own,
 * so a step doing it asks the person first. A condition never adds a part the reader didn't ask: a change the reader
 * read as a read stays one.
 *
 * <p>Since build order step 84 a change is written as one part for each value the words set and the targets it goes
 * with ("move AI 202 to B12 and AI 305 to C4": two parts), and a send as one part for each group it tells and the
 * targets it is for ({@link ValuePairs}), so a step must fit one part. The targets tied to no value keep a part of
 * their own with none. Every part keeps the direction, the quantity (or the most it may be) and the recipient read for
 * the whole request.
 */
public final class ReadingMapper {

    /** The part of a request a door's form reads for a read, a change and a send (a config pack's form "part"). */
    public static final String READ = "read";
    public static final String CHANGE = "change";
    public static final String SEND = "send";
    /** The part of a request an excluded value is for: what a request is about. */
    public static final String TARGET = "target";
    /** The most parts a request record keeps (the store's limit). */
    static final int MOST_PARTS = 20;
    /** The most parts kept for actions asked about or on a condition when they don't fit: one per effect and mood. */
    static final int MOOD_ROOM = 4;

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
     * @param newValues build order step 84: each value the words set for a change, with the targets it goes with
     * @param audiences build order step 84: each group the words tell for a send, with the targets it is for
     * @param scope     build order step 86: the words the person typed that ask for data about no one value, as
     *                  written, which the request's read part keeps; null when they typed none
     * @param most      the most a change may be for, when the words set a limit and no exact number ("up to 10"), or
     *                  null
     */
    public record Reading(TaskMode mode, List<TaskTarget> targets, TaskSlot direction, TaskSlot quantity,
                          boolean sendAsked, TaskSlot recipient, Set<OfferCause> offer, List<Money> ceilings,
                          List<ValuePairs.Pair> newValues, List<ValuePairs.Pair> audiences, TaskSlot scope,
                          TaskSlot most) {

        public Reading {
            newValues = newValues == null ? List.of() : newValues.stream().filter(Objects::nonNull).toList();
            audiences = audiences == null ? List.of() : audiences.stream().filter(Objects::nonNull).toList();
        }

        /** A reading whose words set no limit on how many. */
        public Reading(TaskMode mode, List<TaskTarget> targets, TaskSlot direction, TaskSlot quantity,
                       boolean sendAsked, TaskSlot recipient, Set<OfferCause> offer, List<Money> ceilings,
                       List<ValuePairs.Pair> newValues, List<ValuePairs.Pair> audiences, TaskSlot scope) {
            this(mode, targets, direction, quantity, sendAsked, recipient, offer, ceilings, newValues, audiences,
                    scope, null);
        }

        /** A reading whose words ask for no data about no one value. */
        public Reading(TaskMode mode, List<TaskTarget> targets, TaskSlot direction, TaskSlot quantity,
                       boolean sendAsked, TaskSlot recipient, Set<OfferCause> offer, List<Money> ceilings,
                       List<ValuePairs.Pair> newValues, List<ValuePairs.Pair> audiences) {
            this(mode, targets, direction, quantity, sendAsked, recipient, offer, ceilings, newValues, audiences, null);
        }

        /** A reading that ties no value to its targets: one part for each effect. */
        public Reading(TaskMode mode, List<TaskTarget> targets, TaskSlot direction, TaskSlot quantity,
                       boolean sendAsked, TaskSlot recipient, Set<OfferCause> offer, List<Money> ceilings) {
            this(mode, targets, direction, quantity, sendAsked, recipient, offer, ceilings, List.of(), List.of());
        }
    }

    private ReadingMapper() {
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
            if (key != null && neg.questionOnly().contains(key)) {
                // Named only where the person asked about something ("did we rebook BA117?", build order step 68):
                // read, never changed or sent for that.
                readable.add(t);
                continue;
            }
            asked.add(t);
        }
        // A change or a send whose every word in the message is ruled out was never asked ("don't cancel yet").
        boolean change = r.mode() == TaskMode.WRITE && !neg.onlyNegatedEffects().contains(Clause.Effect.CHANGE);
        boolean send = r.sendAsked() && !neg.onlyNegatedEffects().contains(Clause.Effect.SEND);
        // How each was asked (build order step 68): a change only asked about isn't asked, so the request reads.
        Clause.Mood changeMood = change ? neg.moodOf(Clause.Effect.CHANGE) : Clause.Mood.PLAIN;
        Clause.Mood sendMood = send ? neg.moodOf(Clause.Effect.SEND) : Clause.Mood.PLAIN;
        boolean changeAsked = change && changeMood != Clause.Mood.QUESTION;
        boolean sendAsked = send && sendMood != Clause.Mood.QUESTION;
        List<TaskTarget> every = new ArrayList<>(asked);
        every.addAll(readable);
        List<Clause> clauses = new ArrayList<>();
        if (changeAsked) {
            List<TaskSlot> on = changeMood == Clause.Mood.CONDITION ? kept(neg.conditionsOf(Clause.Effect.CHANGE))
                    : List.of();
            // Build order step 84: one part for each value the words set and the targets it goes with.
            for (Tied t : tied(r.newValues(), asked)) {
                List<Clause.NewValue> values = new ArrayList<>();
                for (TaskTarget target : t.targets()) {
                    values.add(new Clause.NewValue(target.value(), t.value().value(), t.value().start(),
                            t.value().end()));
                }
                clauses.add(new Clause(a.get(CHANGE), Clause.Effect.CHANGE, Clause.Polarity.DO, changeMood,
                        t.targets(), r.direction(), null, r.quantity(), null, List.copyOf(values), List.of(), null,
                        null, on, r.most()));
            }
            List<TaskTarget> alone = untied(r.newValues(), asked);
            if (!alone.isEmpty() || clauses.isEmpty()) {
                clauses.add(new Clause(a.get(CHANGE), Clause.Effect.CHANGE, Clause.Polarity.DO, changeMood,
                        alone, r.direction(), null, r.quantity(), null, List.of(), List.of(), null, null, on,
                        r.most()));
            }
            // Build order step 86: a change whose words also ask for data about no one value ("close this ticket
            // once all open tickets are checked") reads that data too.
            if (!readable.isEmpty() || r.scope() != null) {
                clauses.add(read(a, readable, r.scope()));
            }
        } else {
            clauses.add(read(a, every, r.scope()));
        }
        if (sendAsked) {
            List<TaskSlot> on = sendMood == Clause.Mood.CONDITION ? kept(neg.conditionsOf(Clause.Effect.SEND))
                    : List.of();
            List<TaskSlot> to = r.recipient() == null ? List.of() : List.of(r.recipient());
            // Build order step 84: one part for each group the words tell and the targets it is for.
            boolean anyTold = false;
            for (Tied t : tied(r.audiences(), asked)) {
                clauses.add(new Clause(a.get(SEND), Clause.Effect.SEND, Clause.Polarity.DO, sendMood, t.targets(),
                        null, null, null, null, List.of(), to, t.value(), null, on));
                anyTold = true;
            }
            List<TaskTarget> alone = untied(r.audiences(), asked);
            if (!alone.isEmpty() || !anyTold) {
                clauses.add(new Clause(a.get(SEND), Clause.Effect.SEND, Clause.Polarity.DO, sendMood, alone,
                        null, null, null, null, List.of(), to, null, null, on));
            }
        }
        List<Clause> moods = new ArrayList<>();
        moods.addAll(moodParts(neg, a, Clause.Effect.CHANGE, change, changeMood));
        moods.addAll(moodParts(neg, a, Clause.Effect.SEND, send, sendMood));
        if (change && !changeAsked && moods.stream().noneMatch(c -> c.effect() == Clause.Effect.CHANGE)) {
            // "did we rebook BA117?" with no action word read: the reader's change, kept as asked about, never asked.
            moods.add(0, new Clause(a.get(CHANGE), Clause.Effect.CHANGE, Clause.Polarity.DO, Clause.Mood.QUESTION,
                    every, r.direction(), null, r.quantity(), null, List.of(), List.of(), null, null, List.of(),
                    r.most()));
        }
        if (send && !sendAsked && moods.stream().noneMatch(c -> c.effect() == Clause.Effect.SEND)) {
            moods.add(new Clause(a.get(SEND), Clause.Effect.SEND, Clause.Polarity.DO, Clause.Mood.QUESTION, every,
                    null, null, null, null, List.of(), r.recipient() == null ? List.of() : List.of(r.recipient()),
                    null, null));
        }
        List<Clause> not = notToDo(neg.negated(), MOST_PARTS - clauses.size() - Math.min(MOOD_ROOM, moods.size()));
        clauses.addAll(fit(moods, MOST_PARTS - clauses.size() - not.size()));
        clauses.addAll(not);
        List<ExcludedValue> left = new ArrayList<>();
        for (ClauseScanner.Excluded x : neg.excluded()) {
            left.add(new ExcludedValue(TARGET, x.value(), x.start(), x.end()));
        }
        return new TaskSpec(List.copyOf(clauses), List.copyOf(left),
                r.ceilings() == null ? List.of() : r.ceilings().stream().filter(Objects::nonNull).toList(),
                causes(r.offer()), capture);
    }

    /** One tie of a value to the asked targets it goes with. */
    private record Tied(List<TaskTarget> targets, TaskSlot value) {
    }

    /**
     * The ties to targets asked to be done (build order step 84), in the order the person wrote them: a tie keeps only
     * its targets that are asked, and one left with none is dropped.
     */
    private static List<Tied> tied(List<ValuePairs.Pair> pairs, List<TaskTarget> asked) {
        List<Tied> out = new ArrayList<>();
        for (ValuePairs.Pair p : pairs) {
            List<TaskTarget> mine = p.targets().stream().filter(asked::contains).toList();
            if (!mine.isEmpty() && p.value() != null) {
                out.add(new Tied(mine, p.value()));
            }
        }
        return out;
    }

    /** The asked targets no tie takes, which keep a part with no value (build order step 84). */
    private static List<TaskTarget> untied(List<ValuePairs.Pair> pairs, List<TaskTarget> asked) {
        Set<TaskTarget> taken = new java.util.HashSet<>();
        for (Tied t : tied(pairs, asked)) {
            taken.addAll(t.targets());
        }
        return asked.stream().filter(t -> !taken.contains(t)).toList();
    }

    /** The request's read part, with what a read about no one value may cover (build order step 86), or null. */
    private static Clause read(Map<String, String> a, List<TaskTarget> targets, TaskSlot scope) {
        return new Clause(a.get(READ), Clause.Effect.READ, Clause.Polarity.DO, Clause.Mood.PLAIN, List.copyOf(targets),
                null, null, null, null, List.of(), List.of(), null, scope);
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

    /**
     * The parts kept for one effect's actions asked about or asked on a condition (build order step 68), beside its
     * own part: each action's, when the reader asked the effect outright; the ones asked about, when it asked it on a
     * condition (its own part carries the conditions), when it is only asked about, or when the reader didn't ask it at
     * all (only a question, never a condition, is kept for an effect the reader didn't ask: a condition would ask it).
     */
    static List<Clause> moodParts(ClauseScanner.Result neg, Map<String, String> a, Clause.Effect effect,
                                  boolean asked, Clause.Mood mood) {
        boolean conditions = asked && mood == Clause.Mood.PLAIN;
        String action = a.get(effect == Clause.Effect.CHANGE ? CHANGE : SEND);
        List<Clause> out = new ArrayList<>();
        for (ClauseScanner.MoodAction m : neg.moodActions()) {
            if (m == null || m.effect() != effect
                    || !(m.mood() == Clause.Mood.QUESTION || conditions && m.mood() == Clause.Mood.CONDITION)) {
                continue;
            }
            boolean onCondition = m.mood() == Clause.Mood.CONDITION;
            out.add(new Clause(action, effect, Clause.Polarity.DO, m.mood(), m.targets(),
                    effect == Clause.Effect.CHANGE ? m.direction() : null, null, null, null, List.of(), List.of(),
                    null, null, onCondition ? kept(m.conditions()) : List.of()));
        }
        return out;
    }

    /**
     * The parts asked about or on a condition, as many as there is room for; when there isn't, one per effect and mood,
     * for any value and any way, with the conditions of all of them a part keeps: wider, never narrower.
     */
    static List<Clause> fit(List<Clause> moods, int room) {
        if (moods.size() <= room) {
            return List.copyOf(moods);
        }
        Map<String, Clause> merged = new LinkedHashMap<>();
        for (Clause c : moods) {
            String key = c.effect() + "\u0000" + c.mood();
            Clause was = merged.get(key);
            List<TaskSlot> on = new ArrayList<>(was == null ? List.of() : was.conditions());
            for (TaskSlot t : c.conditions()) {
                if (on.stream().noneMatch(x -> x.start() == t.start() && x.end() == t.end())) {
                    on.add(t);
                }
            }
            merged.put(key, new Clause(c.action(), c.effect(), Clause.Polarity.DO, c.mood(), List.of(), null, null,
                    null, null, List.of(), List.of(), null, null, kept(on)));
        }
        return List.copyOf(merged.values());
    }

    /** The conditions a part keeps: the first few, as the store's limit allows. */
    static List<TaskSlot> kept(List<TaskSlot> conditions) {
        if (conditions == null || conditions.isEmpty()) {
            return List.of();
        }
        return List.copyOf(conditions.subList(0, Math.min(conditions.size(), Clause.MOST_CONDITIONS)));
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
