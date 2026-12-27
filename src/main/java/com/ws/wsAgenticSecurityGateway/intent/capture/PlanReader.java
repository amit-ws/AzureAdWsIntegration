package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.ws.wsAgenticSecurityGateway.intent.kind.AmountReader;
import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.ValueKind;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.ExcludedValue;
import com.ws.wsAgenticSecurityGateway.intent.model.Money;
import com.ws.wsAgenticSecurityGateway.intent.model.OfferCause;
import com.ws.wsAgenticSecurityGateway.intent.model.PlanAnswer;
import com.ws.wsAgenticSecurityGateway.intent.model.RequestPlan;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;

import java.math.BigDecimal;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.EnumSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * Reads what the person typed on a request's plan card (build order step 114), and makes the request they confirmed
 * from it. A value typed on the card is read by the rules a message is read by: the door's kinds and approved names,
 * never a guess, so it counts as typed. Anything that can't be read is sent back to the person, by step and by field,
 * and nothing is confirmed until all of it reads.
 */
public final class PlanReader {

    /** The most characters the person may type into one field. */
    public static final int MOST_TYPED = 2_000;

    /** What ends one value in a list: a comma, a semicolon or a new line. */
    private static final Pattern LIST = Pattern.compile("[,;\\r\\n]+");
    /** Words that join two values when what stands between commas isn't one value ("BA117 and BA118"). */
    private static final Pattern JOINED = Pattern.compile("\\s+(?:and|&)\\s+|^(?:and|&)\\s+", Pattern.CASE_INSENSITIVE);
    private static final Pattern SPACES = Pattern.compile("\\s+");
    /** The most characters of what the person typed that a problem repeats. */
    private static final int MOST_SHOWN = 40;

    private PlanReader() {
    }

    /**
     * What the person sent for one step.
     *
     * @param keep  whether they kept the step
     * @param typed what they typed for each of its fields, in the plan's order
     */
    public record Given(boolean keep, List<String> typed) {
    }

    /**
     * What is wrong with what they sent, in plain words.
     *
     * @param step  the step, by its place in the plan from 0; null when it is about the plan as a whole
     * @param field the step's field, by its place from 0; null when it is about the step
     * @param text  what to do about it
     */
    public record Problem(Integer step, Integer field, String text) {
    }

    /** The answer, or what is wrong with it: never both. */
    public record Reading(PlanAnswer answer, List<Problem> problems) {
        public Reading {
            problems = problems == null ? List.of() : List.copyOf(problems);
        }
    }

    /**
     * Reads the person's answer to a request's plan.
     *
     * @param spec    the request, as it was asked
     * @param given   one entry for each step of its plan, in order
     * @param kinds   the door's kinds of value, as they are in force now
     * @param changes how long the confirmed request lasts when it changes or sends something
     * @param reads   how long it lasts when it only reads
     * @throws IllegalArgumentException when what was sent doesn't have the plan's shape
     */
    public static Reading read(TaskSpec spec, List<Given> given, DoorKinds kinds, Duration changes, Duration reads,
                               Instant now) {
        RequestPlan plan = spec.plan();
        if (plan == null || given == null || given.size() != plan.steps().size()) {
            throw new IllegalArgumentException("Send one answer for each step of the plan");
        }
        DoorKinds k = kinds == null ? DoorKinds.NONE : kinds;
        List<Problem> problems = new ArrayList<>();
        List<PlanAnswer.Step> steps = new ArrayList<>();
        boolean acts = false;
        for (int i = 0; i < given.size(); i++) {
            RequestPlan.Step s = plan.steps().get(i);
            Given g = given.get(i);
            List<String> typed = g == null || g.typed() == null ? List.of() : g.typed();
            if (g != null && g.keep() && typed.size() != s.fields().size()
                    || typed.stream().anyMatch(t -> t != null && t.length() > MOST_TYPED)) {
                throw new IllegalArgumentException("Send one short text for each field of a step");
            }
            boolean keep = g != null && g.keep();
            if (s.optional() && (!keep || !s.fields().isEmpty() && typed.stream().allMatch(PlanReader::blank))) {
                steps.add(PlanAnswer.Step.LEFT_OUT);
                continue;
            }
            if (!keep) {
                problems.add(new Problem(i, null, "This step is part of the plan. Choose Not now if you don't want "
                        + "it."));
                continue;
            }
            List<PlanAnswer.Field> fields = new ArrayList<>();
            for (int j = 0; j < s.fields().size(); j++) {
                fields.add(field(s, s.fields().get(j), typed.get(j), k, i, j, problems));
            }
            ruledOut(spec, s, fields, k, i, problems);
            steps.add(new PlanAnswer.Step(true, fields));
            acts |= s.effect() != Clause.Effect.READ;
        }
        if (problems.isEmpty() && steps.stream().noneMatch(PlanAnswer.Step::kept)) {
            problems.add(new Problem(null, null, "Fill in at least one step, or choose Not now."));
        }
        if (!problems.isEmpty()) {
            return new Reading(null, problems);
        }
        long at = now.getEpochSecond();
        return new Reading(new PlanAnswer(PlanAnswer.FORMAT, steps, at, at + (acts ? changes : reads).getSeconds()),
                List.of());
    }

    // ── One field ────────────────────────────────────────────────

    /** What the person typed for one field, read; empty, with a problem noted, when it can't be. */
    private static PlanAnswer.Field field(RequestPlan.Step s, RequestPlan.Field f, String typed, DoorKinds kinds,
                                          int step, int at, List<Problem> problems) {
        PlanAnswer.Field none = new PlanAnswer.Field(List.of(), null);
        if (blank(typed)) {
            if (f.required()) {
                problems.add(new Problem(step, at, s.optional() ? "Fill this in, or leave the step out."
                        : "Fill this in."));
            }
            return none;
        }
        String text = typed.strip();
        if (f.kind() == null) {
            Optional<String> way = f.ways().stream().filter(w -> w.equalsIgnoreCase(text)).findFirst();
            if (way.isEmpty()) {
                problems.add(new Problem(step, at, "Choose one of the options."));
                return none;
            }
            return new PlanAnswer.Field(List.of(way.get()), null);
        }
        ValueKind kind = kinds.kind(f.kind()).orElse(null);
        if (kind == null) {
            problems.add(new Problem(step, at, "This can't be read right now. Send your message again."));
            return none;
        }
        if (DoorKinds.AMOUNT.equals(f.role())) {
            Money m = amount(text, kind, kinds);
            if (m == null) {
                problems.add(new Problem(step, at, "Type an amount, such as " + (kind.currency() == null ? "" :
                        kind.currency() + " ") + "42.50."));
                return none;
            }
            return new PlanAnswer.Field(List.of(m.shown()), m);
        }
        Map<String, String> found = new LinkedHashMap<>();
        String wrong = f.most() == 1 ? one(text, f, kind, kinds, found) : list(text, f, kind, kinds, found);
        if (wrong == null && found.size() > f.most()) {
            wrong = "At most " + f.most() + " here.";
        } else if (wrong != null && f.most() == 1 && several(text, f, kind, kinds)) {
            wrong = "Only one fits here.";
        }
        if (wrong != null) {
            problems.add(new Problem(step, at, wrong));
            return none;
        }
        return new PlanAnswer.Field(List.copyOf(found.values()), null);
    }

    /**
     * Several values, by their keys: the whole text when it is one value, else each piece between commas or lines, and
     * each of those split at "and", then at spaces, only when every part of it is a value. What is wrong, or null.
     */
    private static String list(String text, RequestPlan.Field f, ValueKind kind, DoorKinds kinds,
                               Map<String, String> found) {
        if (one(text, f, kind, kinds, found) == null) {
            return null;
        }
        for (String piece : LIST.split(text)) {
            String p = piece.strip();
            if (p.isEmpty()) {
                continue;
            }
            String wrong = one(p, f, kind, kinds, found);
            if (wrong != null && !each(JOINED, p, f, kind, kinds, found) && !each(SPACES, p, f, kind, kinds, found)) {
                return wrong;
            }
        }
        return found.isEmpty() ? "Fill this in." : null;
    }

    /** Whether what was typed into a field for one value is two or more of them, each one readable. */
    private static boolean several(String text, RequestPlan.Field f, ValueKind kind, DoorKinds kinds) {
        Map<String, String> all = new LinkedHashMap<>();
        return list(text, f, kind, kinds, all) == null && all.size() > 1;
    }

    private static boolean each(Pattern between, String piece, RequestPlan.Field f, ValueKind kind, DoorKinds kinds,
                                Map<String, String> found) {
        Map<String, String> all = new LinkedHashMap<>();
        for (String p : between.split(piece)) {
            if (!p.isBlank() && one(p.strip(), f, kind, kinds, all) != null) {
                return false;
            }
        }
        found.putAll(all);
        return !all.isEmpty();
    }

    /**
     * One value of the field's kind, put into {@code found} by its key: an approved name first, then the value as its
     * kind writes it, or one of the kind's words for the person themself, for who something goes to. Why it can't be
     * taken, in plain words, or null when it was.
     */
    private static String one(String text, RequestPlan.Field f, ValueKind kind, DoorKinds kinds,
                              Map<String, String> found) {
        String shown = "\u201C" + (text.length() <= MOST_SHOWN ? text : text.substring(0, MOST_SHOWN - 1) + "\u2026")
                + "\u201D";
        if (DoorKinds.RECIPIENT.equals(f.role()) && kind.isSelf(text)) {
            String self = kind.selfWords().iterator().next();
            found.put("self:" + self, self);
            return null;
        }
        if (DoorKinds.QUANTITY.equals(f.role())) {
            try {
                BigDecimal n = new BigDecimal(text.replace(",", ""));
                Optional<ValueKind.Read> read = n.signum() <= 0 ? Optional.empty()
                        : kind.read(n.stripTrailingZeros().toPlainString(), kinds.zone());
                if (read.isPresent()) {
                    found.put(read.get().key(), read.get().shown());
                    return null;
                }
            } catch (NumberFormatException e) {
                // Not a number: said below.
            }
            return "Type a number, such as 10.";
        }
        Optional<ValueKind.Read> read = kinds.alias(kind.key(), text).flatMap(v -> kind.readAsWritten(v, kinds.zone()))
                .or(() -> kind.readAsWritten(text, kinds.zone()));
        if (read.isEmpty()) {
            return kind.format() == ValueKind.Format.CHOICE ? "Choose one of the options."
                    : shown + " can't be read as " + a(kind.one()) + ". Check how it's written.";
        }
        String type = kind.typeOf(read.get().key()).orElse(null);
        if (f.type() != null && !f.type().equals(type)) {
            return type == null ? shown + " isn't " + a(f.type()) + "."
                    : shown + " is " + a(type) + ". This needs " + a(f.type()) + ".";
        }
        // An address stays as they wrote it, as one in a message does.
        found.put(read.get().key(), DoorKinds.RECIPIENT.equals(f.role()) ? text : read.get().shown());
        return null;
    }

    /** An amount the way a message or a tool's input writes one, as the most the step may move; null when it isn't one. */
    private static Money amount(String text, ValueKind kind, DoorKinds kinds) {
        Money m = AmountReader.plainAmount(text, kind.currency());
        if (m == null) {
            AmountReader.Found found = AmountReader.read(text, kind.currency(), null, List.of());
            if (found.amounts().size() != 1 || !found.drops().isEmpty()) {
                return null;
            }
            m = found.amounts().get(0);
            int[] at = AmountReader.placeWithLimit(text, m);
            if (!(text.substring(0, at[0]) + text.substring(at[1])).isBlank()) {
                return null;
            }
        }
        String number = m.shown().substring(m.shown().indexOf(' ') + 1);
        boolean ofKind = !Objects.equals(m.currency(), kind.currency()) || kind.read(number, kinds.zone()).isPresent();
        return m.minor() == null || m.minor() <= 0 || !ofKind ? null
                : new Money(m.currency(), m.minor(), Money.Op.LE, 0, 0);
    }

    /**
     * What the person ruled out in their message stays ruled out: a value they left out can't be filled in, and
     * neither can a step they asked not to be done, with any value or with this one. A new message changes that.
     */
    private static void ruledOut(TaskSpec spec, RequestPlan.Step s, List<PlanAnswer.Field> fields, DoorKinds kinds,
                                 int step, List<Problem> problems) {
        Map<String, String> about = new LinkedHashMap<>();
        Integer aboutAt = null;
        String way = null;
        for (int j = 0; j < fields.size(); j++) {
            RequestPlan.Field f = s.fields().get(j);
            if (DoorKinds.TARGET.equals(f.role())) {
                aboutAt = j;
                fields.get(j).values().forEach(v -> about.put(kinds.key(DoorKinds.TARGET, v), v));
            } else if (f.kind() == null && !fields.get(j).values().isEmpty()) {
                way = fields.get(j).values().get(0);
            }
        }
        for (ExcludedValue x : spec.excluded() == null ? List.<ExcludedValue>of() : spec.excluded()) {
            String key = x == null ? null : kinds.readAsWritten(DoorKinds.TARGET, x.value())
                    .map(ValueKind.Read::key).orElse(null);
            if (key != null && about.containsKey(key)) {
                problems.add(new Problem(step, aboutAt, "You left " + about.get(key) + " out in your message. Take it "
                        + "off here, or send a new message."));
                return;
            }
        }
        for (Clause c : spec.notToDo()) {
            if (c.effect() != s.effect() || c.direction() != null && c.direction().value() != null && way != null
                    && !way.equalsIgnoreCase(c.direction().value().strip())) {
                continue;
            }
            if (c.targets() == null || c.targets().isEmpty()) {
                problems.add(new Problem(step, null, "Your message says not to do this. Send a new message to change "
                        + "that."));
                return;
            }
            for (TaskTarget t : c.targets()) {
                String hit = t == null ? null : about.get(kinds.key(DoorKinds.TARGET, t.value()));
                if (hit != null) {
                    problems.add(new Problem(step, aboutAt, "Your message says not to do this with " + hit
                            + ". Take it off here, or send a new message."));
                    return;
                }
            }
        }
    }

    private static boolean blank(String s) {
        return s == null || s.isBlank();
    }

    /** "a ticket", "an order". */
    private static String a(String word) {
        return ("aeiou".indexOf(Character.toLowerCase(word.charAt(0))) >= 0 ? "an " : "a ") + word;
    }

    // ── The request they confirmed ────────────────────────────────────────

    /**
     * Whether an answer has its plan's shape: one entry for each step, and for a step that was kept one for each of
     * its fields, with a value for every one the step can't be done without.
     */
    public static boolean fits(RequestPlan plan, PlanAnswer answer) {
        if (plan == null || answer == null || answer.v() != PlanAnswer.FORMAT || answer.until() <= answer.at()
                || answer.steps().size() != plan.steps().size()
                || answer.steps().stream().noneMatch(s -> s != null && s.kept())) {
            return false;
        }
        for (int i = 0; i < plan.steps().size(); i++) {
            RequestPlan.Step s = plan.steps().get(i);
            PlanAnswer.Step a = answer.steps().get(i);
            if (a == null || !a.kept() && (!s.optional() || !a.fields().isEmpty())
                    || a.kept() && a.fields().size() != s.fields().size()) {
                return false;
            }
            for (int j = 0; a.kept() && j < s.fields().size(); j++) {
                RequestPlan.Field f = s.fields().get(j);
                PlanAnswer.Field x = a.fields().get(j);
                if (x == null || f.required() && x.values().isEmpty() || x.values().size() > f.most()
                        || (x.amount() != null) != (DoorKinds.AMOUNT.equals(f.role()) && !x.values().isEmpty())) {
                    return false;
                }
            }
        }
        return true;
    }

    /** The request as the person confirmed it, until the time their answer gives it. */
    public static TaskEnvelope confirmed(TaskEnvelope e, PlanAnswer answer) {
        return new TaskEnvelope(e.v(), e.id(), e.tenant(), e.owner(), e.turnId(), e.wordsS256(),
                confirmed(e.task(), answer), e.iat(), answer.until(), e.seal());
    }

    /**
     * What the request asks for once its plan is confirmed: each step the person kept, with the values they filled in,
     * in place of what the message said about that part. What the message asked beside the plan stays as it asked it,
     * and so does everything it ruled out. An amount on the card is the most the request may move, in place of the
     * message's own. A condition the message put on a change or a send stays on it, so its own card still says so.
     * Values from earlier messages are dropped: the person has said what they mean.
     */
    static TaskSpec confirmed(TaskSpec spec, PlanAnswer answer) {
        RequestPlan plan = spec.plan();
        Set<Clause.Effect> planned = EnumSet.noneOf(Clause.Effect.class);
        List<Clause> parts = new ArrayList<>();
        List<Money> most = new ArrayList<>();
        List<String> to = new ArrayList<>();
        for (int i = 0; i < plan.steps().size(); i++) {
            RequestPlan.Step s = plan.steps().get(i);
            planned.add(s.effect());
            PlanAnswer.Step a = answer.steps().get(i);
            if (!a.kept()) {
                continue;
            }
            parts.add(part(spec, s, a));
            for (int j = 0; j < s.fields().size(); j++) {
                PlanAnswer.Field x = a.fields().get(j);
                if (x.amount() != null) {
                    most.add(x.amount());
                }
                if (DoorKinds.RECIPIENT.equals(s.fields().get(j).role())) {
                    to.addAll(x.values());
                }
            }
        }
        for (Clause c : spec.clauses() == null ? List.<Clause>of() : spec.clauses()) {
            if (c != null && (c.polarity() == Clause.Polarity.DO_NOT || !planned.contains(c.effect()))) {
                parts.add(c);
            }
        }
        EnumSet<OfferCause> offer = EnumSet.noneOf(OfferCause.class);
        if (spec.offer() != null) {
            offer.addAll(spec.offer());
        }
        if (offer.remove(OfferCause.NOT_READ)) {
            offer.add(OfferCause.UNNAMED);
        }
        CaptureInfo c = spec.capture();
        CaptureInfo how = c == null || c.method() != CaptureMethod.FALLBACK ? c
                : new CaptureInfo(CaptureMethod.PLAN, null, c.modelId(), c.modelFileS256(), c.promptVersion(),
                c.validatorVersion(), c.typed());
        List<TaskSpec.Found> found = spec.found() == null ? null : spec.found().stream()
                .filter(f -> f != null && f.address() != null && to.stream().anyMatch(f.address()::equalsIgnoreCase))
                .toList();
        return new TaskSpec(List.copyOf(parts), spec.excluded(), most.isEmpty() ? spec.ceilings() : List.copyOf(most),
                List.copyOf(offer), how, null, null, found == null || found.isEmpty() ? null : found, plan);
    }

    /** One step the person kept, as a part of the request. */
    private static Clause part(TaskSpec spec, RequestPlan.Step s, PlanAnswer.Step a) {
        Map<String, List<String>> by = new LinkedHashMap<>();
        String way = null;
        for (int j = 0; j < s.fields().size(); j++) {
            RequestPlan.Field f = s.fields().get(j);
            by.put(f.role(), a.fields().get(j).values());
            if (f.kind() == null) {
                way = first(a.fields().get(j).values());
            }
        }
        List<Clause> own = spec.asked(s.effect());
        List<TaskTarget> targets = by.getOrDefault(DoorKinds.TARGET, List.of()).stream()
                .map(v -> new TaskTarget(v, 0, 0, TaskTarget.Provenance.LITERAL)).toList();
        String value = first(by.get(DoorKinds.NEW_VALUE));
        List<Clause.NewValue> set = value == null ? List.of() : targets.stream()
                .map(t -> new Clause.NewValue(t.value(), value, 0, 0)).toList();
        // A limit the message set on how many ("up to 10") stands unless the person typed a number of their own.
        TaskSlot many = slot(first(by.get(DoorKinds.QUANTITY)));
        boolean read = s.effect() == Clause.Effect.READ;
        List<TaskSlot> on = read ? List.of() : own.stream().flatMap(c -> c.conditions().stream()).distinct()
                .limit(Clause.MOST_CONDITIONS).toList();
        return new Clause(s.action(), s.effect(), Clause.Polarity.DO,
                on.isEmpty() ? Clause.Mood.PLAIN : Clause.Mood.CONDITION, targets, slot(way), null,
                many, first(own, Clause::date), set,
                by.getOrDefault(DoorKinds.RECIPIENT, List.of()).stream().map(PlanReader::slot).toList(),
                slot(first(by.get(DoorKinds.AUDIENCE))), read ? first(own, Clause::scope) : null, on,
                many == null ? first(own, Clause::quantityMost) : null);
    }

    private static TaskSlot first(List<Clause> parts, java.util.function.Function<Clause, TaskSlot> of) {
        return parts.stream().map(of).filter(Objects::nonNull).findFirst().orElse(null);
    }

    private static String first(List<String> values) {
        return values == null || values.isEmpty() ? null : values.get(0);
    }

    private static TaskSlot slot(String value) {
        return value == null ? null : new TaskSlot(value, 0, 0);
    }
}
