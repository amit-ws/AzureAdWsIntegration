package com.ws.wsAgenticSecurityGateway.intent.money;

import com.ws.wsAgenticSecurityGateway.intent.model.Money;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.UUID;
import java.util.function.ToLongFunction;

/**
 * Build order step 101: a request's money totals that hold across its steps, the waits for the person and gateway
 * restarts. A request that names an amount ("refund up to $100") may move at most that much in that currency, all its
 * steps together: what was spent and what waits for the person counts, kept in the database, so a second gateway
 * copy or a restarted one counts the same. Amounts in different currencies are never added together.
 */
@Service
public class MoneyTotals {

    /** How long an approved run may take once it starts: the card's reservations count at least that long. */
    public static final Duration RUN_WINDOW = Duration.ofMinutes(2);
    /** How long a step's reservation counts while the step is being sent, if the gateway never settles it. */
    public static final Duration STEP_WINDOW = Duration.ofMinutes(10);
    /** The most reservations a request's view lists, newest kept. */
    static final int LISTED_MOST = 50;

    private final IntentMoneyLimitRepository limits;
    private final IntentMoneyReservationRepository reservations;

    public MoneyTotals(IntentMoneyLimitRepository limits, IntentMoneyReservationRepository reservations) {
        this.limits = limits;
        this.reservations = reservations;
    }

    /**
     * What a step counts against its request's limits: amounts by currency, in each currency's smallest unit, or the
     * whole limit in every currency when the step doesn't say how much it moves.
     */
    public record Ask(Map<String, Long> amounts, boolean wholeLimit) {

        public Ask {
            amounts = amounts == null ? Map.of() : Collections.unmodifiableMap(new TreeMap<>(amounts));
        }

        /** A step that moves money without saying how much. */
        public static Ask whole() {
            return new Ask(Map.of(), true);
        }

        public static Ask of(Map<String, Long> amounts) {
            return new Ask(amounts, false);
        }

        /** What the step counts in each currency, against these limits. */
        Map<String, Long> against(Map<String, Long> limits) {
            return wholeLimit ? limits : amounts;
        }
    }

    /**
     * What a check found.
     *
     * @param kind       what it decided
     * @param ids        the reservations it made, or a card's it took for the card's approved run; empty otherwise
     * @param currency   for a step refused, the currency it was refused in
     * @param limit      the request's limit in that currency
     * @param counted    what was already spent or waiting in that currency
     * @param asked      what the step asked to count in that currency
     * @param wholeLimit whether the step counted as the whole limit
     */
    public record Outcome(Kind kind, List<UUID> ids, String currency, long limit, long counted, long asked,
                          boolean wholeLimit) {

        public Outcome {
            ids = ids == null ? List.of() : List.copyOf(ids);
        }

        public enum Kind {
            /** Counted: the step fits, and its amounts are reserved (On). */
            RESERVED,
            /** The step fits; nothing was reserved (a policy test run). */
            FITS,
            /** The step would take the request past its limit in a currency. */
            OVER,
            /** The step moves money in a currency the request names no amount in. */
            NOT_ALLOWED
        }

        public boolean refused() {
            return kind == Kind.OVER || kind == Kind.NOT_ALLOWED;
        }

        static Outcome fits(List<UUID> ids) {
            return new Outcome(ids.isEmpty() ? Kind.FITS : Kind.RESERVED, ids, null, 0, 0, 0, false);
        }
    }

    /**
     * A request's limits from its own words, by currency: the lowest "up to" amount in that currency, or else its
     * exact amounts in that currency added together (each is one move the person asked for). An amount "in full" sets
     * no number, and an amount that can't be kept sets none either.
     */
    public static Map<String, Long> limits(List<Money> ceilings) {
        Map<String, Long> upTo = new TreeMap<>();
        Map<String, Long> exact = new TreeMap<>();
        if (ceilings != null) {
            for (Money m : ceilings) {
                if (m == null || m.op() == null || m.op() == Money.Op.FULL || m.problem() != null) {
                    continue;
                }
                if (m.op() == Money.Op.LE) {
                    upTo.merge(m.currency(), m.minor(), Math::min);
                } else {
                    exact.merge(m.currency(), m.minor(), MoneyTotals::add);
                }
            }
        }
        Map<String, Long> out = new TreeMap<>(exact);
        out.putAll(upTo);
        return Collections.unmodifiableMap(out);
    }

    /**
     * Whether a step fits its request's limits, given what already counts in each currency: the currencies in order,
     * the first that refuses it decides. Reserves nothing.
     */
    public static Outcome fit(Map<String, Long> limits, Ask ask, ToLongFunction<String> counted) {
        Map<String, Long> asked = ask.against(limits);
        for (String currency : new TreeMap<>(asked).keySet()) {
            if (!limits.containsKey(currency)) {
                return new Outcome(Outcome.Kind.NOT_ALLOWED, List.of(), currency, 0, 0, asked.get(currency),
                        ask.wholeLimit());
            }
        }
        for (Map.Entry<String, Long> e : new TreeMap<>(asked).entrySet()) {
            long limit = limits.get(e.getKey());
            long already = counted.applyAsLong(e.getKey());
            long want = e.getValue();
            if (want < 0 || add(already, want) > limit) {
                return new Outcome(Outcome.Kind.OVER, List.of(), e.getKey(), limit, already, want, ask.wholeLimit());
            }
        }
        return Outcome.fits(List.of());
    }

    /**
     * Checks a step against its request's limits and, when it fits, reserves what it moves, in one transaction: each
     * currency's limit is taken first, in order, so a check of the same request on another gateway copy waits for
     * this one. A reservation counts until it is settled, or until {@code until} if it never is.
     *
     * @param fingerprint the step's exact call: a card waiting on this same call doesn't count against it, as the
     *                    step can only ever become that card
     * @param evenIfOver  reserve what the step moves even when it doesn't fit (Watch, where every step goes ahead, so
     *                    later steps are checked against what the request really moved)
     */
    @Transactional(timeout = 2)
    public Outcome reserve(String tenant, UUID taskId, Map<String, Long> requestLimits, Ask ask, String tool,
                           String fingerprint, Instant now, Instant until, boolean evenIfOver) {
        return reserve(tenant, taskId, requestLimits, ask, tool, fingerprint, now, until, evenIfOver, false);
    }

    /**
     * As {@link #reserve(String, UUID, Map, Ask, String, String, Instant, Instant, boolean)}, for a step that may be in
     * a turn that finishes its request (build order step 106). There a card's spent money doesn't count against the
     * very call it ran: that call, asked again, can only become the same card, which never runs twice.
     *
     * @param finishing whether the step is in a turn that finishes its request
     */
    @Transactional(timeout = 2)
    public Outcome reserve(String tenant, UUID taskId, Map<String, Long> requestLimits, Ask ask, String tool,
                           String fingerprint, Instant now, Instant until, boolean evenIfOver, boolean finishing) {
        Map<String, Long> asked = new TreeMap<>(ask.against(requestLimits));
        LocalDateTime at = utc(now);
        for (String currency : asked.keySet()) {
            if (!requestLimits.containsKey(currency)) {
                return fit(requestLimits, ask, c -> 0L);
            }
        }
        for (String currency : asked.keySet()) {
            limits.insertIfAbsent(UUID.randomUUID(), tenant, taskId, currency, requestLimits.get(currency), at);
            limits.lockLimit(tenant, taskId, currency);
        }
        Outcome fit = fit(requestLimits, ask, c -> finishing
                ? reservations.countedFinishing(tenant, taskId, c, at, fingerprint)
                : reservations.counted(tenant, taskId, c, at, fingerprint));
        if (fit.refused() && !evenIfOver) {
            return fit;
        }
        List<UUID> ids = new ArrayList<>();
        for (Map.Entry<String, Long> e : asked.entrySet()) {
            UUID id = UUID.randomUUID();
            reservations.save(IntentMoneyReservationEntity.builder().id(id).wsTenantName(tenant).taskId(taskId)
                    .currency(e.getKey()).amountMinor(e.getValue()).wholeLimit(ask.wholeLimit())
                    .state(IntentMoneyReservationEntity.RESERVED).tool(clip(tool)).callFingerprint(fingerprint)
                    .createdAt(at).expiresAt(utc(until)).build());
            ids.add(id);
        }
        return fit.refused() ? new Outcome(fit.kind(), ids, fit.currency(), fit.limit(), fit.counted(), fit.asked(),
                fit.wholeLimit()) : Outcome.fits(ids);
    }

    /** The step was sent (or may have been): its reservations are spent. */
    @Transactional(timeout = 2)
    public void spend(Collection<UUID> ids, Instant now) {
        if (ids != null && !ids.isEmpty()) {
            reservations.settle(ids, IntentMoneyReservationEntity.SPENT, utc(now));
        }
    }

    /** The step was refused or not sent: its reservations are given back. */
    @Transactional(timeout = 2)
    public void release(Collection<UUID> ids, Instant now) {
        if (ids != null && !ids.isEmpty()) {
            reservations.settle(ids, IntentMoneyReservationEntity.RELEASED, utc(now));
        }
    }

    /** The step waits on a card: its reservations count while the card waits, and through its approved run. */
    @Transactional(timeout = 2)
    public void keepFor(Collection<UUID> ids, UUID holdId, Instant until) {
        if (ids != null && !ids.isEmpty() && holdId != null) {
            reservations.keepFor(ids, holdId, utc(until));
        }
    }

    /**
     * The approved run of a card takes the reservations its step made while the card waited, if they still count,
     * for at least the run's own time. Empty when none still count: the run is then checked like a new step.
     */
    @Transactional(timeout = 2)
    public List<UUID> claimForRun(UUID holdId, Instant now) {
        if (holdId == null) {
            return List.of();
        }
        LocalDateTime at = utc(now);
        if (reservations.extendForRun(holdId, at, utc(now.plus(RUN_WINDOW))) == 0) {
            return List.of();
        }
        List<UUID> out = new ArrayList<>();
        for (IntentMoneyReservationEntity r : reservations.findByHoldIdAndStateOrderByCreatedAtAsc(holdId,
                IntentMoneyReservationEntity.RESERVED)) {
            if (r.getExpiresAt() != null && r.getExpiresAt().isAfter(at)) {
                out.add(r.getId());
            }
        }
        return out;
    }

    /** A card ended without its step being sent (declined, or approved but not sent): its reservations go back. */
    @Transactional(timeout = 2)
    public void releaseHold(UUID holdId, Instant now) {
        if (holdId != null) {
            reservations.releaseHold(holdId, utc(now));
        }
    }

    /**
     * One currency of a request's money: its limit, what was spent and what waits (for the person, or a step being
     * sent), each in the currency's smallest unit and as people read it.
     */
    public record Total(String currency, long limit, long spent, long waiting) {

        public String limitShown() {
            return shown(currency, limit);
        }

        public String spentShown() {
            return shown(currency, spent);
        }

        public String waitingShown() {
            return shown(currency, waiting);
        }
    }

    /**
     * One reservation as people read it: the step's tool, the amount, whether it counted as the whole limit, and
     * where it stands: {@code spent}, {@code waiting} (on the person's card), {@code sending} (the step is being
     * sent), {@code released} (given back) or {@code lapsed} (never settled, and no longer counted).
     */
    public record Line(String tool, String currency, long amount, boolean wholeLimit, String state, boolean onCard,
                       Instant at) {

        public String amountShown() {
            return shown(currency, amount);
        }
    }

    /** A request's money as it stands: each currency's total, and its reservations, oldest first. */
    public record View(List<Total> totals, List<Line> lines) {

        public static final View NONE = new View(List.of(), List.of());

        public View {
            totals = totals == null ? List.of() : List.copyOf(totals);
            lines = lines == null ? List.of() : List.copyOf(lines);
        }

        public boolean isEmpty() {
            return totals.isEmpty();
        }
    }

    /** States of a reservation as a view shows them. */
    public static final String SPENT = "spent";
    public static final String WAITING = "waiting";
    public static final String SENDING = "sending";
    public static final String RELEASED = "released";
    public static final String LAPSED = "lapsed";

    /** A request's money as it stands now, in its tenant. Reads only. */
    @Transactional(readOnly = true, timeout = 2)
    public View view(String tenant, UUID taskId, Instant now) {
        if (tenant == null || taskId == null) {
            return View.NONE;
        }
        LocalDateTime at = utc(now);
        Map<String, long[]> sums = new LinkedHashMap<>();
        for (IntentMoneyLimitEntity l : limits.findByTaskIdAndWsTenantNameOrderByCurrencyAsc(taskId, tenant)) {
            sums.put(l.getCurrency(), new long[]{l.getLimitMinor(), 0, 0});
        }
        if (sums.isEmpty()) {
            return View.NONE;
        }
        List<Line> lines = new ArrayList<>();
        for (IntentMoneyReservationEntity r
                : reservations.findByTaskIdAndWsTenantNameOrderByCreatedAtAsc(taskId, tenant)) {
            String state = stateOf(r, at);
            long[] s = sums.get(r.getCurrency());
            if (s != null && SPENT.equals(state)) {
                s[1] = add(s[1], r.getAmountMinor());
            } else if (s != null && (WAITING.equals(state) || SENDING.equals(state))) {
                s[2] = add(s[2], r.getAmountMinor());
            }
            Instant created = r.getCreatedAt() == null ? null : r.getCreatedAt().toInstant(ZoneOffset.UTC);
            lines.add(new Line(r.getTool(), r.getCurrency(), r.getAmountMinor(), r.isWholeLimit(), state,
                    r.getHoldId() != null, created));
        }
        List<Total> totals = new ArrayList<>();
        sums.forEach((c, s) -> totals.add(new Total(c, s[0], s[1], s[2])));
        List<Line> kept = lines.size() > LISTED_MOST ? lines.subList(lines.size() - LISTED_MOST, lines.size()) : lines;
        return new View(totals, kept);
    }

    static String stateOf(IntentMoneyReservationEntity r, LocalDateTime now) {
        if (IntentMoneyReservationEntity.SPENT.equals(r.getState())) {
            return SPENT;
        }
        if (IntentMoneyReservationEntity.RELEASED.equals(r.getState())) {
            return RELEASED;
        }
        if (r.getExpiresAt() == null || !r.getExpiresAt().isAfter(now)) {
            return LAPSED;
        }
        return r.getHoldId() != null ? WAITING : SENDING;
    }

    /** An amount as people read it, in its currency's own form ("USD 40.00"). */
    public static String shown(String currency, long minor) {
        return new Money(currency, minor, Money.Op.LE, 0, 0).shown();
    }

    /** Two amounts added, or the most a long holds when they don't fit in one. */
    public static long add(long a, long b) {
        try {
            return Math.addExact(a, b);
        } catch (ArithmeticException e) {
            return Long.MAX_VALUE;
        }
    }

    private static String clip(String tool) {
        String t = tool == null ? "" : tool;
        return t.length() > 256 ? t.substring(0, 256) : t;
    }

    static LocalDateTime utc(Instant t) {
        return LocalDateTime.ofEpochSecond(t.getEpochSecond(), t.getNano(), ZoneOffset.UTC);
    }
}
