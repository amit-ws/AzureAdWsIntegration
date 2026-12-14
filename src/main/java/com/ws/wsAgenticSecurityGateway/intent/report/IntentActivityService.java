package com.ws.wsAgenticSecurityGateway.intent.report;

import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentModeService;
import com.ws.wsAgenticSecurityGateway.intent.mode.ModeView;
import com.ws.wsAgenticSecurityGateway.intent.service.IntentRuleSet;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.ToLongFunction;

/**
 * How often the gateway allowed, blocked or asked about the steps of one tenant, from its decision records (build
 * order step 17): by intent state, by the admin's day, by agent, tool, person and what each step does, and how often
 * each intent rule blocked or asked. In Watch only, what On would have done, and since Watch only began, the summary an
 * admin reads before switching On.
 *
 * <p>Only decisions made with an intent state count (every decision since the state was first recorded). An approved
 * card's run is recorded as answered by the approval: it counts as an approved run, never as asked again, and a
 * refusal at its check counts as blocked. The records' times are on the gateway's clock; the days are the admin's.
 * Recorded only: nothing here decides anything.
 */
@Service
public class IntentActivityService {

    static final int MIN_DAYS = 1;
    static final int MAX_DAYS = 30;
    public static final int DEFAULT_DAYS = 7;
    /** The agents, tools and people listed by name; the rest are summed as others. */
    static final int TOP = 10;
    static final int WATCH_TOP = 5;
    /** The longest stretch of Watch only the summary counts. */
    static final Duration WATCH_MAX = Duration.ofDays(30);
    static final long SLOT_SECONDS = 900;
    /** Records written while this answer is put together still count. */
    static final Duration LATE_WRITES = Duration.ofMinutes(1);

    static final String NO_PERSON = "No person recorded";
    static final String NOT_RECORDED = "Not recorded";
    static final String NOTE_EFFECT = "Steps checked before the gateway recorded what each step does are counted as "
            + "Not recorded.";
    static final String NOTE_WATCH_CAPPED = "Watch only has been on for more than 30 days: the summary counts the last "
            + "30 days.";
    static final List<String> EFFECTS_LISTED = List.of("READ", "WRITE", "SEND", "UNKNOWN");

    private final PdpAuditLogRepository ledger;
    private final IntentModeService modes;
    private final IntentRuleSet rules;
    private final ZoneId auditZone;
    private final Clock clock;

    @Autowired
    public IntentActivityService(PdpAuditLogRepository ledger, IntentModeService modes, IntentRuleSet rules) {
        this(ledger, modes, rules, ZoneId.systemDefault(), Clock.systemUTC());
    }

    IntentActivityService(PdpAuditLogRepository ledger, IntentModeService modes, IntentRuleSet rules, ZoneId auditZone,
                          Clock clock) {
        this.ledger = ledger;
        this.modes = modes;
        this.rules = rules;
        this.auditZone = auditZone;
        this.clock = clock;
    }

    /** The days shown: 1 to 30. */
    public static int days(int asked) {
        return Math.max(MIN_DAYS, Math.min(MAX_DAYS, asked));
    }

    /** The tenant's activity over its last {@code days} days in {@code zone}, today included. */
    public Map<String, Object> activity(String tenant, int days, ZoneId zone) {
        Instant now = clock.instant();
        int shown = days(days);
        LocalDate lastDay = now.atZone(zone).toLocalDate();
        LocalDate firstDay = lastDay.minusDays(shown - 1L);
        Instant from = firstDay.atStartOfDay(zone).toInstant();

        ModeView view = modes.current(tenant);
        IntentMode state = IntentMode.parse(view.state()).orElse(IntentMode.ON);
        List<IntentRuleSet.ListedRule> listed = rules.listedRows(tenant, state);
        List<String> ids = listed.stream().map(IntentRuleSet.ListedRule::id).toList();

        Read read = read(tenant, from, now, ids, zone, firstDay, lastDay, EnumSet.allOf(IntentMode.class));
        List<String> notes = new ArrayList<>();

        Map<String, Object> out = new LinkedHashMap<>();
        Map<String, Object> window = new LinkedHashMap<>();
        window.put("days", shown);
        window.put("zone", ZoneOffset.UTC.equals(zone) ? "UTC" : zone.getId());
        window.put("from", from.toString());
        window.put("to", now.toString());
        window.put("firstDay", firstDay.toString());
        window.put("lastDay", lastDay.toString());
        out.put("window", window);
        out.put("state", state.wire());

        Map<String, Object> totals = new LinkedHashMap<>();
        totals.put(IntentMode.ON.wire(), read.state(IntentMode.ON).onView());
        totals.put(IntentMode.WATCH.wire(), read.state(IntentMode.WATCH).watchView());
        totals.put(IntentMode.OFF.wire(), read.state(IntentMode.OFF).offView());
        out.put("totals", totals);

        List<Map<String, Object>> dayRows = new ArrayList<>();
        for (LocalDate day = firstDay; !day.isAfter(lastDay); day = day.plusDays(1)) {
            Tally t = read.days.getOrDefault(day, new Tally());
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("day", day.toString());
            Set<IntentMode> seen = read.dayStates.getOrDefault(day, EnumSet.noneOf(IntentMode.class));
            row.put("states", seen.stream().map(IntentMode::wire).toList());
            row.putAll(t.rowView());
            dayRows.add(row);
        }
        out.put("days", dayRows);

        List<Map<String, Object>> ruleRows = new ArrayList<>();
        for (IntentRuleSet.ListedRule r : listed) {
            long[] fires = read.fires.getOrDefault(r.id(), new long[4]);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", r.id());
            row.put("title", r.title());
            row.put("kind", r.kind());
            row.put("state", r.state());
            row.put("blocked", fires[0]);
            row.put("asked", fires[1]);
            row.put("wouldBlock", fires[2]);
            row.put("wouldAsk", fires[3]);
            ruleRows.add(row);
        }
        out.put("rules", ruleRows);
        Tally on = read.state(IntentMode.ON);
        Tally watch = read.state(IntentMode.WATCH);
        Map<String, Object> other = new LinkedHashMap<>();
        other.put("blocked", Math.max(0, on.blocked - read.withRule[0]));
        other.put("asked", Math.max(0, on.asked - read.withRule[1]));
        other.put("wouldBlock", Math.max(0, watch.wouldBlock - read.withRule[2]));
        other.put("wouldAsk", Math.max(0, watch.wouldAsk - read.withRule[3]));
        out.put("otherReasons", other);

        out.put("agents", top(read.agents, TOP, Tally::weight, Tally::rowView));
        out.put("tools", top(read.tools, TOP, Tally::weight, Tally::rowView));
        out.put("people", top(read.people, TOP, Tally::weight, Tally::rowView));
        out.put("effects", effects(read.effects, Tally::rowView));
        if (read.effects.containsKey(NOT_RECORDED)) {
            notes.add(NOTE_EFFECT);
        }

        Map<String, Object> before = null;
        if (state == IntentMode.WATCH) {
            before = beforeSwitchingOn(tenant, view, ids, listed, zone, now, notes);
        }
        out.put("beforeSwitchingOn", before);
        out.put("notes", notes);
        return out;
    }

    /** Since Watch only began (the last 30 days at most): what On would have done, by rule, agent, tool and person. */
    private Map<String, Object> beforeSwitchingOn(String tenant, ModeView view, List<String> ids,
                                                  List<IntentRuleSet.ListedRule> listed, ZoneId zone, Instant now,
                                                  List<String> notes) {
        Instant floor = now.minus(WATCH_MAX);
        Instant since = view.changedAt();
        boolean capped = since == null || since.isBefore(floor);
        Instant start = capped ? floor : since;
        LocalDate firstDay = start.atZone(zone).toLocalDate();
        LocalDate lastDay = now.atZone(zone).toLocalDate();
        Read read = read(tenant, start, now, ids, zone, firstDay, lastDay, EnumSet.of(IntentMode.WATCH));
        Tally w = read.state(IntentMode.WATCH);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("since", since != null ? since.toString() : null);
        out.put("countedFrom", start.toString());
        out.put("capped", capped);
        if (capped && since != null) {
            notes.add(NOTE_WATCH_CAPPED);
        }
        out.putAll(w.watchView());
        List<Map<String, Object>> ruleRows = new ArrayList<>();
        for (IntentRuleSet.ListedRule r : listed) {
            long[] fires = read.fires.getOrDefault(r.id(), new long[4]);
            Map<String, Object> row = new LinkedHashMap<>();
            row.put("id", r.id());
            row.put("title", r.title());
            row.put("kind", r.kind());
            row.put("wouldBlock", fires[2]);
            row.put("wouldAsk", fires[3]);
            ruleRows.add(row);
        }
        out.put("rules", ruleRows);
        Map<String, Object> other = new LinkedHashMap<>();
        other.put("wouldBlock", Math.max(0, w.wouldBlock - read.withRule[2]));
        other.put("wouldAsk", Math.max(0, w.wouldAsk - read.withRule[3]));
        out.put("otherReasons", other);
        out.put("agents", top(read.agents, WATCH_TOP, Tally::wouldWeight, Tally::watchRowView));
        out.put("tools", top(read.tools, WATCH_TOP, Tally::wouldWeight, Tally::watchRowView));
        out.put("people", top(read.people, WATCH_TOP, Tally::wouldWeight, Tally::watchRowView));
        out.put("effects", effects(read.effects, Tally::watchRowView));
        return out;
    }

    // ── Reading the records ─────────────────────────────────────────────────────────────────────────────────

    /** The decisions between two instants, of the states given, summed by state, day, agent, tool, person, effect. */
    private Read read(String tenant, Instant from, Instant to, List<String> ruleIds, ZoneId zone, LocalDate firstDay,
                      LocalDate lastDay, Set<IntentMode> states) {
        LocalDateTime fromAudit = LocalDateTime.ofInstant(from, auditZone);
        LocalDateTime toAudit = LocalDateTime.ofInstant(to.plus(LATE_WRITES), auditZone);
        Read read = new Read();
        for (Object[] row : ledger.intentActivity(tenant, fromAudit, toAudit)) {
            IntentMode mode = mode(row[2]);
            if (mode == null || !states.contains(mode)) {
                continue;
            }
            Tally t = Tally.of(row);
            String dim = row[0] instanceof String s ? s : "";
            switch (dim) {
                case "day" -> {
                    read.state(mode).add(t);
                    LocalDate day = day(row[1], zone, firstDay, lastDay);
                    if (day != null) {
                        read.days.computeIfAbsent(day, k -> new Tally()).add(t);
                        read.dayStates.computeIfAbsent(day, k -> EnumSet.noneOf(IntentMode.class)).add(mode);
                    }
                }
                case "agent" -> read.agents.computeIfAbsent(name(row[3], NOT_RECORDED), k -> new Tally()).add(t);
                case "tool" -> read.tools.computeIfAbsent(name(row[4], NOT_RECORDED), k -> new Tally()).add(t);
                case "person" -> read.people.computeIfAbsent(name(row[5], NO_PERSON), k -> new Tally()).add(t);
                case "effect" -> read.effects.computeIfAbsent(effect(row[6]), k -> new Tally()).add(t);
                default -> {
                    // a row of another shape: not counted
                }
            }
        }
        if (!ruleIds.isEmpty() && (states.contains(IntentMode.ON) || states.contains(IntentMode.WATCH))) {
            for (Object[] row : ledger.intentRuleFires(tenant, fromAudit, toAudit, String.join(",", ruleIds))) {
                String where = row[0] instanceof String s ? s.toUpperCase(Locale.ROOT) : "";
                String decision = row[1] instanceof String s ? s.toUpperCase(Locale.ROOT) : "";
                IntentMode mode = "ON".equals(where) ? IntentMode.ON : "WATCH".equals(where) ? IntentMode.WATCH : null;
                if (mode == null || !states.contains(mode)) {
                    continue;
                }
                if (!"DENY".equals(decision) && !"REQUIRE_APPROVAL".equals(decision)) {
                    continue;
                }
                int column = (mode == IntentMode.ON ? 0 : 2) + ("DENY".equals(decision) ? 0 : 1);
                long n = number(row[3]);
                if (row[2] == null) {
                    read.withRule[column] += n;
                } else if (row[2] instanceof String id && ruleIds.contains(id)) {
                    read.fires.computeIfAbsent(id, k -> new long[4])[column] += n;
                }
            }
        }
        return read;
    }

    /** A quarter hour of the gateway's clock, as the admin's day; a day outside the window goes to its nearest end. */
    private LocalDate day(Object slot, ZoneId zone, LocalDate firstDay, LocalDate lastDay) {
        if (!(slot instanceof Number n)) {
            return null;
        }
        LocalDateTime audit = LocalDateTime.ofEpochSecond(n.longValue() * SLOT_SECONDS, 0, ZoneOffset.UTC);
        LocalDate day = audit.atZone(auditZone).withZoneSameInstant(zone).toLocalDate();
        return day.isBefore(firstDay) ? firstDay : day.isAfter(lastDay) ? lastDay : day;
    }

    private static IntentMode mode(Object value) {
        return value instanceof String s ? IntentMode.parse(s).orElse(null) : null;
    }

    private static String name(Object value, String none) {
        return value instanceof String s && !s.isBlank() ? s.strip() : none;
    }

    private static String effect(Object value) {
        if (value instanceof String s) {
            String v = s.strip().toUpperCase(Locale.ROOT);
            if (EFFECTS_LISTED.contains(v)) {
                return v;
            }
        }
        return NOT_RECORDED;
    }

    static long number(Object value) {
        return value instanceof Number n ? n.longValue() : 0L;
    }

    // ── Shaping the answer ──────────────────────────────────────────────────────────────────────────────────

    /** The busiest names first (by the given weight, then by steps checked, then by name), the rest summed. */
    private static Map<String, Object> top(Map<String, Tally> byName, int limit, ToLongFunction<Tally> weight,
                                           java.util.function.Function<Tally, Map<String, Object>> view) {
        List<Map.Entry<String, Tally>> sorted = new ArrayList<>(byName.entrySet());
        sorted.sort(Comparator.<Map.Entry<String, Tally>>comparingLong(e -> weight.applyAsLong(e.getValue()))
                .reversed()
                .thenComparing(Comparator.<Map.Entry<String, Tally>>comparingLong(e -> e.getValue().checked)
                        .reversed())
                .thenComparing(Map.Entry::getKey));
        List<Map<String, Object>> rows = new ArrayList<>();
        Tally rest = new Tally();
        int restNames = 0;
        for (int i = 0; i < sorted.size(); i++) {
            Map.Entry<String, Tally> e = sorted.get(i);
            if (i < limit) {
                Map<String, Object> row = new LinkedHashMap<>();
                row.put("name", e.getKey());
                row.putAll(view.apply(e.getValue()));
                rows.add(row);
            } else {
                rest.add(e.getValue());
                restNames++;
            }
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("top", rows);
        if (restNames > 0) {
            Map<String, Object> others = new LinkedHashMap<>();
            others.put("names", restNames);
            others.putAll(view.apply(rest));
            out.put("others", others);
        } else {
            out.put("others", null);
        }
        return out;
    }

    /** What the steps did: reads, changes, sends, not reviewed, then those with none recorded. */
    private static List<Map<String, Object>> effects(Map<String, Tally> byEffect,
                                                     java.util.function.Function<Tally, Map<String, Object>> view) {
        List<Map<String, Object>> rows = new ArrayList<>();
        List<String> listed = new ArrayList<>(EFFECTS_LISTED);
        listed.add(NOT_RECORDED);
        for (String effect : listed) {
            Tally t = byEffect.get(effect);
            if (t == null) {
                continue;
            }
            Map<String, Object> row = new LinkedHashMap<>();
            boolean recorded = !NOT_RECORDED.equals(effect);
            row.put("effect", recorded ? effect : null);
            row.put("label", recorded ? RunTexts.effect(effect) : NOT_RECORDED);
            row.putAll(view.apply(t));
            rows.add(row);
        }
        return rows;
    }

    /** What one reading of the records found. */
    private static final class Read {
        final Map<IntentMode, Tally> states = new EnumMap<>(IntentMode.class);
        final Map<LocalDate, Tally> days = new TreeMap<>();
        final Map<LocalDate, Set<IntentMode>> dayStates = new HashMap<>();
        final Map<String, Tally> agents = new HashMap<>();
        final Map<String, Tally> tools = new HashMap<>();
        final Map<String, Tally> people = new HashMap<>();
        final Map<String, Tally> effects = new HashMap<>();
        /** Per rule id: blocked, asked (On); would block, would ask (Watch only). */
        final Map<String, long[]> fires = new HashMap<>();
        /** Decisions that named one of the rules: blocked, asked (On); would block, would ask (Watch only). */
        final long[] withRule = new long[4];

        Tally state(IntentMode mode) {
            return states.computeIfAbsent(mode, k -> new Tally());
        }
    }

    /** Counts of decisions. */
    static final class Tally {
        long checked;
        long allowed;
        long blocked;
        long asked;
        long approvedRuns;
        long wouldBlock;
        long wouldAsk;
        long wouldFail;
        long wouldAllow;
        long wouldBlockRan;
        long wouldAskRan;

        /** The counts of one row of the activity query (its columns 7 to 17). */
        static Tally of(Object[] row) {
            Tally t = new Tally();
            t.checked = number(row[7]);
            t.allowed = number(row[8]);
            t.blocked = number(row[9]);
            t.asked = number(row[10]);
            t.approvedRuns = number(row[11]);
            t.wouldBlock = number(row[12]);
            t.wouldAsk = number(row[13]);
            t.wouldFail = number(row[14]);
            t.wouldAllow = number(row[15]);
            t.wouldBlockRan = number(row[16]);
            t.wouldAskRan = number(row[17]);
            return t;
        }

        void add(Tally o) {
            checked += o.checked;
            allowed += o.allowed;
            blocked += o.blocked;
            asked += o.asked;
            approvedRuns += o.approvedRuns;
            wouldBlock += o.wouldBlock;
            wouldAsk += o.wouldAsk;
            wouldFail += o.wouldFail;
            wouldAllow += o.wouldAllow;
            wouldBlockRan += o.wouldBlockRan;
            wouldAskRan += o.wouldAskRan;
        }

        long weight() {
            return blocked + asked + wouldBlock + wouldAsk;
        }

        long wouldWeight() {
            return wouldBlock + wouldAsk;
        }

        Map<String, Object> onView() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("checked", checked);
            m.put("allowed", allowed);
            m.put("blocked", blocked);
            m.put("asked", asked);
            m.put("approvedRuns", approvedRuns);
            return m;
        }

        Map<String, Object> watchView() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("checked", checked);
            m.put("allowed", allowed);
            m.put("blocked", blocked);
            m.put("asked", asked);
            m.put("wouldBlock", wouldBlock);
            m.put("wouldAsk", wouldAsk);
            m.put("wouldFail", wouldFail);
            m.put("wouldAllow", wouldAllow);
            m.put("wouldBlockRan", wouldBlockRan);
            m.put("wouldAskRan", wouldAskRan);
            return m;
        }

        Map<String, Object> offView() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("checked", checked);
            m.put("allowed", allowed);
            m.put("blocked", blocked);
            m.put("asked", asked);
            return m;
        }

        Map<String, Object> rowView() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("checked", checked);
            m.put("blocked", blocked);
            m.put("asked", asked);
            m.put("approvedRuns", approvedRuns);
            m.put("wouldBlock", wouldBlock);
            m.put("wouldAsk", wouldAsk);
            return m;
        }

        Map<String, Object> watchRowView() {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("checked", checked);
            m.put("wouldBlock", wouldBlock);
            m.put("wouldAsk", wouldAsk);
            m.put("wouldBlockRan", wouldBlockRan);
            m.put("wouldAskRan", wouldAskRan);
            m.put("wouldFail", wouldFail);
            return m;
        }
    }
}
