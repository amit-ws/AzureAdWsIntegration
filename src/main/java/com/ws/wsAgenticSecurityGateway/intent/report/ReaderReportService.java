package com.ws.wsAgenticSecurityGateway.intent.report;

import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.capture.Grammar;
import com.ws.wsAgenticSecurityGateway.intent.capture.ReaderCauses;
import com.ws.wsAgenticSecurityGateway.intent.capture.ReaderHealth;
import com.ws.wsAgenticSecurityGateway.intent.repository.IntentTaskRepository;
import com.ws.wsAgenticSecurityGateway.intent.run.RunStore;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

/**
 * Build order step 19: the Request reader card. Whether this gateway's reader (the local model that reads each
 * person's message) is up and runs the approved model, and, for the admin's tenant over the last days: how many
 * messages it read, how many fell back to the safe defaults and why, how long a successful read took (median and 95th
 * percentile), and how often the per-person limit kept a message from getting a request.
 *
 * <p>The reader's state is this gateway copy's (each copy has its own reader); the counts are the tenant's, from the
 * stored requests and runs, so they survive restarts and agree across copies. Nothing here reads a person's words.
 *
 * <p>Since build order step 68 the card also lists, read-only, the words the reader's scanner reads in every message
 * for what is not to be done, for questions and for conditions, so an admin can see why a request was read as it was;
 * since build order step 113 also the words that only point at something said before.
 */
@Service
public class ReaderReportService {

    /** The window shown when none is asked for: the last 24 hours. */
    public static final int DEFAULT_DAYS = 1;
    /** The longest window. */
    public static final int MAX_DAYS = 30;

    static final String NOTE = "The reader's state is this gateway's. The counts are your tenant's messages, and a "
            + "message the reader couldn't read is handled with safe defaults: reads only, no changes or sends.";

    static final String CUES_NOTE = "The words read in every message for what is not to be done, for questions and "
            + "for conditions. A change or a send that a message only asks about, or asks for only on a condition, "
            + "always asks the person first. A word that only points at something said before names nothing by itself. "
            + "These words can't be changed here.";

    /** The cue word lists shown, each with its title, in order (build order step 68). */
    static final List<Map.Entry<String, List<String>>> CUE_GROUPS = List.of(
            Map.entry("Not to be done", List.of("negators")),
            Map.entry("Values left out", List.of("excluders", "quantifiedExcluders")),
            Map.entry("Phrases that aren't a no", List.of("notNegations")),
            Map.entry("Questions", List.of("questionWords", "questionAuxiliaries")),
            Map.entry("Questions, before who is asked about", List.of("subjectAuxiliaries")),
            Map.entry("Requests, not questions", List.of("politeOpeners", "requestModals")),
            Map.entry("Asking about something", List.of("embeddedQuestions", "askingWords")),
            Map.entry("Conditions", List.of("conditions")),
            Map.entry("Pointing at something said before", List.of("pointers", "choosers")), // build order step 113
            Map.entry("Saying which one is meant", List.of("clarifiers")));

    private final ReaderHealth health;
    private final IntentTaskRepository tasks;
    private final RunStore runs;
    private final IntentProperties properties;
    private final Clock clock;

    @Autowired
    public ReaderReportService(ReaderHealth health, IntentTaskRepository tasks, RunStore runs,
                               IntentProperties properties) {
        this(health, tasks, runs, properties, Clock.systemUTC());
    }

    ReaderReportService(ReaderHealth health, IntentTaskRepository tasks, RunStore runs, IntentProperties properties,
                        Clock clock) {
        this.health = health;
        this.tasks = tasks;
        this.runs = runs;
        this.properties = properties;
        this.clock = clock;
    }

    /** Days asked for, kept between 1 and {@link #MAX_DAYS}. */
    public static int days(int asked) {
        return Math.max(1, Math.min(MAX_DAYS, asked));
    }

    /** The card for one tenant over the last {@code days} days (1 to 30). */
    public Map<String, Object> report(String tenant, int days) {
        Instant now = clock.instant();
        Instant from = now.minus(Duration.ofDays(days(days)));

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("reader", reader(fresh(now)));
        Map<String, Object> window = new LinkedHashMap<>();
        window.put("days", days(days));
        window.put("from", from.toString());
        window.put("to", now.toString());
        out.put("window", window);
        out.put("reads", reads(tasks.readerOutcomes(tenant, utc(from))));
        Map<String, Object> limit = new LinkedHashMap<>();
        int perMinute = properties.getCapture().getMaxNewTasksPerPersonPerMinute();
        limit.put("perMinute", perMinute > 0 ? perMinute : null);
        limit.put("hits", runs.countNoTask(tenant, from, ReaderCauses.TOO_MANY_MESSAGES));
        out.put("limit", limit);
        out.put("note", NOTE);
        out.put("cues", cues(Grammar.english()));
        return out;
    }

    /** The cue words, read-only, by group (build order step 68). */
    static Map<String, Object> cues(Grammar grammar) {
        Map<String, List<String>> lists = grammar.lists();
        List<Map<String, Object>> groups = new ArrayList<>();
        for (Map.Entry<String, List<String>> g : CUE_GROUPS) {
            List<String> words = new ArrayList<>();
            for (String list : g.getValue()) {
                for (String w : lists.getOrDefault(list, List.of())) {
                    if (!words.contains(w)) {
                        words.add(w);
                    }
                }
            }
            Map<String, Object> group = new LinkedHashMap<>();
            group.put("title", g.getKey());
            group.put("words", words);
            groups.add(group);
        }
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("language", grammar.language());
        out.put("groups", groups);
        out.put("note", CUES_NOTE);
        return out;
    }

    /**
     * The reader as last seen, checked again now when no check is recent (a gateway that runs no background jobs, or
     * one whose checks stopped).
     */
    private ReaderHealth.Snapshot fresh(Instant now) {
        ReaderHealth.Snapshot s = health.snapshot();
        long everyMs = Math.max(30_000L, 2 * properties.getCapture().getHealthCheckMs());
        if (s.state() != ReaderHealth.State.NOT_SET_UP
                && (s.checkedAt() == null || s.checkedAt().isBefore(now.minusMillis(everyMs)))) {
            return health.check();
        }
        return s;
    }

    /**
     * Build order step 76: the reader's model file, measured against the approved fingerprint. The file is named as
     * the reader named it, with its name on its own for the card.
     */
    static Map<String, Object> file(ReaderHealth.FileView f) {
        Map<String, Object> out = new LinkedHashMap<>();
        if (f == null) {
            out.put("check", "unknown");
            return out;
        }
        out.put("check", f.check().name().toLowerCase(Locale.ROOT));
        out.put("detail", f.detail());
        out.put("path", f.path());
        out.put("name", f.path() == null ? null : name(f.path()));
        out.put("approved", f.approved());
        out.put("measured", f.measured());
        out.put("measuredAt", iso(f.measuredAt()));
        out.put("bytes", f.bytes());
        return out;
    }

    /** A file's name without its folders. */
    private static String name(String path) {
        int cut = Math.max(path.lastIndexOf('/'), path.lastIndexOf('\\'));
        return cut >= 0 && cut < path.length() - 1 ? path.substring(cut + 1) : path;
    }

    static Map<String, Object> reader(ReaderHealth.Snapshot s) {
        Map<String, Object> r = new LinkedHashMap<>();
        r.put("state", s.state().name().toLowerCase(Locale.ROOT).replace('_', '-'));
        r.put("since", iso(s.since()));
        r.put("checkedAt", iso(s.checkedAt()));
        r.put("detail", s.detail());
        Map<String, Object> model = new LinkedHashMap<>();
        model.put("approved", s.approvedModel());
        model.put("running", s.runningModel());
        model.put("check", s.modelCheck().name().toLowerCase(Locale.ROOT));
        model.put("file", file(s.file()));
        r.put("model", model);
        r.put("lastSuccessAt", iso(s.lastSuccessAt()));
        if (s.lastFallbackAt() != null) {
            ReaderCauses.Reason why = ReaderCauses.reason(s.lastFallbackCause());
            Map<String, Object> last = new LinkedHashMap<>();
            last.put("at", iso(s.lastFallbackAt()));
            last.put("code", why.code());
            last.put("label", why.label());
            r.put("lastFallback", last);
        } else {
            r.put("lastFallback", null);
        }
        r.put("checkEverySeconds", s.checkEverySeconds());
        r.put("readTimeoutMs", s.readTimeoutMs());
        return r;
    }

    /**
     * The tenant's messages by outcome: rows of [outcome, count, timed count, p50, p95] (see
     * {@link IntentTaskRepository#readerOutcomes}). Reading time is for messages the reader read: a fallback's time is
     * mostly the time limit itself.
     */
    static Map<String, Object> reads(List<Object[]> rows) {
        long total = 0;
        long read = 0;
        long timed = 0;
        Double p50 = null;
        Double p95 = null;
        Map<ReaderCauses.Reason, Long> byReason = new LinkedHashMap<>();
        for (Object[] row : rows) {
            String outcome = row[0] == null ? "" : row[0].toString();
            long count = num(row[1]);
            total += count;
            if ("MODEL".equals(outcome)) {
                read += count;
                timed = num(row[2]);
                p50 = dbl(row[3]);
                p95 = dbl(row[4]);
            } else {
                byReason.merge(ReaderCauses.reason(outcome), count, Long::sum);
            }
        }
        List<Map<String, Object>> reasons = new ArrayList<>();
        for (ReaderCauses.Reason reason : ReaderCauses.REASONS) {
            Long n = byReason.get(reason);
            if (n != null && n > 0) {
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("code", reason.code());
                m.put("label", reason.label());
                m.put("count", n);
                reasons.add(m);
            }
        }
        Map<String, Object> time = new LinkedHashMap<>();
        time.put("p50Ms", timed > 0 && p50 != null ? Math.round(p50) : null);
        time.put("p95Ms", timed > 0 && p95 != null ? Math.round(p95) : null);
        time.put("of", timed);

        Map<String, Object> out = new LinkedHashMap<>();
        out.put("total", total);
        out.put("read", read);
        out.put("fellBack", total - read);
        out.put("byReason", reasons);
        out.put("readTime", time);
        return out;
    }

    private static long num(Object o) {
        return o instanceof Number n ? n.longValue() : 0L;
    }

    private static Double dbl(Object o) {
        return o instanceof Number n ? n.doubleValue() : null;
    }

    private static String iso(Instant at) {
        return at == null ? null : at.toString();
    }

    private static LocalDateTime utc(Instant at) {
        return LocalDateTime.ofEpochSecond(at.getEpochSecond(), 0, ZoneOffset.UTC);
    }
}
