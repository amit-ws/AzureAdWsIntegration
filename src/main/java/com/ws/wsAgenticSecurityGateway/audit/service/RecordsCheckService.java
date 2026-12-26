package com.ws.wsAgenticSecurityGateway.audit.service;

import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.intent.service.GrantChain;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskStatusSeal;
import lombok.extern.slf4j.Slf4j;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Isolation;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * Checks a tenant's chain of decision and approval records (engine plan, build order step 57). It walks the chain in
 * order and, for every entry, checks the entry's own seal, that it follows the one before it, and that the record it
 * names is still in the database exactly as it was written. At the end it checks the chain's end, looks for decision
 * and approval records written since the chain started that aren't in it, and checks every request the gateway
 * stopped is still stopped and every request's status still matches its seal. Read only: it changes nothing.
 *
 * <p>Plain words only in what it returns: never table or column names.
 */
@Slf4j
@Service
public class RecordsCheckService {

    /** Entries read at a time. */
    static final int BATCH = 500;
    /** The most entries one check walks; a longer chain is checked in parts, each going on from the last. */
    public static final int MAX_PER_CHECK = 200_000;
    /** The most problems described one by one; the rest are counted. */
    static final int MAX_DETAILS = 50;
    /** The most requests whose status one check reads. */
    static final int MAX_REQUESTS = 500_000;
    static final String SCHEMA = RecordChain.SCHEMA;

    /** What a check can find. */
    public enum Problem {
        /** A record differs from what was written. */
        CHANGED,
        /** A record named in the chain is gone. */
        REMOVED,
        /** An entry of the chain was changed, or doesn't follow the one before it. */
        LINK_CHANGED,
        /** An entry's key isn't available, so the entry can't be checked. */
        KEY_MISSING,
        /** Entries are missing from the chain. */
        GAP,
        /** The chain's end had been changed outside the gateway when an entry was added. */
        BREAK,
        /** The chain's end was changed outside the gateway, or its newest entries are missing. */
        END_CHANGED,
        /** Decision or approval records that aren't in the chain: written outside the gateway, or their entry removed. */
        ADDED,
        /** A request the gateway stopped is open again. */
        REOPENED,
        /** A request's status was changed outside the gateway. */
        STATUS_CHANGED,
        /**
         * A request's record of the person's answers about values to add was changed outside the gateway, or misses
         * an answer that is on record (build order step 70).
         */
        ANSWERS_CHANGED
    }

    /**
     * One problem: what, where in the chain, which record, when the record says it happened (an ISO 8601 instant in
     * UTC), and in plain words.
     */
    public record Finding(Problem problem, Long entry, String what, UUID record, String recordAt, String words) {
    }

    /**
     * What a check found. {@code next} is where a following check goes on from when the chain was longer than one
     * check walks; null when it reached the chain's end.
     */
    public record Result(String tenant, boolean started, LocalDateTime startedAt, long endEntry,
                         LocalDateTime endAt, long from, long to, long entriesChecked, Long next,
                         Map<Problem, Long> counts, List<Finding> findings, long requestsChecked) {

        /** True when nothing was found. */
        public boolean clean() {
            return counts.values().stream().allMatch(c -> c == 0);
        }

        /** How many problems were found in all. */
        public long problemCount() {
            return counts.values().stream().mapToLong(Long::longValue).sum();
        }
    }

    private final RecordChain chain;
    private final JdbcTemplate jdbc;
    private final SecretCryptoService crypto;
    private final int perCheck;

    @org.springframework.beans.factory.annotation.Autowired
    public RecordsCheckService(RecordChain chain, JdbcTemplate jdbc, SecretCryptoService crypto) {
        this(chain, jdbc, crypto, MAX_PER_CHECK);
    }

    /** With a smaller part, for tests of checks in parts. */
    RecordsCheckService(RecordChain chain, JdbcTemplate jdbc, SecretCryptoService crypto, int perCheck) {
        this.chain = chain;
        this.jdbc = jdbc;
        this.crypto = crypto;
        this.perCheck = perCheck;
    }

    /**
     * Checks the tenant's chain from entry {@code from} (1 for the whole chain), on one snapshot of the database, so
     * records written while it runs can't look like a changed chain.
     */
    @Transactional(readOnly = true, isolation = Isolation.REPEATABLE_READ, timeout = 600)
    public Result check(String tenant, long from) {
        String name = RecordChain.chainOf(tenant);
        Map<Problem, Long> counts = new EnumMap<>(Problem.class);
        for (Problem p : Problem.values()) {
            counts.put(p, 0L);
        }
        List<Finding> findings = new ArrayList<>();
        Optional<RecordChain.Head> head = chain.head(name);
        if (head.isEmpty()) {
            return new Result(name, false, null, 0, null, 0, 0, 0, null, counts, findings, 0);
        }
        long start = Math.max(1, from);
        String prevMac = null;
        boolean prevSound = false;
        if (start > 1) {
            Optional<RecordChain.Link> before = chain.link(name, start - 1);
            if (before.isPresent() && chain.checkLink(before.get()) == RecordChain.SealCheck.MATCHES) {
                prevMac = before.get().mac();
                prevSound = true;
            }
        }
        long expected = start;
        long checked = 0;
        RecordChain.Link last = null;
        RecordChain.Link first = null;
        boolean more = false;
        while (true) {
            int want = (int) Math.min(BATCH, perCheck - checked);
            if (want <= 0) {
                more = !chain.links(name, expected, 1).isEmpty();
                break;
            }
            List<RecordChain.Link> batch = chain.links(name, expected, want);
            if (batch.isEmpty()) {
                break;
            }
            Map<UUID, StoredRows.Row> ledger = StoredRows.read(jdbc, StoredRows.Table.LEDGER, ids(batch,
                    StoredRows.Table.LEDGER));
            Map<UUID, StoredRows.Row> timeline = StoredRows.read(jdbc, StoredRows.Table.TIMELINE, ids(batch,
                    StoredRows.Table.TIMELINE));
            for (RecordChain.Link l : batch) {
                if (first == null) {
                    first = l;
                }
                if (l.seq() > expected) {
                    note(counts, findings, new Finding(Problem.GAP, expected, null, null, null,
                            missingEntries(expected, l.seq() - 1)));
                    prevSound = false;
                }
                String what = RecordWords.what(l.table(), l.recordKind());
                RecordChain.SealCheck seal = chain.checkLink(l);
                if (seal == RecordChain.SealCheck.KEY_MISSING) {
                    note(counts, findings, new Finding(Problem.KEY_MISSING, l.seq(), what, l.recordId(),
                            RecordWords.instantOf(l.recordAt()), "Entry " + l.seq() + " can't be checked: the key that sealed it isn't "
                            + "available to this gateway."));
                } else if (seal == RecordChain.SealCheck.CHANGED) {
                    note(counts, findings, new Finding(Problem.LINK_CHANGED, l.seq(), what, l.recordId(),
                            RecordWords.instantOf(l.recordAt()), "The chain entry for " + lower(what) + RecordWords.from(l.recordAt())
                            + " was changed."));
                } else if (prevSound && !prevMac.equals(l.prevMac())) {
                    note(counts, findings, new Finding(Problem.LINK_CHANGED, l.seq(), what, l.recordId(),
                            RecordWords.instantOf(l.recordAt()), "Entry " + l.seq() + " no longer follows the entry before it: entries "
                            + "were replaced."));
                }
                if (l.afterBreak() && seal == RecordChain.SealCheck.MATCHES) {
                    note(counts, findings, new Finding(Problem.BREAK, l.seq(), null, null, null,
                            "When entry " + l.seq() + " was added, the chain's end had been changed outside the "
                            + "gateway: records just before it may have been removed."));
                }
                StoredRows.Row row = l.table() == StoredRows.Table.LEDGER ? ledger.get(l.recordId())
                        : l.table() == StoredRows.Table.TIMELINE ? timeline.get(l.recordId()) : null;
                if (seal == RecordChain.SealCheck.CHANGED) {
                    // A changed entry can't vouch for its record: the entry is the problem found.
                } else if (l.table() != null && row == null) {
                    note(counts, findings, new Finding(Problem.REMOVED, l.seq(), what, l.recordId(),
                            RecordWords.instantOf(l.recordAt()),
                            what + RecordWords.from(l.recordAt()) + " was removed."));
                } else if (row != null && !row.hash().equals(l.recordHash())) {
                    note(counts, findings, new Finding(Problem.CHANGED, l.seq(), what, l.recordId(),
                            RecordWords.instantOf(l.recordAt()),
                            what + RecordWords.from(l.recordAt()) + " was changed after it was written."));
                }
                prevMac = l.mac();
                prevSound = seal == RecordChain.SealCheck.MATCHES;
                expected = l.seq() + 1;
                last = l;
                checked++;
            }
        }
        RecordChain.Head h = head.get();
        long requests = 0;
        if (!more) {
            boolean sealed = chain.headSealed(h);
            long lastSeq = last != null ? last.seq() : start - 1;
            if (!sealed) {
                note(counts, findings, new Finding(Problem.END_CHANGED, null, null, null, null,
                        "The chain's end was changed outside the gateway."));
            } else if (h.lastSeq() > lastSeq) {
                note(counts, findings, new Finding(Problem.END_CHANGED, null, null, null, null,
                        h.lastSeq() - lastSeq == 1 ? "The chain's newest entry (" + h.lastSeq() + ") is missing: "
                                + "the newest record may have been removed."
                                : "The chain's newest entries (" + (lastSeq + 1) + " to " + h.lastSeq() + ") are "
                                + "missing: the newest records may have been removed."));
            } else if (last != null && (h.lastSeq() != last.seq() || !h.lastMac().equals(last.mac()))) {
                note(counts, findings, new Finding(Problem.END_CHANGED, null, null, null, null,
                        "The chain's end doesn't match its last entry: entries were replaced."));
            }
            addedOutside(name, counts, findings);
            requests = requests(name, counts, findings);
            answers(name, counts, findings);
        }
        LocalDateTime startedAt = h.startedAt();
        long to = last != null ? last.seq() : Math.max(0, start - 1);
        return new Result(name, true, startedAt, h.lastSeq(), h.updatedAt(), start, to, checked,
                more && last != null ? last.seq() + 1 : null, counts, findings, requests);
    }

    /**
     * Decision and approval records written since the chain started that aren't in it: written outside the gateway.
     * "Since" is in the records' own clock, from the first entries' records.
     */
    void addedOutside(String name, Map<Problem, Long> counts, List<Finding> findings) {
        Optional<LocalDateTime> since = chainStartInRecordTime(name);
        if (since.isEmpty()) {
            return;
        }
        boolean system = "system".equals(name);
        String tenantMatch = system ? "(r.ws_tenant_name = ? or r.ws_tenant_name is null)" : "r.ws_tenant_name = ?";
        String ledgerWhere = " from " + SCHEMA + ".pdp_audit_log r where " + tenantMatch + " and r.\"timestamp\" >= ? "
                + "and not exists (select 1 from " + SCHEMA + ".audit_chain_link l where l.record_table = 'LEDGER' "
                + "and l.record_id = r.id)";
        String timelineWhere = " from " + SCHEMA + ".gateway_audit_log r where " + tenantMatch
                + " and r.\"timestamp\" >= ? and (r.event_type = 'PDP_DECISION_RENDERED' or r.event_type like "
                + "'INTENT\\_%') and not exists (select 1 from " + SCHEMA + ".audit_chain_link l where "
                + "l.record_table = 'TIMELINE' and l.record_id = r.id)";
        for (Object[] part : new Object[][]{{StoredRows.Table.LEDGER, ledgerWhere},
                {StoredRows.Table.TIMELINE, timelineWhere}}) {
            StoredRows.Table table = (StoredRows.Table) part[0];
            String where = (String) part[1];
            Long n = jdbc.queryForObject("select count(*)" + where, Long.class, name, since.get());
            if (n == null || n == 0) {
                continue;
            }
            counts.merge(Problem.ADDED, n, Long::sum);
            List<Finding> examples = jdbc.query("select r.id, r.event_type, r.\"timestamp\"" + where
                            + " order by r.\"timestamp\" limit " + MAX_DETAILS,
                    (rs, i) -> {
                        String what = RecordWords.what(table, rs.getString("event_type"));
                        LocalDateTime at = rs.getObject("timestamp", LocalDateTime.class);
                        String recordAt = at == null ? "" : StoredRows.MICROS.format(at);
                        return new Finding(Problem.ADDED, null, what, rs.getObject("id", UUID.class),
                                RecordWords.instantOf(recordAt),
                                what + RecordWords.from(recordAt) + " isn't in the chain: it was written outside "
                                        + "the gateway, or its chain entry was removed.");
                    }, name, since.get());
            for (Finding f : examples) {
                if (findings.size() < MAX_DETAILS) {
                    findings.add(f);
                }
            }
        }
    }

    /**
     * Every request the gateway stopped (its stop is on record) must still be stopped, and every request's status must
     * still match its seal. Returns how many requests were read.
     */
    long requests(String name, Map<Problem, Long> counts, List<Finding> findings) {
        boolean system = "system".equals(name);
        String tenantMatch = system ? "(g.ws_tenant_name = ? or g.ws_tenant_name is null)" : "g.ws_tenant_name = ?";
        Set<UUID> stopped = new HashSet<>();
        jdbc.query("select distinct g.request_payload ->> 'taskId' as task from " + SCHEMA + ".gateway_audit_log g "
                + "where g.event_type = 'INTENT_TASK_STOPPED' and " + tenantMatch, rs -> {
                    UUID id = uuid(rs.getString("task"));
                    if (id != null) {
                        stopped.add(id);
                    }
                }, name);
        long[] read = {0};
        String taskTenant = system ? "(t.ws_tenant_name = ? or t.ws_tenant_name is null)" : "t.ws_tenant_name = ?";
        jdbc.query(con -> {
            var ps = con.prepareStatement("select t.id, t.task_s256, t.status, t.status_reason, t.status_changed_at, "
                    + "t.status_seal, t.status_key_id, t.created_at from " + SCHEMA + ".intent_task t where "
                    + taskTenant + " order by t.created_at limit " + MAX_REQUESTS);
            ps.setString(1, name);
            ps.setFetchSize(1000);
            return ps;
        }, rs -> {
            read[0]++;
            UUID id = rs.getObject("id", UUID.class);
            String status = rs.getString("status");
            LocalDateTime changedAt = rs.getObject("status_changed_at", LocalDateTime.class);
            LocalDateTime created = rs.getObject("created_at", LocalDateTime.class);
            String madeAt = created == null ? "" : StoredRows.MICROS.format(created);
            boolean sealOk = TaskStatusSeal.matches(crypto, rs.getString("status_key_id"), rs.getString("status_seal"),
                    id, rs.getString("task_s256"), status, rs.getString("status_reason"), changedAt);
            if (stopped.contains(id) && "ACTIVE".equals(status)) {
                note(counts, findings, new Finding(Problem.REOPENED, null, "A request", id,
                        RecordWords.instantOf(madeAt, ZoneOffset.UTC),
                        "A request made " + RecordWords.atUtc(madeAt) + " was stopped by the gateway and is open "
                                + "again: its status was changed outside the gateway."));
            } else if (!sealOk) {
                note(counts, findings, new Finding(Problem.STATUS_CHANGED, null, "A request", id,
                        RecordWords.instantOf(madeAt, ZoneOffset.UTC),
                        "The status of a request made " + RecordWords.atUtc(madeAt) + " was changed outside the "
                                + "gateway."));
            }
        });
        return read[0];
    }

    /**
     * Every request's record of the person's answers about values to add (build order step 70) and about its plan
     * (step 114) must check out, and must hold each such answer on record (the answers' own records, in the chain
     * checked above) as recorded.
     */
    void answers(String name, Map<Problem, Long> counts, List<Finding> findings) {
        boolean system = "system".equals(name);
        String auditTenant = system ? "(g.ws_tenant_name = ? or g.ws_tenant_name is null)" : "g.ws_tenant_name = ?";
        Map<UUID, Map<UUID, GrantChain.Answer>> onRecord = new HashMap<>();
        jdbc.query("select g.request_payload ->> 'taskId' as task, g.request_payload ->> 'holdId' as hold, "
                + "g.request_payload ->> 'answer' as answer from " + SCHEMA + ".gateway_audit_log g where "
                + "g.event_type = 'INTENT_HOLD_ANSWERED' and g.request_payload ->> 'kind' in ('ADD', 'PLAN') and "
                + auditTenant,
                rs -> {
                    UUID task = uuid(rs.getString("task"));
                    UUID hold = uuid(rs.getString("hold"));
                    String answer = rs.getString("answer");
                    GrantChain.Answer a = "APPROVE".equals(answer) ? GrantChain.Answer.ADDED
                            : "REJECT".equals(answer) ? GrantChain.Answer.NOT_ADDED : null;
                    if (task != null && hold != null && a != null) {
                        onRecord.computeIfAbsent(task, k -> new HashMap<>()).put(hold, a);
                    }
                }, name);
        String taskTenant = system ? "(t.ws_tenant_name = ? or t.ws_tenant_name is null)" : "t.ws_tenant_name = ?";
        RequestAnswers[] current = {null};
        jdbc.query(con -> {
            // The same requests the status check reads (its first MAX_REQUESTS), each with its values to add and plan.
            var ps = con.prepareStatement("select t.id, t.key_id, t.created_at, t.grants_count, t.grants_head, "
                    + "t.grants_seal, h.id as hold_id, h.add_key, h.status, h.grant_seq, h.grant_answer, h.grant_at, "
                    + "h.grant_link from (select t.id, t.key_id, t.created_at, t.grants_count, t.grants_head, "
                    + "t.grants_seal from " + SCHEMA + ".intent_task t where " + taskTenant + " order by t.created_at "
                    + "limit " + MAX_REQUESTS + ") t left join " + SCHEMA + ".intent_hold h on h.task_id = t.id and "
                    + "h.kind in ('ADD', 'PLAN') order by t.created_at, t.id, h.created_at, h.id");
            ps.setString(1, name);
            ps.setFetchSize(1000);
            return ps;
        }, rs -> {
            UUID id = rs.getObject("id", UUID.class);
            if (current[0] == null || !current[0].id().equals(id)) {
                if (current[0] != null) {
                    checkAnswers(current[0], onRecord, counts, findings);
                }
                LocalDateTime created = rs.getObject("created_at", LocalDateTime.class);
                current[0] = new RequestAnswers(id, rs.getString("key_id"),
                        created == null ? "" : StoredRows.MICROS.format(created),
                        new GrantChain.End(rs.getObject("grants_count", Integer.class), rs.getString("grants_head"),
                                rs.getString("grants_seal")), new ArrayList<>());
            }
            UUID hold = rs.getObject("hold_id", UUID.class);
            if (hold != null) {
                current[0].rows().add(new GrantChain.Row(hold, rs.getString("add_key"), rs.getString("status"),
                        rs.getObject("grant_seq", Integer.class), rs.getString("grant_answer"),
                        rs.getObject("grant_at", LocalDateTime.class), rs.getString("grant_link")));
            }
        });
        if (current[0] != null) {
            checkAnswers(current[0], onRecord, counts, findings);
        }
    }

    /** What a request's record of answers holds: its values to add, and its plan (build order step 114). */
    private static final String ANSWERS_RECORD = "The record of the person's answers in a request made ";

    /** One request's record of answers, as read. */
    private record RequestAnswers(UUID id, String keyId, String madeAt, GrantChain.End end,
                                  List<GrantChain.Row> rows) {
    }

    private void checkAnswers(RequestAnswers r, Map<UUID, Map<UUID, GrantChain.Answer>> onRecord,
                              Map<Problem, Long> counts, List<Finding> findings) {
        GrantChain.Check c = GrantChain.check(crypto, r.keyId(), r.id(), r.end(), r.rows());
        String when = RecordWords.instantOf(r.madeAt(), ZoneOffset.UTC);
        if (c.state() == GrantChain.State.KEY_UNAVAILABLE) {
            note(counts, findings, new Finding(Problem.KEY_MISSING, null, "A request", r.id(), when,
                    ANSWERS_RECORD + RecordWords.atUtc(r.madeAt()) + " can't be checked: its key isn't available."));
            return;
        }
        boolean holdsRecorded = c.intact() && onRecord.getOrDefault(r.id(), Map.of()).entrySet().stream()
                .allMatch(e -> c.answers().get(e.getKey()) == e.getValue());
        if (!holdsRecorded) {
            note(counts, findings, new Finding(Problem.ANSWERS_CHANGED, null, "A request", r.id(), when,
                    ANSWERS_RECORD + RecordWords.atUtc(r.madeAt()) + " was changed outside the gateway."));
        }
    }

    /** When the chain's first records happened, in the records' own clock (the earliest of its first entries). */
    Optional<LocalDateTime> chainStartInRecordTime(String name) {
        LocalDateTime earliest = null;
        for (RecordChain.Link l : chain.links(name, 1, 100)) {
            try {
                LocalDateTime t = LocalDateTime.parse(l.recordAt(), StoredRows.MICROS);
                earliest = earliest == null || t.isBefore(earliest) ? t : earliest;
            } catch (DateTimeParseException e) {
                // an entry with no time (or a changed one) doesn't set the start
            }
        }
        return Optional.ofNullable(earliest);
    }

    private static void note(Map<Problem, Long> counts, List<Finding> findings, Finding f) {
        counts.merge(f.problem(), 1L, Long::sum);
        if (findings.size() < MAX_DETAILS) {
            findings.add(f);
        }
    }

    private static List<UUID> ids(List<RecordChain.Link> batch, StoredRows.Table table) {
        return batch.stream().filter(l -> l.table() == table && l.recordId() != null)
                .map(RecordChain.Link::recordId).distinct().toList();
    }

    private static String missingEntries(long from, long to) {
        return from == to ? "Chain entry " + from + " is missing: the record it stood for may have been removed."
                : "Chain entries " + from + " to " + to + " are missing: the records they stood for may have been "
                + "removed.";
    }

    private static String lower(String what) {
        return what == null || what.isEmpty() ? "a record"
                : Character.toLowerCase(what.charAt(0)) + what.substring(1);
    }

    private static UUID uuid(String text) {
        try {
            return text == null ? null : UUID.fromString(text.strip());
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    /** The chain's start and end times as ISO instants, for the page (the chain keeps them in UTC). */
    public static String instant(LocalDateTime utc) {
        return utc == null ? null : utc.toInstant(ZoneOffset.UTC).toString();
    }
}
