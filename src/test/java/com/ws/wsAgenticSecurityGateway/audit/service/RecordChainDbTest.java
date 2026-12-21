package com.ws.wsAgenticSecurityGateway.audit.service;

import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.common.crypto.SecretCryptoService;
import com.ws.wsAgenticSecurityGateway.intent.entity.IntentTaskEntity;
import com.ws.wsAgenticSecurityGateway.intent.repository.IntentTaskRepository;
import com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskStatusSeal;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskStore;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static com.ws.wsAgenticSecurityGateway.audit.service.RecordsCheckService.Problem.ADDED;
import static com.ws.wsAgenticSecurityGateway.audit.service.RecordsCheckService.Problem.BREAK;
import static com.ws.wsAgenticSecurityGateway.audit.service.RecordsCheckService.Problem.CHANGED;
import static com.ws.wsAgenticSecurityGateway.audit.service.RecordsCheckService.Problem.END_CHANGED;
import static com.ws.wsAgenticSecurityGateway.audit.service.RecordsCheckService.Problem.GAP;
import static com.ws.wsAgenticSecurityGateway.audit.service.RecordsCheckService.Problem.KEY_MISSING;
import static com.ws.wsAgenticSecurityGateway.audit.service.RecordsCheckService.Problem.LINK_CHANGED;
import static com.ws.wsAgenticSecurityGateway.audit.service.RecordsCheckService.Problem.REMOVED;
import static com.ws.wsAgenticSecurityGateway.audit.service.RecordsCheckService.Problem.REOPENED;
import static com.ws.wsAgenticSecurityGateway.audit.service.RecordsCheckService.Problem.STATUS_CHANGED;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.within;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Build order step 57 against a real database: decisions and intent records are chained per tenant as they are
 * written, in the same transaction, and Check records finds every kind of change made to them outside the gateway: a
 * record changed or removed, a chain entry changed or taken out, the chain's end changed or its newest entries removed,
 * records added by hand, and a stopped request opened again.
 */
@ThrowawayDatabaseTest
class RecordChainDbTest {

    private static final String S = "ws_agentic_security.";

    @Autowired
    private GatewayAuditLogRepository timeline;

    @Autowired
    private PdpAuditLogRepository ledger;

    @Autowired
    private JdbcTemplate jdbc;

    @Autowired
    private PlatformTransactionManager transactions;

    @Autowired
    private RecordChain chain;

    @Autowired
    private RecordsCheckService checks;

    @Autowired
    private SecretCryptoService crypto;

    @Autowired
    private IntentTaskRepository tasks;

    @Autowired
    private TaskStore taskStore;

    private final String tenant = "test-chain-" + UUID.randomUUID();
    private final AuditGapTracker gaps = new AuditGapTracker();

    @AfterEach
    void cleanUp() {
        jdbc.execute("drop trigger if exists test_chain_end_held on " + S + "audit_chain_head");
        TenantContext.clear();
    }

    /** The audit service as the gateway wires it, chain included. */
    private GatewayAuditService audit() {
        GatewayAuditService a = new GatewayAuditService(timeline, ledger);
        a.setGapTracker(gaps);
        a.setMustWriteRecords(new MustWriteRecords(transactions, gaps, Duration.ofSeconds(5)));
        a.setRecordChain(chain);
        return a;
    }

    /** One decision for the tenant: its ledger row and its timeline row. Returns its correlation id. */
    private String decide(GatewayAuditService a, String forTenant) {
        String corr = "corr-" + UUID.randomUUID();
        TenantContext.set(forTenant);
        try {
            a.recordPdpDecisionNow(AuditGapTracker.Reason.STEP_REFUSED, corr, "session-1", "advisor",
                    "broker_place_order", "toolCall", "ALLOW", "allow-orders", "matched", "broker",
                    Map.of("symbol", "MSFT", "quantity", 3, "limit", 412.5), 2L, "req-1", "advisor",
                    LocalDateTime.now(), 1, null);
        } finally {
            TenantContext.clear();
        }
        return corr;
    }

    private UUID ledgerId(String corr) {
        return jdbc.queryForObject("select id from " + S + "pdp_audit_log where correlation_id = ?", UUID.class, corr);
    }

    private UUID timelineId(String corr) {
        return jdbc.queryForObject("select id from " + S + "gateway_audit_log where correlation_id = ? and "
                + "event_type = 'PDP_DECISION_RENDERED'", UUID.class, corr);
    }

    private RecordsCheckService.Result check() {
        return checks.check(tenant, 1);
    }

    @Test
    @DisplayName("each decision's two records are added to the tenant's chain as they are written: in order, each "
            + "entry following the one before it, naming the record as stored, the end sealed; the check is clean")
    void chainedAsWritten() {
        GatewayAuditService a = audit();
        String first = decide(a, tenant);
        decide(a, tenant);
        // Records outside the decision trail (keys made or rotated) aren't chained, and aren't counted as outside it.
        a.auditSigningKeyRotated(tenant, "ek-20261220-made0001", null, "sub-1", "Gateway Admin", "First key", "req-1");
        a.auditGatewayKeyRotated(tenant, "dk-20261220-made0001", null, "sub-1", "Gateway Admin", "First key", "req-2");
        assertThat(jdbc.queryForObject("select count(*) from " + S + "gateway_audit_log where ws_tenant_name = ? and "
                + "event_type in ('REPORT_SIGNING_KEY_ROTATED', 'GATEWAY_KEY_ROTATED')", Long.class, tenant))
                .isEqualTo(2);

        List<RecordChain.Link> links = chain.links(tenant, 1, 10);
        assertThat(links).extracting(RecordChain.Link::seq).containsExactly(1L, 2L, 3L, 4L);
        assertThat(links).extracting(RecordChain.Link::table).containsExactly(StoredRows.Table.LEDGER,
                StoredRows.Table.TIMELINE, StoredRows.Table.LEDGER, StoredRows.Table.TIMELINE);
        assertThat(links.get(0).prevMac()).isEmpty();
        for (int i = 1; i < links.size(); i++) {
            assertThat(links.get(i).prevMac()).isEqualTo(links.get(i - 1).mac());
        }
        assertThat(links).allSatisfy(l -> {
            assertThat(chain.checkLink(l)).isEqualTo(RecordChain.SealCheck.MATCHES);
            assertThat(l.afterBreak()).isFalse();
            assertThat(l.keyId()).isEqualTo(crypto.activeKeyId(tenant));
        });
        UUID id = ledgerId(first);
        assertThat(links.get(0).recordId()).isEqualTo(id);
        assertThat(links.get(0).recordHash()).isEqualTo(
                StoredRows.read(jdbc, StoredRows.Table.LEDGER, List.of(id)).get(id).hash());
        assertThat(links.get(1).recordId()).isEqualTo(timelineId(first));
        assertThat(links.get(1).recordKind()).isEqualTo("PDP_DECISION_RENDERED");

        RecordChain.Head head = chain.head(tenant).orElseThrow();
        assertThat(head.lastSeq()).isEqualTo(4);
        assertThat(head.lastMac()).isEqualTo(links.get(3).mac());
        assertThat(chain.headSealed(head)).isTrue();
        assertThat(head.startedAt()).isNotNull();

        RecordsCheckService.Result r = check();
        assertThat(r.clean()).isTrue();
        assertThat(r.started()).isTrue();
        assertThat(r.entriesChecked()).isEqualTo(4);
        assertThat(r.from()).isEqualTo(1);
        assertThat(r.to()).isEqualTo(4);
        assertThat(r.next()).isNull();
        assertThat(r.endEntry()).isEqualTo(4);
    }

    @Test
    @DisplayName("a tenant with no chained record yet: the check says the chain hasn't started")
    void notStarted() {
        RecordsCheckService.Result r = check();
        assertThat(r.started()).isFalse();
        assertThat(r.clean()).isTrue();
        assertThat(r.entriesChecked()).isZero();
    }

    @Test
    @DisplayName("a decision changed by hand is found, by its place and time; put back exactly, the check is clean "
            + "again (the fingerprint is of the record as stored)")
    void changedRecordFound() {
        GatewayAuditService a = audit();
        decide(a, tenant);
        String corr = decide(a, tenant);
        String subject = jdbc.queryForObject("select pdp_subject from " + S + "pdp_audit_log where correlation_id = ?",
                String.class, corr);

        jdbc.update("update " + S + "pdp_audit_log set pdp_subject = 'someone-else' where correlation_id = ?", corr);
        RecordsCheckService.Result r = check();
        assertThat(r.counts().get(CHANGED)).isEqualTo(1);
        assertThat(r.problemCount()).isEqualTo(1);
        assertThat(r.findings()).singleElement().satisfies(f -> {
            assertThat(f.problem()).isEqualTo(CHANGED);
            assertThat(f.entry()).isEqualTo(3L);
            assertThat(f.record()).isEqualTo(ledgerId(corr));
            assertThat(f.words()).startsWith("A decision from ").endsWith(" was changed after it was written.");
            // When the record says it happened: an instant in UTC, in the answer and in the words alike.
            Instant at = Instant.parse(f.recordAt());
            assertThat(at).isCloseTo(Instant.now(), within(10, ChronoUnit.MINUTES));
            assertThat(f.words()).isEqualTo("A decision from " + DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss")
                    .format(at.atOffset(ZoneOffset.UTC)) + " UTC was changed after it was written.");
        });

        jdbc.update("update " + S + "pdp_audit_log set pdp_subject = ? where correlation_id = ?", subject, corr);
        assertThat(check().clean()).isTrue();

        // A JSON value of the timeline record, changed in place, is found too.
        jdbc.update("update " + S + "gateway_audit_log set request_payload = jsonb_set(coalesce("
                + "request_payload, '{}'::jsonb), '{x}', '1') where id = ?", timelineId(corr));
        assertThat(check().counts().get(CHANGED)).isEqualTo(1);
    }

    @Test
    @DisplayName("a record removed by hand is found")
    void removedRecordFound() {
        GatewayAuditService a = audit();
        String corr = decide(a, tenant);
        jdbc.update("delete from " + S + "gateway_audit_log where id = ?", timelineId(corr));
        RecordsCheckService.Result r = check();
        assertThat(r.counts().get(REMOVED)).isEqualTo(1);
        assertThat(r.findings()).singleElement().satisfies(f -> assertThat(f.words())
                .startsWith("A decision's Audit Log entry from ").endsWith(" was removed."));
    }

    @Test
    @DisplayName("a chain entry changed by hand is found once (a changed entry can't vouch for its record); an entry "
            + "whose key isn't available is said to be uncheckable, not changed")
    void entryChangedFound() {
        GatewayAuditService a = audit();
        decide(a, tenant);
        decide(a, tenant);
        jdbc.update("update " + S + "audit_chain_link set record_hash = 'AAAA' where tenant = ? and seq = 2", tenant);
        RecordsCheckService.Result r = check();
        assertThat(r.counts().get(LINK_CHANGED)).isEqualTo(1);
        assertThat(r.problemCount()).isEqualTo(1);

        jdbc.update("update " + S + "audit_chain_link set key_id = 'dk-20990101-missing0' where tenant = ? and seq = 4",
                tenant);
        r = check();
        assertThat(r.counts().get(KEY_MISSING)).isEqualTo(1);
        assertThat(r.counts().get(LINK_CHANGED)).isEqualTo(1);
    }

    @Test
    @DisplayName("entries taken out of the chain are found as a gap; the records they stood for are named as not in "
            + "the chain")
    void gapFound() {
        GatewayAuditService a = audit();
        decide(a, tenant);
        decide(a, tenant);
        decide(a, tenant);
        jdbc.update("delete from " + S + "audit_chain_link where tenant = ? and seq in (3, 4)", tenant);
        RecordsCheckService.Result r = check();
        assertThat(r.counts().get(GAP)).isEqualTo(1);
        assertThat(r.counts().get(LINK_CHANGED)).isZero();
        assertThat(r.counts().get(ADDED)).isEqualTo(2);
        assertThat(r.findings()).filteredOn(f -> f.problem() == GAP).singleElement()
                .satisfies(f -> assertThat(f.words()).startsWith("Chain entries 3 to 4 are missing"));
        assertThat(r.findings()).filteredOn(f -> f.problem() == ADDED).allSatisfy(f -> assertThat(f.words())
                .contains(" isn't in the chain: it was written outside the gateway, or its chain entry was removed."));
    }

    @Test
    @DisplayName("an entry replaced by one sealed for another place is found: it no longer follows the entry before it")
    void entryReplacedFound() {
        GatewayAuditService a = audit();
        decide(a, tenant);
        decide(a, tenant);
        // Entry 3 made to follow entry 1 instead of entry 2: its own seal no longer matches.
        String firstMac = chain.link(tenant, 1).orElseThrow().mac();
        jdbc.update("update " + S + "audit_chain_link set prev_mac = ? where tenant = ? and seq = 3", firstMac, tenant);
        assertThat(check().counts().get(LINK_CHANGED)).isEqualTo(1);
    }

    @Test
    @DisplayName("the chain's newest entry taken out is found from the sealed end")
    void tailRemovedFound() {
        GatewayAuditService a = audit();
        decide(a, tenant);
        decide(a, tenant);
        jdbc.update("delete from " + S + "audit_chain_link where tenant = ? and seq = 4", tenant);
        RecordsCheckService.Result r = check();
        assertThat(r.counts().get(END_CHANGED)).isEqualTo(1);
        assertThat(r.findings()).filteredOn(f -> f.problem() == END_CHANGED).singleElement()
                .satisfies(f -> assertThat(f.words()).startsWith("The chain's newest entry (4) is missing"));
    }

    @Test
    @DisplayName("the newest entries and their records taken out, and the chain's end rewritten to match what is left: "
            + "only the end's seal shows it; the next record is marked, so the removal stays on record")
    void tailAndRecordsRemovedEndRewritten() {
        GatewayAuditService a = audit();
        decide(a, tenant);
        decide(a, tenant);
        RecordChain.Link second = chain.link(tenant, 2).orElseThrow();
        for (long seq = 3; seq <= 4; seq++) {
            RecordChain.Link gone = chain.link(tenant, seq).orElseThrow();
            jdbc.update("delete from " + S + (gone.table() == StoredRows.Table.LEDGER ? "pdp_audit_log"
                    : "gateway_audit_log") + " where id = ?", gone.recordId());
        }
        jdbc.update("delete from " + S + "audit_chain_link where tenant = ? and seq > 2", tenant);
        jdbc.update("update " + S + "audit_chain_head set last_seq = 2, last_mac = ? where tenant = ?", second.mac(),
                tenant);
        RecordsCheckService.Result before = check();
        assertThat(before.counts().get(END_CHANGED)).isEqualTo(1);
        assertThat(before.problemCount()).isEqualTo(1);

        decide(a, tenant);
        List<RecordChain.Link> links = chain.links(tenant, 1, 10);
        assertThat(links).extracting(RecordChain.Link::seq).containsExactly(1L, 2L, 3L, 4L);
        assertThat(links.get(2).afterBreak()).isTrue();
        assertThat(links.get(3).afterBreak()).isFalse();
        RecordsCheckService.Result r = check();
        assertThat(r.counts().get(BREAK)).isEqualTo(1);
        assertThat(r.counts().get(END_CHANGED)).isZero();
        assertThat(r.problemCount()).isEqualTo(1);
    }

    @Test
    @DisplayName("the chain's end changed by hand is found; the next record goes on from the last entry, marked, so the "
            + "change stays on record after the end is sealed again")
    void endChangedThenBreakKept() {
        GatewayAuditService a = audit();
        decide(a, tenant);
        decide(a, tenant);
        RecordChain.Link second = chain.link(tenant, 2).orElseThrow();
        jdbc.update("update " + S + "audit_chain_head set last_seq = 2, last_mac = ? where tenant = ?", second.mac(),
                tenant);
        assertThat(check().counts().get(END_CHANGED)).isEqualTo(1);

        decide(a, tenant);
        List<RecordChain.Link> links = chain.links(tenant, 1, 10);
        assertThat(links).extracting(RecordChain.Link::seq).containsExactly(1L, 2L, 3L, 4L, 5L, 6L);
        assertThat(links.get(4).afterBreak()).isTrue();
        assertThat(links.get(4).prevMac()).isEqualTo(links.get(3).mac());
        assertThat(links.get(5).afterBreak()).isFalse();
        RecordsCheckService.Result r = check();
        assertThat(r.counts().get(END_CHANGED)).isZero();
        assertThat(r.counts().get(BREAK)).isEqualTo(1);
        assertThat(r.clean()).isFalse();
    }

    @Test
    @DisplayName("decision and intent records inserted by hand since the chain started are found; other kinds of "
            + "record, and other tenants' records, aren't")
    void addedOutsideFound() {
        GatewayAuditService a = audit();
        String corr = decide(a, tenant);
        String other = "test-chain-" + UUID.randomUUID();
        String otherCorr = decide(a, other);
        copy("pdp_audit_log", "correlation_id = '" + corr + "'", null);
        copy("gateway_audit_log", "id = '" + timelineId(corr) + "'", "INTENT_TASK_STOPPED");
        copy("gateway_audit_log", "id = '" + timelineId(corr) + "'", "SERVER_TOOL_INVOCATION");
        copy("pdp_audit_log", "correlation_id = '" + otherCorr + "'", null);

        RecordsCheckService.Result r = check();
        assertThat(r.counts().get(ADDED)).isEqualTo(2);
        assertThat(r.findings()).extracting(RecordsCheckService.Finding::what)
                .containsExactlyInAnyOrder("A decision", "A request's stop");
        assertThat(checks.check(other, 1).counts().get(ADDED)).isEqualTo(1);
    }

    /** Copies a stored record under a new id, as someone writing to the database by hand would. */
    private void copy(String table, String where, String kind) {
        String extra = kind == null ? "" : ", 'event_type', '" + kind + "'";
        jdbc.update("insert into " + S + table + " select (jsonb_populate_record(null::" + S + table + ", to_jsonb(r) "
                + "|| jsonb_build_object('id', gen_random_uuid()" + extra + "))).* from " + S + table + " r where "
                + where);
    }

    @Test
    @DisplayName("a record and its chain entry are kept together or not at all: when the chain's end can't be moved "
            + "on, the decision isn't kept either, and the next one follows on with no gap")
    void keptTogetherOrNotAtAll() {
        GatewayAuditService a = audit();
        decide(a, tenant);
        jdbc.execute("create or replace function " + S + "test_chain_end_held() returns trigger as $$ begin raise "
                + "exception 'chain end held'; end $$ language plpgsql");
        jdbc.execute("create trigger test_chain_end_held before update on " + S + "audit_chain_head for each row "
                + "when (old.tenant = '" + tenant + "') execute function " + S + "test_chain_end_held()");
        String lost = "corr-" + UUID.randomUUID();
        TenantContext.set(tenant);
        assertThatThrownBy(() -> a.recordPdpDecisionNow(AuditGapTracker.Reason.STEP_REFUSED, lost, "session-1",
                "advisor", "broker_place_order", "toolCall", "ALLOW", "allow-orders", "matched", "broker", Map.of(),
                2L, "req-1", "advisor", LocalDateTime.now(), 1, null)).isInstanceOf(RecordNotSavedException.class);
        TenantContext.clear();
        assertThat(jdbc.queryForObject("select count(*) from " + S + "pdp_audit_log where correlation_id = ?",
                Integer.class, lost)).isZero();
        assertThat(chain.links(tenant, 1, 10)).hasSize(2);

        jdbc.execute("drop trigger test_chain_end_held on " + S + "audit_chain_head");
        decide(a, tenant);
        assertThat(chain.links(tenant, 1, 10)).extracting(RecordChain.Link::seq).containsExactly(1L, 2L, 3L, 4L);
        assertThat(check().clean()).isTrue();
    }

    @Test
    @DisplayName("records written at the same time from many threads make one unbroken chain")
    void concurrentWriters() throws Exception {
        GatewayAuditService a = audit();
        ExecutorService pool = Executors.newFixedThreadPool(6);
        try {
            List<Future<?>> done = new ArrayList<>();
            for (int t = 0; t < 6; t++) {
                done.add(pool.submit(() -> {
                    for (int i = 0; i < 8; i++) {
                        decide(a, tenant);
                    }
                }));
            }
            for (Future<?> f : done) {
                f.get(120, TimeUnit.SECONDS);
            }
        } finally {
            pool.shutdownNow();
        }
        List<RecordChain.Link> links = chain.links(tenant, 1, 200);
        assertThat(links).hasSize(96);
        for (int i = 0; i < links.size(); i++) {
            assertThat(links.get(i).seq()).isEqualTo(i + 1);
            if (i > 0) {
                assertThat(links.get(i).prevMac()).isEqualTo(links.get(i - 1).mac());
            }
        }
        assertThat(check().clean()).isTrue();
    }

    @Test
    @DisplayName("a long chain is checked in parts, each going on from the last; a problem is found in its part")
    void checkedInParts() {
        GatewayAuditService a = audit();
        decide(a, tenant);
        decide(a, tenant);
        decide(a, tenant);
        jdbc.update("update " + S + "audit_chain_link set record_kind = 'X' where tenant = ? and seq = 2", tenant);
        RecordsCheckService small = new RecordsCheckService(chain, jdbc, crypto, 4);
        RecordsCheckService.Result first = small.check(tenant, 1);
        assertThat(first.entriesChecked()).isEqualTo(4);
        assertThat(first.from()).isEqualTo(1);
        assertThat(first.to()).isEqualTo(4);
        assertThat(first.next()).isEqualTo(5L);
        assertThat(first.counts().get(LINK_CHANGED)).isEqualTo(1);
        assertThat(first.requestsChecked()).isZero(); // the end and the requests are checked with the last part

        RecordsCheckService.Result rest = small.check(tenant, first.next());
        assertThat(rest.entriesChecked()).isEqualTo(2);
        assertThat(rest.from()).isEqualTo(5);
        assertThat(rest.next()).isNull();
        assertThat(rest.clean()).isTrue();
    }

    @Test
    @DisplayName("a stopped request set open again by hand, or whose status was changed, is found; a request stopped "
            + "by the gateway checks out")
    void requestsChecked() {
        GatewayAuditService a = audit();
        UUID stopped = request();
        UUID changed = request();
        request(); // left open: checks out
        Instant now = Instant.now();
        assertThat(taskStore.stop(stopped, TaskStore.STOP_PERSON, now)).isTrue();
        a.auditIntentTaskStopped(tenant, stopped, TaskStore.STOP_PERSON, null, null, LocalDateTime.now());
        assertThat(taskStore.stop(changed, TaskStore.STOP_ADMIN, now)).isTrue();
        RecordsCheckService.Result r = check();
        assertThat(r.clean()).isTrue();
        assertThat(r.requestsChecked()).isEqualTo(3);

        jdbc.update("update " + S + "intent_task set status = 'ACTIVE', status_reason = null, status_changed_at = "
                + "null where id = ?", stopped);
        jdbc.update("update " + S + "intent_task set status_reason = 'expired' where id = ?", changed);
        r = check();
        assertThat(r.counts().get(REOPENED)).isEqualTo(1);
        assertThat(r.counts().get(STATUS_CHANGED)).isEqualTo(1);
        assertThat(r.findings()).filteredOn(f -> f.problem() == REOPENED).singleElement().satisfies(f -> {
            assertThat(f.record()).isEqualTo(stopped);
            assertThat(f.words()).startsWith("A request made ").contains("was stopped by the gateway and is open again");
        });
    }

    /** A request of the tenant, sealed as the gateway seals one it makes. */
    private UUID request() {
        UUID id = UUID.randomUUID();
        String keyId = crypto.activeKeyId(tenant);
        String s256 = CanonicalJson.s256("task-" + id);
        LocalDateTime now = LocalDateTime.now(ZoneOffset.UTC).truncatedTo(ChronoUnit.SECONDS);
        IntentTaskEntity row = IntentTaskEntity.builder()
                .id(id).wsTenantName(tenant).ownerSub("sub-1").ownerIdp("https://idp.example/realms/r")
                .frontDoorAzp("console").turnId("turn-" + id).wordsEnc("x").keyId(keyId).wordsS256(s256)
                .taskJson("{}").taskS256(s256).createdAt(now).expiresAt(now.plusHours(1)).status("ACTIVE")
                .statusKeyId(keyId).statusSeal(TaskStatusSeal.seal(crypto, keyId, id, s256, "ACTIVE", null, null))
                .grantsCount(0).grantsSeal(com.ws.wsAgenticSecurityGateway.intent.service.GrantChain.end(crypto, keyId,
                        id, 0, null)) // its record of answers starts with it (build order step 70)
                .build();
        tasks.saveAndFlush(row);
        return id;
    }
}
