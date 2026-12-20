package com.ws.wsAgenticSecurityGateway.audit.service;

import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.audit.repository.AuditWriteGapRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Duration;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Build order step 56 against a real database: a step's two decision rows are kept together or not at all, a database
 * that doesn't answer in time fails the write within the time limit instead of holding the step, and the lost-record
 * counts are added up per minute, tenant and reason under their unique key, so they outlive a restart.
 */
@ThrowawayDatabaseTest
class MustWriteRecordsDbTest {

    private static final String PAUSE = """
            create or replace function ws_agentic_security.test_records_paused() returns trigger as $$
            begin raise exception 'records paused'; end $$ language plpgsql;
            create trigger test_records_paused before insert on ws_agentic_security.gateway_audit_log
            for each row execute function ws_agentic_security.test_records_paused()""";
    private static final String RESUME = "drop trigger if exists test_records_paused on ws_agentic_security.gateway_audit_log";

    @Autowired
    private GatewayAuditLogRepository timeline;

    @Autowired
    private PdpAuditLogRepository ledger;

    @Autowired
    private AuditWriteGapRepository gapRows;

    @Autowired
    private JpaAuditGapStore gapStore;

    @Autowired
    private JdbcTemplate jdbc;

    @Autowired
    private PlatformTransactionManager transactions;

    private final String tenant = "test-must-write-" + UUID.randomUUID();
    private final AuditGapTracker gaps = new AuditGapTracker();

    @AfterEach
    void cleanUp() {
        jdbc.execute(RESUME);
        TenantContext.clear();
        jdbc.update("delete from ws_agentic_security.audit_write_gap where ws_tenant_name like 'test-must-write-%'");
    }

    /** The audit service as the gateway wires it, with this test's time limit and counts. */
    private GatewayAuditService audit(Duration limit) {
        GatewayAuditService a = new GatewayAuditService(timeline, ledger);
        a.setGapTracker(gaps);
        a.setMustWriteRecords(new MustWriteRecords(transactions, gaps, limit));
        return a;
    }

    private void decide(GatewayAuditService a, String correlationId) {
        TenantContext.set(tenant);
        a.recordPdpDecisionNow(AuditGapTracker.Reason.STEP_REFUSED, correlationId, "session-1", "advisor",
                "broker_place_order", "toolCall", "ALLOW", "allow-orders", "matched", "broker", Map.of(), 2L,
                "req-1", "advisor", LocalDateTime.now(), 1, null);
    }

    private int rows(String table, String correlationId) {
        return jdbc.queryForObject("select count(*) from ws_agentic_security." + table + " where correlation_id = ?",
                Integer.class, correlationId);
    }

    @Test
    @DisplayName("a decision's two rows: neither kept when the second can't be saved, the loss counted; both kept once "
            + "records can be saved again")
    void bothOrNeither() {
        GatewayAuditService a = audit(Duration.ofSeconds(5));
        String corr = "corr-" + UUID.randomUUID();
        jdbc.execute(PAUSE);
        assertThatThrownBy(() -> decide(a, corr)).isInstanceOf(RecordNotSavedException.class);
        assertThat(rows("pdp_audit_log", corr)).as("the ledger row was undone with it").isZero();
        assertThat(rows("gateway_audit_log", corr)).isZero();
        assertThat(gaps.countsBetween(tenant, Instant.now().minusSeconds(120), Instant.now().plusSeconds(60)))
                .singleElement().satisfies(c -> assertThat(c.reason()).isEqualTo(AuditGapTracker.Reason.STEP_REFUSED));

        jdbc.execute(RESUME);
        decide(a, corr);
        assertThat(rows("pdp_audit_log", corr)).isEqualTo(1);
        assertThat(rows("gateway_audit_log", corr)).isEqualTo(1);
    }

    @Test
    @DisplayName("the shortest time limit still saves a decision, and a table locked by someone else fails the write "
            + "within the limit instead of holding the step")
    void timeLimit() throws Exception {
        GatewayAuditService a = audit(Duration.ofSeconds(2));
        decide(a, "corr-" + UUID.randomUUID());

        CountDownLatch locked = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        CompletableFuture<Void> holder = CompletableFuture.runAsync(() -> new TransactionTemplate(transactions)
                .executeWithoutResult(s -> {
                    jdbc.execute("lock table ws_agentic_security.gateway_audit_log in access exclusive mode");
                    locked.countDown();
                    try {
                        release.await(20, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }));
        assertThat(locked.await(10, TimeUnit.SECONDS)).isTrue();
        String corr = "corr-" + UUID.randomUUID();
        long start = System.nanoTime();
        try {
            assertThatThrownBy(() -> decide(a, corr)).isInstanceOf(RecordNotSavedException.class);
        } finally {
            release.countDown();
            holder.get(20, TimeUnit.SECONDS);
        }
        long tookMs = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start);
        assertThat(tookMs).as("refused within the limit, not held").isLessThan(6_000);
        assertThat(rows("pdp_audit_log", corr)).isZero();
    }

    @Test
    @DisplayName("lost-record counts: one row per minute, tenant and reason, added up under the unique key, the "
            + "earliest first time and latest last time kept; read back by tenant and window only")
    void storedCounts() {
        assertThat(gapRows.countMinuteKey()).isEqualTo(1L);
        Instant minute = Instant.now().truncatedTo(ChronoUnit.MINUTES).minus(5, ChronoUnit.MINUTES);
        // The earlier first time and the later last time come first: a later add never replaces either.
        gapStore.add(new AuditGapTracker.Count(tenant, minute, AuditGapTracker.Reason.STEP_REFUSED, 2,
                minute.plusSeconds(5), minute.plusSeconds(50)));
        gapStore.add(new AuditGapTracker.Count(tenant, minute, AuditGapTracker.Reason.STEP_REFUSED, 3,
                minute.plusSeconds(10), minute.plusSeconds(20)));
        gapStore.add(new AuditGapTracker.Count(tenant, minute, AuditGapTracker.Reason.ANSWER_REFUSED, 1, minute,
                minute));
        gapStore.add(new AuditGapTracker.Count(tenant + "-other", minute, AuditGapTracker.Reason.STEP_REFUSED, 9,
                minute, minute));
        jdbc.update("insert into ws_agentic_security.audit_write_gap (id, ws_tenant_name, gap_minute, reason, "
                + "lost_count, first_at, last_at) values (?, ?, ?, 'A_NEWER_REASON', 4, ?, ?)", UUID.randomUUID(),
                tenant, LocalDateTime.ofInstant(minute, java.time.ZoneOffset.UTC),
                LocalDateTime.ofInstant(minute, java.time.ZoneOffset.UTC),
                LocalDateTime.ofInstant(minute, java.time.ZoneOffset.UTC));

        List<AuditGapTracker.Count> read = gapStore.between(List.of(tenant), minute.minusSeconds(60),
                minute.plusSeconds(60));
        assertThat(read).extracting(AuditGapTracker.Count::reason, AuditGapTracker.Count::count)
                .containsExactlyInAnyOrder(
                        org.assertj.core.groups.Tuple.tuple(AuditGapTracker.Reason.STEP_REFUSED, 5L),
                        org.assertj.core.groups.Tuple.tuple(AuditGapTracker.Reason.ANSWER_REFUSED, 1L));
        AuditGapTracker.Count steps = read.stream()
                .filter(c -> c.reason() == AuditGapTracker.Reason.STEP_REFUSED).findFirst().orElseThrow();
        assertThat(steps.firstAt()).isEqualTo(minute.plusSeconds(5));
        assertThat(steps.lastAt()).isEqualTo(minute.plusSeconds(50));
        assertThat(gapStore.between(List.of(tenant), minute.plusSeconds(120), minute.plusSeconds(600))).isEmpty();

        AuditGapTracker restarted = new AuditGapTracker();
        restarted.setStore(gapStore);
        assertThat(restarted.countsBetween(tenant, minute.minusSeconds(60), minute.plusSeconds(60)))
                .extracting(AuditGapTracker.Count::count).containsExactlyInAnyOrder(5L, 1L);
    }
}
