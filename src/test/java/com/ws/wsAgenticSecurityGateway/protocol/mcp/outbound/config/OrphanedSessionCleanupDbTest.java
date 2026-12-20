package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config;

import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.entity.GatewayMcpServerSessionEntity;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.repository.GatewayMcpServerSessionRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.LocalDateTime;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;

/**
 * The start's clean-up of the tool server sessions a stopped gateway left open, on a real database, while its records
 * can't be written (build order step 56). Its records were written inside the clean-up's own transaction, so a records
 * table that refused writes rolled the clean-up back and stopped the gateway's start, and one that didn't answer held
 * the start for as long as it waited. They're written in the background now; a loss is counted.
 */
@ThrowawayDatabaseTest
class OrphanedSessionCleanupDbTest {

    private static final String TENANT = "test-orphan-cleanup-" + UUID.randomUUID().toString().substring(0, 8);

    @Autowired
    private McpSessionManager manager;
    @Autowired
    private GatewayMcpServerSessionRepository sessions;
    @Autowired
    private JdbcTemplate jdbc;
    @Autowired
    private PlatformTransactionManager transactions;

    @AfterEach
    void recordsBack() {
        jdbc.execute("drop trigger if exists test_cleanup_records_paused on ws_agentic_security.gateway_audit_log");
    }

    @Test
    @DisplayName("build order step 56: the start's clean-up finishes while records can't be saved")
    void recordsThatCantBeSaved_neverStopTheStartsCleanUp() {
        UUID left = leftOpen();
        jdbc.execute("""
                create or replace function ws_agentic_security.test_cleanup_records_paused() returns trigger as $$
                begin raise exception 'records paused'; end $$ language plpgsql;
                create trigger test_cleanup_records_paused before insert on ws_agentic_security.gateway_audit_log
                for each row execute function ws_agentic_security.test_cleanup_records_paused()""");

        assertThatCode(() -> manager.cleanupOrphanedSessions()).doesNotThrowAnyException();

        assertThat(status(left)).isEqualTo("DISCONNECTED");
    }

    @Test
    @DisplayName("build order step 56: the start's clean-up isn't held while the records table is locked by someone else")
    void aSlowRecordsTable_neverHoldsTheStartsCleanUp() throws Exception {
        UUID left = leftOpen();
        CountDownLatch locked = new CountDownLatch(1);
        CountDownLatch release = new CountDownLatch(1);
        CompletableFuture<Void> holder = CompletableFuture.runAsync(() -> new TransactionTemplate(transactions)
                .executeWithoutResult(s -> {
                    jdbc.execute("lock table ws_agentic_security.gateway_audit_log in share mode");
                    locked.countDown();
                    try {
                        release.await(20, TimeUnit.SECONDS);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    }
                }));
        assertThat(locked.await(10, TimeUnit.SECONDS)).isTrue();
        long start = System.nanoTime();
        try {
            CompletableFuture.runAsync(() -> manager.cleanupOrphanedSessions()).get(8, TimeUnit.SECONDS);
        } finally {
            release.countDown();
            holder.get(20, TimeUnit.SECONDS);
        }
        assertThat(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start)).isLessThan(5_000);
        assertThat(status(left)).isEqualTo("DISCONNECTED");
    }

    private UUID leftOpen() {
        String suffix = UUID.randomUUID().toString().substring(0, 8);
        return sessions.saveAndFlush(GatewayMcpServerSessionEntity.builder()
                .wsTenantName(TENANT)
                .serverName("left-open-" + suffix)
                .sessionId("s-" + suffix)
                .connectedAt(LocalDateTime.now())
                .status("CONNECTED")
                .build()).getId();
    }

    private String status(UUID id) {
        return sessions.findById(id).orElseThrow().getStatus();
    }
}
