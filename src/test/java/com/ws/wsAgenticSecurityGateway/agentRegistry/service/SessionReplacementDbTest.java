package com.ws.wsAgenticSecurityGateway.agentRegistry.service;

import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.entity.GatewayAgentSessionEntity;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayAgentRepository;
import com.ws.wsAgenticSecurityGateway.agentRegistry.repository.GatewayAgentSessionRepository;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * A reconnect replaces the person's earlier session with the agent, on a real database. Found while checking plan
 * step 31 live: two sessions of the same person with the same agent opening at the same moment ended each other, so
 * the console's first calls after a sign-in failed. Now the later one stays and only the earlier one is replaced.
 */
@ThrowawayDatabaseTest
class SessionReplacementDbTest {

    private static final String TENANT = "session-race-" + UUID.randomUUID().toString().substring(0, 8);

    @Autowired
    private AgentRegistryService registry;
    @Autowired
    private GatewayAgentRepository agents;
    @Autowired
    private GatewayAgentSessionRepository sessions;
    @Autowired
    private JdbcTemplate jdbc;
    @Autowired
    private PlatformTransactionManager transactions;

    @AfterEach
    void recordsBack() {
        jdbc.execute("drop trigger if exists test_session_records_paused on ws_agentic_security.gateway_audit_log");
    }

    @Test
    @DisplayName("build order step 56: a reconnect replaces the earlier session even while records can't be saved; the "
            + "record of the replaced session is written in the background, never in the opening")
    void recordsThatCantBeSaved_neverStopAReconnect() {
        jdbc.execute("""
                create or replace function ws_agentic_security.test_session_records_paused() returns trigger as $$
                begin raise exception 'records paused'; end $$ language plpgsql;
                create trigger test_session_records_paused before insert on ws_agentic_security.gateway_audit_log
                for each row execute function ws_agentic_security.test_session_records_paused()""");
        UUID agentId = agent();
        UUID person = UUID.randomUUID();
        open(agentId, person, "old-" + person);
        open(agentId, person, "new-" + person);

        assertThat(replaceEarlier(agentId, person, "new-" + person)).containsExactly("old-" + person);
        assertThat(status("old-" + person)).isEqualTo("DISCONNECTED");
        assertThat(status("new-" + person)).isEqualTo("CONNECTED");
    }

    @Test
    @DisplayName("build order step 56: a reconnect isn't held while the records table is locked by someone else")
    void aSlowRecordsTable_neverHoldsAReconnect() throws Exception {
        UUID agentId = agent();
        UUID person = UUID.randomUUID();
        open(agentId, person, "old-" + person);
        open(agentId, person, "new-" + person);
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
        List<String> replaced;
        try {
            replaced = CompletableFuture.supplyAsync(() -> replaceEarlier(agentId, person, "new-" + person))
                    .get(8, TimeUnit.SECONDS);
        } finally {
            release.countDown();
            holder.get(20, TimeUnit.SECONDS);
        }
        assertThat(replaced).containsExactly("old-" + person);
        assertThat(TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - start)).isLessThan(5_000);
        assertThat(status("new-" + person)).isEqualTo("CONNECTED");
    }

    @Test
    void twoSessionsOpenedTogether_theLaterOneStays_inTheOrderSeenLive() {
        UUID agentId = agent();
        UUID person = UUID.randomUUID();
        String first = "first-" + person;
        String second = "second-" + person;
        // Both are registered before either replaces the other, as in the records of 2026-12-14 07:59:11.
        open(agentId, person, first);
        open(agentId, person, second);

        assertThat(replaceEarlier(agentId, person, first)).isEmpty();
        assertThat(replaceEarlier(agentId, person, second)).containsExactly(first);

        assertThat(status(first)).isEqualTo("DISCONNECTED");
        assertThat(status(second)).isEqualTo("CONNECTED");
    }

    @Test
    void aReconnectStillReplacesTheEarlierSession_andLeavesOtherPeoplesSessionsAlone() {
        UUID agentId = agent();
        UUID person = UUID.randomUUID();
        UUID someoneElse = UUID.randomUUID();
        open(agentId, someoneElse, "other-" + someoneElse);
        open(agentId, person, "old-" + person);
        open(agentId, person, "new-" + person);

        assertThat(replaceEarlier(agentId, person, "new-" + person)).containsExactly("old-" + person);

        assertThat(status("old-" + person)).isEqualTo("DISCONNECTED");
        assertThat(status("new-" + person)).isEqualTo("CONNECTED");
        assertThat(status("other-" + someoneElse)).isEqualTo("CONNECTED");
    }

    @Test
    void sessionsOpeningAtTheSameMomentOnTwoThreads_neverEndEachOther() throws Exception {
        UUID agentId = agent();
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            for (int round = 0; round < 10; round++) {
                UUID person = UUID.randomUUID();
                List<String> ids = List.of("a-" + person, "b-" + person);
                CyclicBarrier together = new CyclicBarrier(2);
                List<Future<Object>> both = new ArrayList<>();
                for (String id : ids) {
                    both.add(pool.submit(() -> {
                        together.await(5, TimeUnit.SECONDS);
                        open(agentId, person, id);
                        replaceEarlier(agentId, person, id);
                        return null;
                    }));
                }
                for (Future<Object> f : both) {
                    f.get(30, TimeUnit.SECONDS);
                }

                List<String> connected = ids.stream().filter(id -> "CONNECTED".equals(status(id))).toList();
                assertThat(connected).as("round %d: at least one of the two stays", round).isNotEmpty();
                if (connected.size() == 1) {
                    String stays = connected.get(0);
                    String ended = ids.stream().filter(id -> !id.equals(stays)).findFirst().orElseThrow();
                    assertThat(AgentRegistryService.openedBefore(session(ended), session(stays)))
                            .as("round %d: the one replaced opened earlier", round).isTrue();
                }
            }
        } finally {
            pool.shutdownNow();
        }
    }

    private UUID agent() {
        return agents.saveAndFlush(GatewayAgentEntity.builder()
                .agentName("race-agent-" + UUID.randomUUID().toString().substring(0, 8))
                .agentVersion("1.0")
                .wsTenantName(TENANT)
                .build()).getId();
    }

    private void open(UUID agentId, UUID person, String sessionId) {
        assertThat(registry.registerSession(agentId, sessionId, "HTTP", "sub-" + person, "HUMAN", person, null,
                "127.0.0.1", TENANT)).isNotNull();
    }

    private List<String> replaceEarlier(UUID agentId, UUID person, String sessionId) {
        return registry.disconnectExistingSessionsForIdentity(agentId, person, null, "sub-" + person, sessionId);
    }

    private GatewayAgentSessionEntity session(String sessionId) {
        return sessions.findBySessionId(sessionId).orElseThrow();
    }

    private String status(String sessionId) {
        return session(sessionId).getStatus();
    }
}
