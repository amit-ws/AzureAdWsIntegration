package com.ws.wsAgenticSecurityGateway.config;

import com.ws.ThrowawayDatabaseTest;
import com.ws.azureAdIntegration.OlderModuleProbe;
import com.ws.wsAgenticSecurityGateway.intent.repository.IntentTaskRepository;
import com.zaxxer.hikari.HikariDataSource;
import jakarta.persistence.EntityManagerFactory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.http.ResponseEntity;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.transaction.support.TransactionSynchronizationManager;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.servlet.mvc.method.RequestMappingInfo;
import org.springframework.web.servlet.mvc.method.annotation.RequestMappingHandlerMapping;

import javax.sql.DataSource;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

import static java.util.concurrent.TimeUnit.SECONDS;
import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;

/**
 * Requests that wait for another agent, on a real database with the gateway's own settings: more of them than there are
 * connections, each having read something first. Once, ten of them held all ten connections until they ended, and
 * nobody else could be served, the agents they waited for included.
 */
@ThrowawayDatabaseTest
class WaitingRequestsDbTest {

    @Autowired
    private WebApplicationContext gateway;
    @Autowired
    @Qualifier("requestMappingHandlerMapping")
    private RequestMappingHandlerMapping routes;
    @Autowired
    private DataSource connections;
    @Autowired
    private EntityManagerFactory entityManagers;
    @Autowired
    private IntentTaskRepository records;

    private final List<RequestMappingInfo> added = new ArrayList<>();
    private MockMvc web;

    @BeforeEach
    void openTheDoor() {
        web = MockMvcBuilders.webAppContextSetup(gateway).build();
    }

    @AfterEach
    void takeTheRoutesAway() {
        added.forEach(routes::unregisterMapping);
    }

    /** A gateway request that reads a record, then waits as a hand-off does, then reads again and answers. */
    static class HandOff {
        private final IntentTaskRepository records;
        private final EntityManagerFactory entityManagers;
        private final CountDownLatch waiting;
        private final CountDownLatch answered = new CountDownLatch(1);

        HandOff(IntentTaskRepository records, EntityManagerFactory entityManagers, int requests) {
            this.records = records;
            this.entityManagers = entityManagers;
            this.waiting = new CountDownLatch(requests);
        }

        public ResponseEntity<String> handle() throws InterruptedException {
            records.count();
            waiting.countDown();
            answered.await(60, SECONDS);
            records.count();
            return ResponseEntity.ok(String.valueOf(TransactionSynchronizationManager.hasResource(entityManagers)));
        }
    }

    private void route(String path, Object handler, String method) throws NoSuchMethodException {
        RequestMappingInfo info = RequestMappingInfo.paths(path).options(routes.getBuilderConfiguration()).build();
        routes.registerMapping(info, handler, handler.getClass().getMethod(method));
        added.add(info);
    }

    private String asked(String path) throws Exception {
        return web.perform(get(path)).andReturn().getResponse().getContentAsString();
    }

    @Test
    @DisplayName("more waiting requests than connections: each reads, waits and answers, others are served meanwhile")
    void waitingHoldsNoConnection() throws Exception {
        int requests = connections.unwrap(HikariDataSource.class).getMaximumPoolSize() + 2;
        HandOff handOff = new HandOff(records, entityManagers, requests);
        route("/test/hands-off", handOff, "handle");
        ExecutorService people = Executors.newFixedThreadPool(requests);
        try {
            List<Future<String>> answers = new ArrayList<>();
            for (int i = 0; i < requests; i++) {
                answers.add(people.submit(() -> asked("/test/hands-off")));
            }
            assertThat(handOff.waiting.await(10, SECONDS))
                    .as("every request read its record while the others were waiting").isTrue();
            assertThat(records.count()).as("someone else is served meanwhile").isNotNegative();
            handOff.answered.countDown();
            for (Future<String> answer : answers) {
                assertThat(answer.get(10, SECONDS)).as("no session was kept").isEqualTo("false");
            }
        } finally {
            handOff.answered.countDown();
            people.shutdownNow();
        }
    }

    @Test
    @DisplayName("an older module's request still keeps its database session until it ends, and not longer")
    void anOlderModuleKeepsIts() throws Exception {
        route("/test/older", new OlderModuleProbe(entityManagers), "keepsItsSession");

        assertThat(asked("/test/older")).isEqualTo("true");
        assertThat(TransactionSynchronizationManager.hasResource(entityManagers)).isFalse();
    }
}
