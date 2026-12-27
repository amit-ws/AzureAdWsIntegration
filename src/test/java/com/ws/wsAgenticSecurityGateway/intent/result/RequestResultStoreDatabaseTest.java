package com.ws.wsAgenticSecurityGateway.intent.result;

import com.ws.ThrowawayDatabaseTest;
import io.modelcontextprotocol.spec.McpSchema;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;

import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Build order step 71, on a real, freshly created database: the kept results of approved calls are stored once per
 * hold, encrypted, handed over exactly once even when several turns ask at the same moment, never after their time,
 * and deleted by the clean-up when their time is up.
 */
@ThrowawayDatabaseTest
class RequestResultStoreDatabaseTest {

    @Autowired
    private RequestResultStore store;

    @Autowired
    private JdbcTemplate jdbc;

    @Autowired
    private com.ws.wsAgenticSecurityGateway.intent.IntentProperties properties;

    private final String tenant = "throwaway-results-" + UUID.randomUUID();

    private static Instant now() {
        return Instant.now().truncatedTo(ChronoUnit.SECONDS);
    }

    private static List<McpSchema.Content> answer(String text) {
        return List.of(new McpSchema.TextContent(text));
    }

    @Test
    @DisplayName("stored once per hold, encrypted, and handed over exactly once to many turns asking at once")
    void handedOverOnce() throws Exception {
        Instant at = now();
        UUID hold = UUID.randomUUID();
        UUID task = UUID.randomUUID();
        Instant cardEnds = at.plus(Duration.ofMinutes(3));
        assertThat(store.keep(hold, task, tenant, RequestResultStore.DONE, cardEnds, answer("Order placed: TSLA"),
                false, Map.of("orderId", "o-1"), at)).isTrue();
        assertThat(store.keep(hold, task, tenant, RequestResultStore.DONE, cardEnds, answer("another"), false, null,
                at)).as("once per hold").isFalse();
        String stored = jdbc.queryForObject("select result_enc from ws_agentic_security.intent_request_result "
                + "where id = ?", String.class, hold);
        assertThat(stored).doesNotContain("TSLA").doesNotContain("Order placed");

        Optional<RequestResultStore.Window> window = store.window(task, tenant, at);
        assertThat(window).isPresent();
        assertThat(window.get().until()).isEqualTo(cardEnds.plus(Duration.ofMinutes(2)));
        assertThat(window.get().unused()).as("when it was kept").isEqualTo(Map.of(hold, at));

        ExecutorService pool = Executors.newFixedThreadPool(8);
        CountDownLatch go = new CountDownLatch(1);
        AtomicInteger served = new AtomicInteger();
        try {
            List<Future<?>> all = new ArrayList<>();
            for (int i = 0; i < 8; i++) {
                all.add(pool.submit(() -> {
                    go.await();
                    store.serveOnce(hold, task, tenant, UUID.randomUUID(), at.plusSeconds(5)).ifPresent(s -> {
                        assertThat(((McpSchema.TextContent) s.answer().content().get(0)).text())
                                .isEqualTo("Order placed: TSLA");
                        served.incrementAndGet();
                    });
                    return null;
                }));
            }
            go.countDown();
            for (Future<?> f : all) {
                f.get(20, TimeUnit.SECONDS);
            }
        } finally {
            pool.shutdownNow();
        }
        assertThat(served.get()).isEqualTo(1);
        assertThat(store.window(task, tenant, at.plusSeconds(6)).orElseThrow().served()).isEqualTo(1);
        assertThat(store.window(task, tenant, at.plusSeconds(6)).orElseThrow().unused()).as("used").isEmpty();
        assertThat(jdbc.queryForObject("select served_run_id is not null from ws_agentic_security"
                + ".intent_request_result where id = ?", Boolean.class, hold)).isTrue();
    }

    private long rowsOf(UUID hold) {
        return jdbc.queryForObject("select count(*) from ws_agentic_security.intent_request_result where id = ?",
                Long.class, hold);
    }

    @Test
    @DisplayName("Build order step 89: the regular clean-up, as it runs on a gateway, deletes the results whose time is "
            + "up and keeps the others")
    void regularCleanUp() {
        Instant at = now();
        UUID task = UUID.randomUUID();
        UUID ended = UUID.randomUUID();
        UUID kept = UUID.randomUUID();
        Instant expiry = at.minus(properties.getResultKeep()).minus(Duration.ofMinutes(1)); // kept until a minute ago
        assertThat(store.keep(ended, task, tenant, RequestResultStore.DONE, expiry, answer("a"), false, null, expiry))
                .isTrue();
        assertThat(store.keep(kept, task, tenant, RequestResultStore.DONE, at.plusSeconds(600), answer("b"), false,
                null, at)).isTrue();
        boolean jobs = properties.isBackgroundJobs();
        properties.setBackgroundJobs(true); // this test run turns the background jobs off; a gateway runs them
        try {
            store.sweep();
        } finally {
            properties.setBackgroundJobs(jobs);
        }
        assertThat(rowsOf(ended)).as("its time was up").isZero();
        assertThat(rowsOf(kept)).as("still kept").isEqualTo(1L);
    }

    @Test
    @DisplayName("never handed over after its time, nor in another tenant; the clean-up deletes only ended results")
    void timeAndTenant() {
        Instant at = now();
        UUID task = UUID.randomUUID();
        UUID ending = UUID.randomUUID();
        UUID later = UUID.randomUUID();
        store.keep(ending, task, tenant, RequestResultStore.DONE, at.plusSeconds(10), answer("a"), false, null, at);
        store.keep(later, task, tenant, RequestResultStore.FAILED, at.plusSeconds(600), answer("b"), true, null, at);
        Instant past = at.plusSeconds(10).plus(Duration.ofMinutes(2));

        assertThat(store.serveOnce(ending, task, tenant + "-other", null, at)).isEmpty();
        assertThat(store.serveOnce(ending, task, tenant, null, past)).as("its time is up").isEmpty();
        assertThat(store.window(task, tenant, past).orElseThrow().kept()).isEqualTo(1);

        store.deleteEnded(past);
        assertThat(jdbc.queryForObject("select count(*) from ws_agentic_security.intent_request_result where id in "
                + "(?, ?)", Long.class, ending, later)).isEqualTo(1L);
        RequestResultStore.Served failed = store.serveOnce(later, task, tenant, null, past).orElseThrow();
        assertThat(failed.outcome()).isEqualTo(RequestResultStore.FAILED);
        assertThat(failed.answer().toolError()).isTrue();
    }

    @Test
    @DisplayName("a stored result changed in the database is never handed over")
    void changedInTheDatabase() {
        Instant at = now();
        UUID task = UUID.randomUUID();
        UUID hold = UUID.randomUUID();
        store.keep(hold, task, tenant, RequestResultStore.DONE, at.plusSeconds(60), answer("ok"), false, null, at);
        jdbc.update("update ws_agentic_security.intent_request_result set keep_until = keep_until + interval '1 day' "
                + "where id = ?", hold);
        assertThat(store.serveOnce(hold, task, tenant, null, at)).isEmpty();
        assertThat(store.window(task, tenant, at)).isEmpty();
    }
}
