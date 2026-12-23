package com.ws.wsAgenticSecurityGateway.intent.money;

import com.ws.ThrowawayDatabaseTest;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;

import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Build order step 101 against a real database: a request's money totals live in the tables the gateway creates, so
 * they hold across steps, cards and a restart; two steps of one request checked at the same moment, on any gateway
 * copy, are counted one after the other.
 */
@ThrowawayDatabaseTest
class MoneyTotalsDbTest {

    private static final String S = "ws_agentic_security.";
    private static final Map<String, Long> UP_TO_100 = Map.of("USD", 10_000L);

    @Autowired
    private MoneyTotals money;

    @Autowired
    private JdbcTemplate jdbc;

    private final String tenant = "test-money-" + UUID.randomUUID();
    private final UUID taskId = UUID.randomUUID();
    private final Instant now = Instant.now().truncatedTo(ChronoUnit.SECONDS);

    private MoneyTotals.Outcome order(long cents, String fingerprint) {
        return money.reserve(tenant, taskId, UP_TO_100, MoneyTotals.Ask.of(Map.of("USD", cents)), "place_order",
                fingerprint, now, now.plusSeconds(600), false);
    }

    private String state(UUID id) {
        return jdbc.queryForObject("select state from " + S + "intent_money_reservation where id = ?", String.class,
                id);
    }

    @Test
    @DisplayName("spent money counts for the request from the tables: past the limit is refused and nothing is "
            + "written; the limit is kept once")
    void spentCounts() {
        MoneyTotals.Outcome first = order(4_000, "a");
        assertThat(first.kind()).isEqualTo(MoneyTotals.Outcome.Kind.RESERVED);
        money.spend(first.ids(), now);
        assertThat(state(first.ids().get(0))).isEqualTo(IntentMoneyReservationEntity.SPENT);

        MoneyTotals.Outcome over = order(7_000, "b");
        assertThat(over.kind()).isEqualTo(MoneyTotals.Outcome.Kind.OVER);
        assertThat(over.counted()).isEqualTo(4_000L);
        assertThat(over.ids()).isEmpty();
        assertThat(order(6_000, "c").kind()).isEqualTo(MoneyTotals.Outcome.Kind.RESERVED);
        assertThat(jdbc.queryForObject("select count(*) from " + S + "intent_money_limit where task_id = ?",
                Long.class, taskId)).isEqualTo(1L);
        assertThat(jdbc.queryForObject("select count(*) from " + S + "intent_money_reservation where task_id = ?",
                Long.class, taskId)).isEqualTo(2L);

        MoneyTotals.View view = money.view(tenant, taskId, now);
        assertThat(view.totals()).singleElement().satisfies(t -> {
            assertThat(t.spent()).isEqualTo(4_000L);
            assertThat(t.waiting()).isEqualTo(6_000L);
        });
        assertThat(money.view("another-tenant", taskId, now).isEmpty()).isTrue();
    }

    @Test
    @DisplayName("a card keeps its step's money counted while it waits; its approved run takes it, a decline gives it "
            + "back, and money no longer counted once its time ran out")
    void cards() {
        UUID card = UUID.randomUUID();
        MoneyTotals.Outcome kept = order(6_000, "kept");
        money.keepFor(kept.ids(), card, now.plusSeconds(1_800));
        assertThat(order(5_000, "other").kind()).as("the card's money counts").isEqualTo(MoneyTotals.Outcome.Kind.OVER);
        assertThat(order(6_000, "kept").kind()).as("its own call, which can only become the card")
                .isEqualTo(MoneyTotals.Outcome.Kind.RESERVED);

        assertThat(money.claimForRun(card, now.plusSeconds(60))).containsExactlyElementsOf(kept.ids());
        assertThat(money.claimForRun(UUID.randomUUID(), now)).isEmpty();
        money.releaseHold(card, now.plusSeconds(90));
        assertThat(state(kept.ids().get(0))).isEqualTo(IntentMoneyReservationEntity.RELEASED);
        assertThat(money.claimForRun(card, now.plusSeconds(100))).as("given back").isEmpty();

        UUID late = UUID.randomUUID();
        MoneyTotals.Outcome lapsing = money.reserve(tenant, taskId, UP_TO_100, MoneyTotals.Ask.whole(), "place_order",
                "late", now, now.plusSeconds(600), true);
        money.keepFor(lapsing.ids(), late, now.plusSeconds(5));
        assertThat(money.claimForRun(late, now.plusSeconds(10))).as("its time ran out").isEmpty();
        assertThat(money.view(tenant, taskId, now.plusSeconds(10)).lines()).extracting(MoneyTotals.Line::state)
                .contains(MoneyTotals.LAPSED);
    }

    @Test
    @DisplayName("step 106: from the tables, in a turn that finishes the request a card's spent money doesn't count "
            + "against the call it ran, asked again; another call still counts it, and so does a turn that doesn't")
    void finishingSameCall() {
        UUID card = UUID.randomUUID();
        money.keepFor(order(8_400, "refund-84").ids(), card, now.plusSeconds(600));
        money.spend(money.claimForRun(card, now), now);
        assertThat(order(8_400, "refund-84").kind()).as("not finishing").isEqualTo(MoneyTotals.Outcome.Kind.OVER);
        MoneyTotals.Outcome again = money.reserve(tenant, taskId, UP_TO_100, MoneyTotals.Ask.of(Map.of("USD", 8_400L)),
                "place_order", "refund-84", now, now.plusSeconds(600), false, true);
        assertThat(again.kind()).isEqualTo(MoneyTotals.Outcome.Kind.RESERVED);
        money.release(again.ids(), now);
        assertThat(money.reserve(tenant, taskId, UP_TO_100, MoneyTotals.Ask.of(Map.of("USD", 8_400L)), "place_order",
                "another-84", now, now.plusSeconds(600), false, true).kind()).as("another call")
                .isEqualTo(MoneyTotals.Outcome.Kind.OVER);
    }

    @Test
    @DisplayName("two orders of one request checked at the same moment are counted one after the other: of two that "
            + "only fit alone, exactly one is kept")
    void sameMoment() throws Exception {
        ExecutorService pool = Executors.newFixedThreadPool(2);
        try {
            CountDownLatch go = new CountDownLatch(1);
            List<Future<MoneyTotals.Outcome>> both = new ArrayList<>();
            for (String fingerprint : List.of("x", "y")) {
                Callable<MoneyTotals.Outcome> check = () -> {
                    go.await();
                    return order(6_000, fingerprint);
                };
                both.add(pool.submit(check));
            }
            go.countDown();
            List<MoneyTotals.Outcome.Kind> kinds = new ArrayList<>();
            for (Future<MoneyTotals.Outcome> f : both) {
                kinds.add(f.get(20, TimeUnit.SECONDS).kind());
            }
            assertThat(kinds).containsExactlyInAnyOrder(MoneyTotals.Outcome.Kind.RESERVED,
                    MoneyTotals.Outcome.Kind.OVER);
        } finally {
            pool.shutdownNow();
        }
    }
}
