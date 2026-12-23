package com.ws.wsAgenticSecurityGateway.intent.money;

import com.ws.wsAgenticSecurityGateway.intent.model.Money;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/** Build order step 101: a request's money totals that hold across its steps, the person's cards and restarts. */
class MoneyTotalsTest {

    private static final String TENANT = "acme";
    private static final Instant NOW = Instant.parse("2026-12-22T10:00:00Z");
    private static final Map<String, Long> UP_TO_100 = Map.of("USD", 10_000L);

    private final InMemoryMoneyTotals.Tables tables = new InMemoryMoneyTotals.Tables();
    private final MoneyTotals totals = InMemoryMoneyTotals.over(tables);
    private final UUID task = UUID.randomUUID();

    private static Money upTo(String currency, long minor) {
        return new Money(currency, minor, Money.Op.LE, 0, 1);
    }

    private static Money exactly(String currency, long minor) {
        return new Money(currency, minor, Money.Op.EQ, 0, 1);
    }

    private static MoneyTotals.Ask usd(long minor) {
        return MoneyTotals.Ask.of(Map.of("USD", minor));
    }

    private MoneyTotals.Outcome reserve(MoneyTotals.Ask ask, String call) {
        return totals.reserve(TENANT, task, UP_TO_100, ask, "broker_place_order", call, NOW,
                NOW.plus(MoneyTotals.STEP_WINDOW), false);
    }

    @Nested
    @DisplayName("a request's limits from its own words")
    class Limits {

        @Test
        @DisplayName("the lowest \"up to\" amount in a currency, else its exact amounts added up; currencies apart")
        void fromWords() {
            assertThat(MoneyTotals.limits(List.of(upTo("USD", 10_000), upTo("USD", 7_500), exactly("EUR", 2_000),
                    exactly("EUR", 3_000)))).containsExactlyInAnyOrderEntriesOf(Map.of("USD", 7_500L, "EUR", 5_000L));
        }

        @Test
        @DisplayName("an \"up to\" amount wins over exact amounts in its currency")
        void upToWins() {
            assertThat(MoneyTotals.limits(List.of(exactly("USD", 2_000), upTo("USD", 10_000))))
                    .containsExactlyEntriesOf(Map.of("USD", 10_000L));
        }

        @Test
        @DisplayName("an amount \"in full\", or one that can't be kept, sets no number")
        void noNumber() {
            Money full = new Money("USD", null, Money.Op.FULL, 0, 1);
            Money tooBig = new Money("USD", 123_456_789_012_345_678L, Money.Op.LE, 0, 1);
            assertThat(tooBig.problem()).isNotNull();
            assertThat(MoneyTotals.limits(List.of(full, tooBig))).isEmpty();
            assertThat(MoneyTotals.limits(null)).isEmpty();
        }
    }

    @Nested
    @DisplayName("whether a step fits")
    class Fit {

        @Test
        @DisplayName("up to the limit exactly fits; a cent past it doesn't")
        void boundary() {
            assertThat(MoneyTotals.fit(UP_TO_100, usd(6_000), c -> 4_000L).kind())
                    .isEqualTo(MoneyTotals.Outcome.Kind.FITS);
            MoneyTotals.Outcome over = MoneyTotals.fit(UP_TO_100, usd(6_001), c -> 4_000L);
            assertThat(over.kind()).isEqualTo(MoneyTotals.Outcome.Kind.OVER);
            assertThat(over).extracting(MoneyTotals.Outcome::currency, MoneyTotals.Outcome::limit,
                    MoneyTotals.Outcome::counted, MoneyTotals.Outcome::asked).containsExactly("USD", 10_000L, 4_000L,
                    6_001L);
        }

        @Test
        @DisplayName("a currency the request names no amount in is refused, before any total is read")
        void otherCurrency() {
            MoneyTotals.Outcome o = MoneyTotals.fit(UP_TO_100, MoneyTotals.Ask.of(Map.of("EUR", 100L, "USD", 100L)),
                    c -> {
                        throw new AssertionError("no total is read");
                    });
            assertThat(o.kind()).isEqualTo(MoneyTotals.Outcome.Kind.NOT_ALLOWED);
            assertThat(o.currency()).isEqualTo("EUR");
        }

        @Test
        @DisplayName("a step that doesn't say how much counts as the whole limit: it fits only when nothing counts yet")
        void whole() {
            assertThat(MoneyTotals.fit(UP_TO_100, MoneyTotals.Ask.whole(), c -> 0L).refused()).isFalse();
            MoneyTotals.Outcome o = MoneyTotals.fit(UP_TO_100, MoneyTotals.Ask.whole(), c -> 1L);
            assertThat(o.kind()).isEqualTo(MoneyTotals.Outcome.Kind.OVER);
            assertThat(o.wholeLimit()).isTrue();
        }

        @Test
        @DisplayName("a negative amount never fits, and totals that don't fit in a number count as the most")
        void oddAmounts() {
            assertThat(MoneyTotals.fit(UP_TO_100, usd(-1), c -> 0L).refused()).isTrue();
            assertThat(MoneyTotals.fit(UP_TO_100, usd(Long.MAX_VALUE), c -> 1L).refused()).isTrue();
            assertThat(MoneyTotals.add(Long.MAX_VALUE, 1)).isEqualTo(Long.MAX_VALUE);
        }
    }

    @Nested
    @DisplayName("reserving what a step moves")
    class Reserve {

        @Test
        @DisplayName("a step that fits is reserved; the next one past the limit is refused and reserves nothing")
        void secondPastTheLimit() {
            MoneyTotals.Outcome first = reserve(usd(4_000), "a");
            assertThat(first.kind()).isEqualTo(MoneyTotals.Outcome.Kind.RESERVED);
            assertThat(first.ids()).hasSize(1);
            assertThat(tables.limits).singleElement().satisfies(l -> assertThat(l.getLimitMinor()).isEqualTo(10_000L));
            assertThat(tables.reservations).singleElement().satisfies(r -> {
                assertThat(r.getState()).isEqualTo(IntentMoneyReservationEntity.RESERVED);
                assertThat(r.getExpiresAt()).isEqualTo(MoneyTotals.utc(NOW.plus(MoneyTotals.STEP_WINDOW)));
                assertThat(r.getTool()).isEqualTo("broker_place_order");
            });
            MoneyTotals.Outcome second = reserve(usd(7_000), "b");
            assertThat(second.kind()).isEqualTo(MoneyTotals.Outcome.Kind.OVER);
            assertThat(second.counted()).isEqualTo(4_000L);
            assertThat(second.ids()).isEmpty();
            assertThat(tables.reservations).hasSize(1);
        }

        @Test
        @DisplayName("after a restart the totals still count: what was spent stays spent")
        void restart() {
            totals.spend(reserve(usd(4_000), "a").ids(), NOW);
            MoneyTotals restarted = InMemoryMoneyTotals.over(tables);
            MoneyTotals.Outcome o = restarted.reserve(TENANT, task, UP_TO_100, usd(7_000), "broker_place_order", "b",
                    NOW.plusSeconds(60), NOW.plusSeconds(660), false);
            assertThat(o.kind()).isEqualTo(MoneyTotals.Outcome.Kind.OVER);
            assertThat(o.counted()).isEqualTo(4_000L);
        }

        @Test
        @DisplayName("in Watch what a step moves is counted even past the limit, so later steps see it")
        void watch() {
            reserve(usd(4_000), "a");
            MoneyTotals.Outcome o = totals.reserve(TENANT, task, UP_TO_100, usd(7_000), "broker_place_order", "b", NOW,
                    NOW.plus(MoneyTotals.STEP_WINDOW), true);
            assertThat(o.kind()).isEqualTo(MoneyTotals.Outcome.Kind.OVER);
            assertThat(o.ids()).hasSize(1);
            assertThat(tables.reservations).hasSize(2);
        }

        @Test
        @DisplayName("a currency the request names no amount in reserves nothing and sets no limit")
        void otherCurrency() {
            MoneyTotals.Outcome o = reserve(MoneyTotals.Ask.of(Map.of("EUR", 100L)), "a");
            assertThat(o.kind()).isEqualTo(MoneyTotals.Outcome.Kind.NOT_ALLOWED);
            assertThat(tables.limits).isEmpty();
            assertThat(tables.reservations).isEmpty();
        }

        @Test
        @DisplayName("given back, a reservation no longer counts; spent, it can't be given back")
        void settle() {
            List<UUID> a = reserve(usd(4_000), "a").ids();
            totals.release(a, NOW);
            assertThat(reserve(usd(10_000), "b").kind()).isEqualTo(MoneyTotals.Outcome.Kind.RESERVED);
            List<UUID> c = List.of(tables.inState(IntentMoneyReservationEntity.RESERVED).get(0).getId());
            totals.spend(c, NOW);
            totals.release(c, NOW);
            assertThat(tables.inState(IntentMoneyReservationEntity.SPENT)).hasSize(1);
        }

        @Test
        @DisplayName("a reservation no one settled stops counting when its time ends")
        void lapses() {
            reserve(usd(10_000), "a");
            MoneyTotals.Outcome later = totals.reserve(TENANT, task, UP_TO_100, usd(10_000), "broker_place_order",
                    "b", NOW.plus(MoneyTotals.STEP_WINDOW), NOW.plus(MoneyTotals.STEP_WINDOW.multipliedBy(2)), false);
            assertThat(later.kind()).isEqualTo(MoneyTotals.Outcome.Kind.RESERVED);
        }
    }

    @Nested
    @DisplayName("a step waiting on the person's card")
    class Cards {

        @Test
        @DisplayName("its money counts while the card waits, and its approved run takes it for at least the run")
        void keptAndClaimed() {
            UUID hold = UUID.randomUUID();
            List<UUID> ids = reserve(usd(4_000), "order-40").ids();
            totals.keepFor(ids, hold, NOW.plus(Duration.ofMinutes(30)));
            assertThat(reserve(usd(7_000), "order-70").kind()).isEqualTo(MoneyTotals.Outcome.Kind.OVER);
            Instant late = NOW.plus(Duration.ofMinutes(29));
            assertThat(totals.claimForRun(hold, late)).containsExactlyElementsOf(ids);
            assertThat(tables.reservations.get(0).getExpiresAt())
                    .isEqualTo(MoneyTotals.utc(late.plus(MoneyTotals.RUN_WINDOW)));
        }

        @Test
        @DisplayName("the same call again doesn't count the card it can only become; another call does")
        void sameCall() {
            totals.keepFor(reserve(usd(6_000), "order-60").ids(), UUID.randomUUID(), NOW.plusSeconds(1_800));
            assertThat(reserve(usd(6_000), "order-60").kind()).isEqualTo(MoneyTotals.Outcome.Kind.RESERVED);
            assertThat(reserve(usd(6_000), "another-60").kind()).isEqualTo(MoneyTotals.Outcome.Kind.OVER);
        }

        @Test
        @DisplayName("step 106: in a turn that finishes the request, a card's spent money doesn't count against the "
                + "call it ran, asked again; another call still counts it, and so does a turn that doesn't finish it")
        void finishingSameCall() {
            UUID hold = UUID.randomUUID();
            totals.keepFor(reserve(usd(8_400), "refund-84").ids(), hold, NOW.plusSeconds(1_800));
            totals.spend(totals.claimForRun(hold, NOW), NOW);
            assertThat(reserve(usd(8_400), "refund-84").kind()).as("not finishing")
                    .isEqualTo(MoneyTotals.Outcome.Kind.OVER);
            MoneyTotals.Outcome again = finishing(usd(8_400), "refund-84");
            assertThat(again.kind()).isEqualTo(MoneyTotals.Outcome.Kind.RESERVED);
            totals.release(again.ids(), NOW);
            assertThat(finishing(usd(8_400), "another-84").kind()).as("another call")
                    .isEqualTo(MoneyTotals.Outcome.Kind.OVER);
        }

        private MoneyTotals.Outcome finishing(MoneyTotals.Ask ask, String call) {
            return totals.reserve(TENANT, task, UP_TO_100, ask, "billing_create_refund", call, NOW,
                    NOW.plus(MoneyTotals.STEP_WINDOW), false, true);
        }

        @Test
        @DisplayName("a card whose time ran out has nothing for its run, which is then checked as a new step")
        void lapsedCard() {
            UUID hold = UUID.randomUUID();
            totals.keepFor(reserve(usd(4_000), "a").ids(), hold, NOW.plusSeconds(60));
            assertThat(totals.claimForRun(hold, NOW.plusSeconds(61))).isEmpty();
            assertThat(totals.claimForRun(null, NOW)).isEmpty();
        }

        @Test
        @DisplayName("a card's run takes only the reservations still counted: one whose time ran out stays out")
        void partlyLapsed() {
            UUID hold = UUID.randomUUID();
            List<UUID> kept = reserve(usd(4_000), "a").ids();
            List<UUID> old = reserve(usd(1_000), "b").ids();
            totals.keepFor(kept, hold, NOW.plusSeconds(1_800));
            totals.keepFor(old, hold, NOW.plusSeconds(60));
            assertThat(totals.claimForRun(hold, NOW.plusSeconds(61))).containsExactlyElementsOf(kept);
        }

        @Test
        @DisplayName("a declined card gives its money back")
        void declined() {
            UUID hold = UUID.randomUUID();
            totals.keepFor(reserve(usd(4_000), "a").ids(), hold, NOW.plusSeconds(1_800));
            totals.releaseHold(hold, NOW);
            assertThat(tables.inState(IntentMoneyReservationEntity.RELEASED)).hasSize(1);
            assertThat(reserve(usd(10_000), "b").kind()).isEqualTo(MoneyTotals.Outcome.Kind.RESERVED);
        }
    }

    @Nested
    @DisplayName("a request's money as people read it")
    class View {

        @Test
        @DisplayName("each currency's limit, what was spent and what waits; each step's money with where it stands")
        void totalsAndLines() {
            totals.spend(reserve(usd(4_000), "a").ids(), NOW);
            UUID hold = UUID.randomUUID();
            totals.keepFor(reserve(usd(2_500), "b").ids(), hold, NOW.plusSeconds(1_800));
            reserve(usd(1_000), "c");
            List<UUID> given = reserve(usd(500), "d").ids();
            totals.release(given, NOW);

            MoneyTotals.View v = totals.view(TENANT, task, NOW);
            assertThat(v.totals()).singleElement().satisfies(t -> {
                assertThat(t.limitShown()).isEqualTo("USD 100.00");
                assertThat(t.spentShown()).isEqualTo("USD 40.00");
                assertThat(t.waitingShown()).isEqualTo("USD 35.00");
            });
            assertThat(v.lines()).extracting(MoneyTotals.Line::state).containsExactly(MoneyTotals.SPENT,
                    MoneyTotals.WAITING, MoneyTotals.SENDING, MoneyTotals.RELEASED);
            assertThat(v.lines()).extracting(MoneyTotals.Line::onCard).containsExactly(false, true, false, false);
            assertThat(v.lines().get(1).amountShown()).isEqualTo("USD 25.00");
            assertThat(totals.view(TENANT, task, NOW.plus(Duration.ofHours(1))).lines())
                    .extracting(MoneyTotals.Line::state).containsExactly(MoneyTotals.SPENT, MoneyTotals.LAPSED,
                            MoneyTotals.LAPSED, MoneyTotals.RELEASED);
        }

        @Test
        @DisplayName("nothing for a request no money step was checked in, another tenant's request, or no request")
        void none() {
            assertThat(totals.view(TENANT, task, NOW).isEmpty()).isTrue();
            reserve(usd(4_000), "a");
            assertThat(totals.view("other", task, NOW).isEmpty()).isTrue();
            assertThat(totals.view(TENANT, null, NOW)).isSameAs(MoneyTotals.View.NONE);
        }

        @Test
        @DisplayName("a request with many steps lists the newest")
        void newest() {
            for (int i = 0; i < MoneyTotals.LISTED_MOST + 5; i++) {
                totals.release(reserve(usd(1), "c" + i).ids(), NOW);
            }
            assertThat(totals.view(TENANT, task, NOW).lines()).hasSize(MoneyTotals.LISTED_MOST);
        }
    }
}
