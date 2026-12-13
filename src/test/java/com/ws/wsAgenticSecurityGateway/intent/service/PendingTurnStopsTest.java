package com.ws.wsAgenticSecurityGateway.intent.service;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;

/** Stops kept for turns that have no request yet (M1 D19): 2 minutes, 20 per person, 50,000 in all, taken once. */
class PendingTurnStopsTest {

    private static final Instant T0 = Instant.parse("2026-12-13T10:00:00Z");

    private static PendingTurnStops.Key key(String sub, String turn) {
        return new PendingTurnStops.Key("amitdev.local", sub, "http://idp", "agent-console", turn);
    }

    @Test
    @DisplayName("kept, then taken once; the key is the whole of tenant, person, sign-in provider, console and turn")
    void takenOnce() {
        PendingTurnStops p = new PendingTurnStops();
        assertThat(p.add(key("a", "t1"), T0)).isTrue();
        assertThat(p.add(key("a", "t1"), T0)).as("the same Stop again is kept once").isTrue();
        assertThat(p.size()).isEqualTo(1);
        assertThat(p.take(new PendingTurnStops.Key("tenant.b", "a", "http://idp", "agent-console", "t1"), T0)).isFalse();
        assertThat(p.take(new PendingTurnStops.Key("amitdev.local", "a", "http://other", "agent-console", "t1"), T0))
                .isFalse();
        assertThat(p.take(new PendingTurnStops.Key("amitdev.local", "a", "http://idp", "other-console", "t1"), T0))
                .isFalse();
        assertThat(p.take(key("b", "t1"), T0)).isFalse();
        assertThat(p.take(key("a", "t1"), T0)).isTrue();
        assertThat(p.take(key("a", "t1"), T0)).isFalse();
        assertThat(p.size()).isZero();
    }

    @Test
    @DisplayName("an entry lasts 2 minutes: taken just before, not at the limit; old entries are cleared as new ones come")
    void lastsTwoMinutes() {
        PendingTurnStops p = new PendingTurnStops();
        p.add(key("a", "t1"), T0);
        assertThat(p.take(key("a", "t1"), T0.plus(Duration.ofMinutes(2)).minusMillis(1))).isTrue();

        p.add(key("a", "t2"), T0);
        assertThat(p.take(key("a", "t2"), T0.plus(Duration.ofMinutes(2)))).isFalse();

        p.add(key("a", "t3"), T0);
        p.add(key("b", "t4"), T0.plusSeconds(60));
        p.add(key("c", "t5"), T0.plus(Duration.ofMinutes(2)));
        assertThat(p.size()).as("t3 expired and was cleared").isEqualTo(2);
    }

    @Test
    @DisplayName("at most 20 per person: the 21st isn't kept; another person still can; an expired one frees a place")
    void twentyPerPerson() {
        PendingTurnStops p = new PendingTurnStops();
        for (int i = 0; i < PendingTurnStops.MAX_PER_PERSON; i++) {
            assertThat(p.add(key("a", "t" + i), T0)).isTrue();
        }
        assertThat(p.add(key("a", "t-full"), T0)).isFalse();
        assertThat(p.add(key("b", "t-full"), T0)).isTrue();
        assertThat(p.take(key("a", "t0"), T0)).isTrue();
        assertThat(p.add(key("a", "t-full"), T0)).as("a taken one frees a place").isTrue();
        assertThat(p.add(key("a", "t-later"), T0.plus(Duration.ofMinutes(3)))).as("expired ones free places").isTrue();
        assertThat(PendingTurnStops.MAX_PER_PERSON).isEqualTo(20);
    }

    @Test
    @DisplayName("at most 50,000 in all")
    void fiftyThousandInAll() {
        PendingTurnStops p = new PendingTurnStops();
        for (int i = 0; i < PendingTurnStops.MAX_TOTAL; i++) {
            assertThat(p.add(key("person-" + i, "t"), T0)).isTrue();
        }
        assertThat(p.add(key("one-more", "t"), T0)).isFalse();
        assertThat(p.size()).isEqualTo(50_000);
        assertThat(p.add(key("one-more", "t"), T0.plus(Duration.ofMinutes(2)))).as("all expired: room again").isTrue();
        assertThat(p.size()).isEqualTo(1);
    }

    @Test
    @DisplayName("forget drops a kept Stop and frees its place; nothing is kept for a missing key")
    void forget() {
        PendingTurnStops p = new PendingTurnStops();
        p.add(key("a", "t1"), T0);
        p.forget(key("a", "t1"));
        p.forget(key("a", "never"));
        p.forget(null);
        assertThat(p.size()).isZero();
        assertThat(p.add(null, T0)).isFalse();
        assertThat(p.take(null, T0)).isFalse();
    }
}
