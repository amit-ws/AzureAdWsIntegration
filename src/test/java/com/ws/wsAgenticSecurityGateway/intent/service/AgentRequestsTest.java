package com.ws.wsAgenticSecurityGateway.intent.service;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;
import java.util.function.Predicate;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Build order step 73: an agent can't pick between a person's live requests. The gateway keeps which of the person's
 * requests it handed each agent, for a token's life; a step on a token for an earlier request is stopped by a later
 * one that is still live, unless the agent was handed the earlier one again since.
 */
class AgentRequestsTest {

    private static final String IDP = "https://idp.example/realms/r";
    private static final Instant T0 = Instant.parse("2026-12-21T09:00:00.250Z");

    /** A clock the test moves. */
    private static final class Moving extends Clock {
        Instant now = T0;

        @Override
        public ZoneId getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }

    private final Moving clock = new Moving();
    private final AgentRequests handed = new AgentRequests(clock);
    private final Set<UUID> ended = new HashSet<>();
    private final Predicate<UUID> live = id -> !ended.contains(id);
    private final UUID a = UUID.randomUUID();
    private final UUID b = UUID.randomUUID();
    private final UUID c = UUID.randomUUID();

    private void hand(UUID task, String jti, Instant at) {
        handed.handedOff("acme", "sub-1", IDP, "advisor", task, jti, at);
    }

    private UUID stops(UUID task, String jti, Instant issuedAt) {
        return handed.movedOnTo("acme", "sub-1", IDP, "advisor", task, jti, issuedAt, live).orElse(null);
    }

    @Test
    @DisplayName("a token for an earlier request is stopped once the agent is handed a later one of the same person; "
            + "the later one's tokens, and any other agent's or person's, aren't")
    void newerWins() {
        hand(a, "jti-a1", T0);
        assertThat(stops(a, "jti-a1", T0)).as("nothing newer yet").isNull();
        hand(a, "jti-a2", T0.plusMillis(100));
        assertThat(stops(a, "jti-a1", T0)).as("the same request again stops nothing").isNull();

        hand(b, "jti-b1", T0.plusMillis(200));
        assertThat(stops(a, "jti-a1", T0)).isEqualTo(b);
        assertThat(stops(a, "jti-a2", T0)).isEqualTo(b);
        assertThat(stops(b, "jti-b1", T0)).isNull();

        assertThat(handed.movedOnTo("acme", "sub-1", IDP, "market-data", a, "jti-a1", T0, live))
                .as("another agent").isEmpty();
        assertThat(handed.movedOnTo("acme", "sub-2", IDP, "advisor", a, "jti-a1", T0, live))
                .as("another person").isEmpty();
        assertThat(handed.movedOnTo("acme", "sub-1", "https://other.example/realms/r", "advisor", a, "jti-a1", T0,
                live)).as("the same account at another sign-in provider is another person").isEmpty();
        assertThat(handed.movedOnTo("beta", "sub-1", IDP, "advisor", a, "jti-a1", T0, live))
                .as("another tenant").isEmpty();
    }

    @Test
    @DisplayName("only a live request stops a step: once the later one ends, the earlier one goes on; the newest live "
            + "one is named")
    void onlyLive() {
        hand(a, "jti-a", T0);
        hand(b, "jti-b", T0.plusMillis(10));
        hand(c, "jti-c", T0.plusMillis(20));
        assertThat(stops(a, "jti-a", T0)).isEqualTo(c);
        ended.add(c);
        assertThat(stops(a, "jti-a", T0)).isEqualTo(b);
        ended.add(b);
        assertThat(stops(a, "jti-a", T0)).isNull();
    }

    @Test
    @DisplayName("handed the earlier request again (the person finishing its answer, say), the agent is on it: an "
            + "older token for it goes on, and the request in between is the older one now")
    void handedAgain() {
        hand(a, "jti-a1", T0);
        hand(b, "jti-b1", T0.plusMillis(10));
        hand(a, "jti-a2", T0.plusMillis(20));
        assertThat(stops(a, "jti-a1", T0)).isNull();
        assertThat(stops(b, "jti-b1", T0)).isEqualTo(a);
    }

    @Test
    @DisplayName("a token this gateway didn't hand (it started since) is placed by when it was issued, to the second: "
            + "only a hand-off a full second later counts")
    void unknownToken() {
        Instant issued = T0.minusMillis(250); // a token's issue time is kept to the second
        hand(b, "jti-b", T0.plusMillis(300));
        assertThat(stops(a, "jti-unknown", issued)).as("within the second it was issued").isNull();
        hand(c, "jti-c", issued.plusSeconds(1));
        assertThat(stops(a, "jti-unknown", issued)).isEqualTo(c);
        assertThat(stops(a, null, issued)).as("no id at all").isEqualTo(c);
        assertThat(stops(a, null, null)).as("nothing to place it by").isNull();
    }

    @Test
    @DisplayName("hand-offs are kept for a token's life, then forgotten")
    void forgotten() {
        hand(a, "jti-a", T0);
        hand(b, "jti-b", T0.plusSeconds(1));
        clock.now = T0.plusSeconds(1).plus(AgentRequests.KEPT).minusMillis(1);
        assertThat(stops(a, "jti-a", T0)).as("the earlier token's own hand-off is gone: placed by its time")
                .isEqualTo(b);
        clock.now = T0.plusSeconds(1).plus(AgentRequests.KEPT).plusMillis(1);
        assertThat(stops(a, "jti-a", T0)).isNull();
    }

    @Test
    @DisplayName("at most so many hand-offs per agent and person, and so many pairs; the oldest go first")
    void capped() {
        hand(a, "jti-a", T0);
        for (int i = 0; i < AgentRequests.MOST_PER_PAIR; i++) {
            hand(b, "jti-b" + i, T0.plusMillis(1 + i));
        }
        assertThat(stops(b, "jti-b0", T0)).isNull();
        assertThat(stops(a, "jti-a", T0)).as("its own hand-off pushed out: placed by its time")
                .isNull(); // the later ones came within the same second
        hand(b, "jti-late", T0.plusSeconds(2));
        assertThat(stops(a, "jti-a", T0)).isEqualTo(b);

        for (int i = 0; i < AgentRequests.MOST_PAIRS + 5; i++) {
            handed.handedOff("acme", "person-" + i, IDP, "advisor", a, "jti-" + i, T0);
        }
        assertThat(handed.size()).isLessThanOrEqualTo(AgentRequests.MOST_PAIRS);
        clock.now = T0.plus(AgentRequests.KEPT).plusSeconds(5);
        handed.handedOff("acme", "fresh", IDP, "advisor", a, "jti-fresh", clock.now);
        assertThat(handed.size()).as("pairs whose hand-offs ran out go first").isLessThanOrEqualTo(2);
    }

    @Test
    @DisplayName("nothing is kept or asked without the parts: a missing tenant, person, agent or request")
    void missingParts() {
        handed.handedOff(null, "sub-1", IDP, "advisor", a, "j", T0);
        handed.handedOff("acme", null, IDP, "advisor", a, "j", T0);
        handed.handedOff("acme", "sub-1", IDP, null, a, "j", T0);
        handed.handedOff("acme", "sub-1", IDP, "advisor", null, "j", T0);
        handed.handedOff("acme", "sub-1", IDP, "advisor", a, "j", null);
        assertThat(handed.size()).isZero();
        hand(b, "jti-b", T0.plusSeconds(3));
        assertThat(handed.movedOnTo("acme", "sub-1", IDP, "advisor", null, "j", T0, live)).isEmpty();
        assertThat(handed.movedOnTo("acme", "sub-1", IDP, "advisor", a, "j", T0, null)).isEmpty();
        assertThat(handed.movedOnTo("acme", "sub-1", null, "advisor", a, "j", T0, live))
                .as("no provider is its own person").isEmpty();
    }
}
