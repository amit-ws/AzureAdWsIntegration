package com.ws.wsAgenticSecurityGateway.protocol.readiness;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.boot.availability.AvailabilityChangeEvent;
import org.springframework.boot.availability.ReadinessState;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The protocol doors take requests only once the gateway has finished starting (engine plan section 19, Step 49): its
 * own readiness, which Spring Boot reports after every startup task and every once-started task has run, and turns off
 * again when the gateway stops taking traffic.
 */
class DoorReadinessTest {

    private static final Instant STARTED = Instant.parse("2026-12-14T22:09:20Z");

    private final MutableClock clock = new MutableClock(STARTED.plusSeconds(1));
    private final DoorReadiness doors = new DoorReadiness(clock, STARTED);

    private void readiness(ReadinessState state) {
        doors.onReadiness(new AvailabilityChangeEvent<>(this, state));
    }

    @Test
    @DisplayName("the doors are closed while the gateway starts, and say since when and how many were turned away")
    void closedWhileStarting() {
        assertThat(doors.state()).isEqualTo(DoorReadiness.State.STARTING);
        assertThat(doors.takesRequests()).isFalse();
        doors.turnedAway("/mcp");
        doors.turnedAway("/a2a");

        Map<String, Object> shown = doors.describe();

        assertThat(shown).containsEntry("state", "starting").containsEntry("since", STARTED.toString())
                .containsEntry("turnedAway", 2L);
    }

    @Test
    @DisplayName("they open once the gateway reports it takes traffic, from that moment, with no count shown")
    void openOnReadiness() {
        doors.turnedAway("/mcp");
        clock.now = STARTED.plusSeconds(34);

        readiness(ReadinessState.ACCEPTING_TRAFFIC);

        assertThat(doors.takesRequests()).isTrue();
        assertThat(doors.describe()).containsEntry("state", "ready")
                .containsEntry("since", STARTED.plusSeconds(34).toString()).doesNotContainKey("turnedAway");
    }

    @Test
    @DisplayName("they close when the gateway stops taking traffic, as on shutdown, with words that don't say "
            + "starting; a second ready report changes nothing")
    void closeWhenTrafficStops() {
        readiness(ReadinessState.ACCEPTING_TRAFFIC);
        Instant opened = clock.now;
        clock.now = clock.now.plusSeconds(5);
        readiness(ReadinessState.ACCEPTING_TRAFFIC);
        assertThat(doors.describe()).containsEntry("since", opened.toString());

        clock.now = clock.now.plusSeconds(60);
        readiness(ReadinessState.REFUSING_TRAFFIC);
        doors.turnedAway("/mcp");

        assertThat(doors.state()).isEqualTo(DoorReadiness.State.NOT_READY);
        assertThat(doors.takesRequests()).isFalse();
        assertThat(doors.describe()).containsEntry("state", "not-ready")
                .containsEntry("since", clock.now.toString()).containsEntry("turnedAway", 1L);
    }

    @Test
    @DisplayName("a report that traffic is refused before the gateway was ever ready leaves it starting")
    void refusedBeforeReadyStaysStarting() {
        readiness(ReadinessState.REFUSING_TRAFFIC);

        assertThat(doors.state()).isEqualTo(DoorReadiness.State.STARTING);
        assertThat(doors.describe()).containsEntry("since", STARTED.toString());
    }

    @Test
    @DisplayName("turned-away requests are counted afresh each time the doors close")
    void countStartsAfreshEachClose() {
        doors.turnedAway("/mcp");
        doors.turnedAway("/mcp");
        readiness(ReadinessState.ACCEPTING_TRAFFIC);
        readiness(ReadinessState.REFUSING_TRAFFIC);

        assertThat(doors.describe()).containsEntry("turnedAway", 0L);
    }

    @Test
    @DisplayName("the gateway's own start time is the 'starting since' of a real gateway")
    void startTimeOfTheProcess() {
        DoorReadiness real = new DoorReadiness();

        Instant since = Instant.parse((String) real.describe().get("since"));

        assertThat(since).isBefore(Instant.now().plusSeconds(1));
        assertThat(real.state()).isEqualTo(DoorReadiness.State.STARTING);
    }

    private static final class MutableClock extends Clock {
        Instant now;

        MutableClock(Instant now) {
            this.now = now;
        }

        @Override
        public ZoneOffset getZone() {
            return ZoneOffset.UTC;
        }

        @Override
        public Clock withZone(java.time.ZoneId zone) {
            return this;
        }

        @Override
        public Instant instant() {
            return now;
        }
    }
}
