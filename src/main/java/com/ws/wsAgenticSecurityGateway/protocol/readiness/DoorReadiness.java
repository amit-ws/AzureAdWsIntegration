package com.ws.wsAgenticSecurityGateway.protocol.readiness;

import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.availability.AvailabilityChangeEvent;
import org.springframework.boot.availability.ReadinessState;
import org.springframework.context.event.EventListener;
import org.springframework.stereotype.Component;

import java.lang.management.ManagementFactory;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Whether the protocol doors take requests (engine plan section 19, Step 49). Not until the gateway has finished
 * starting: its startup tasks have run (its tool servers connected or given up on, both tool doors built) and the
 * work it does once started is done (the agent registry, the policies and the custom attributes loaded). That moment
 * is the application's own readiness, the state a readiness probe reads: Spring Boot reports it ready only after all
 * of that. Before then a request reached a door that couldn't serve it yet, or one whose policies weren't loaded, and
 * got "couldn't handle this request" or a wrong refusal; now it is told the gateway is still starting.
 *
 * <p>After the gateway has been ready, a readiness report that it no longer takes traffic (as on shutdown) closes the
 * doors again, with words that don't say it is starting.
 */
@Component
@Slf4j
public class DoorReadiness {

    /** Where the doors stand. */
    public enum State {
        /** The gateway hasn't finished starting yet. */
        STARTING("starting"),
        /** The doors take requests. */
        READY("ready"),
        /** The gateway was ready and has stopped taking requests (shutting down). */
        NOT_READY("not-ready");

        private final String label;

        State(String label) {
            this.label = label;
        }

        /** How the state is named to the dashboard and to a client the door turns away. */
        public String label() {
            return label;
        }
    }

    private final Clock clock;
    private volatile State state = State.STARTING;
    private volatile Instant since;
    /** Requests turned away since the doors last closed. */
    private final AtomicLong turnedAway = new AtomicLong();

    public DoorReadiness() {
        this(Clock.systemUTC(), Instant.ofEpochMilli(ManagementFactory.getRuntimeMXBean().getStartTime()));
    }

    DoorReadiness(Clock clock, Instant startedAt) {
        this.clock = clock;
        this.since = startedAt;
    }

    /** The application's readiness, as Spring Boot reports it once the gateway has started, and as it changes. */
    @EventListener
    public void onReadiness(AvailabilityChangeEvent<ReadinessState> event) {
        if (event.getState() == ReadinessState.ACCEPTING_TRAFFIC) {
            open();
        } else {
            close();
        }
    }

    synchronized void open() {
        if (state == State.READY) {
            return;
        }
        Instant now = clock.instant();
        long away = turnedAway.getAndSet(0);
        log.info("The protocol doors are open: {} after {} s; {} request(s) were turned away meanwhile",
                state == State.STARTING ? "the gateway finished starting" : "the gateway takes requests again",
                Duration.between(since, now).toSeconds(), away);
        state = State.READY;
        since = now;
    }

    synchronized void close() {
        if (state != State.READY) {
            return;
        }
        state = State.NOT_READY;
        since = clock.instant();
        turnedAway.set(0);
        log.info("The protocol doors are closed: the gateway stopped taking requests");
    }

    public State state() {
        return state;
    }

    /** Whether the doors take requests now. */
    public boolean takesRequests() {
        return state == State.READY;
    }

    /** Counts a request a door turned away; the first one while the doors are closed is logged. */
    void turnedAway(String door) {
        if (turnedAway.incrementAndGet() == 1) {
            log.info("A {} request was turned away: {}; the doors open once it has finished (later ones are only "
                    + "counted)", door, state == State.STARTING ? "the gateway is still starting"
                    : "the gateway isn't taking requests");
        }
    }

    /** For the dashboard's Health page: the doors' state, since when, and how many requests they turned away. */
    public Map<String, Object> describe() {
        Map<String, Object> out = new LinkedHashMap<>();
        State now = state;
        out.put("state", now.label());
        out.put("since", since.toString());
        if (now != State.READY) {
            out.put("turnedAway", turnedAway.get());
        }
        return out;
    }
}
