package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Build order step 19: the reader's state as the checks and the real reads find it. Against a fake model server:
 * up with the approved model, another model, starting, down, an error, too slow, no address; reads move it (a refused
 * connection means down, an answer means up, a slow or unsure read changes nothing), and it recovers.
 */
class ReaderHealthTest {

    private static final String APPROVED = "qwen3.5-4b-q4km";

    private HttpServer server;
    private final List<String> seen = new CopyOnWriteArrayList<>();
    private volatile int healthStatus = 200;
    private volatile long healthDelayMs = 0;
    private volatile int modelsStatus = 200;
    private volatile String modelsBody = "{\"object\":\"list\",\"data\":[{\"id\":\"" + APPROVED + "\"}]}";
    private final MovableClock clock = new MovableClock(Instant.parse("2026-12-14T10:00:00Z"));

    @AfterEach
    void stop() {
        if (server != null) {
            server.stop(0);
        }
    }

    private String startServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/health", ex -> {
            seen.add(ex.getRequestMethod() + " " + ex.getRequestURI().getPath());
            if (healthDelayMs > 0) {
                try {
                    Thread.sleep(healthDelayMs);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            reply(ex, healthStatus, healthStatus == 200 ? "{\"status\":\"ok\"}" : "{\"error\":\"loading\"}");
        });
        server.createContext("/v1/models", ex -> {
            seen.add(ex.getRequestMethod() + " " + ex.getRequestURI().getPath());
            reply(ex, modelsStatus, modelsBody);
        });
        server.setExecutor(java.util.concurrent.Executors.newCachedThreadPool());
        server.start();
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    private static void reply(HttpExchange ex, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        ex.sendResponseHeaders(status, bytes.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(bytes);
        }
    }

    private ReaderHealth health(String url) {
        IntentProperties p = new IntentProperties();
        p.getCapture().setUrl(url);
        p.getCapture().setHealthCheckTimeout(Duration.ofMillis(800));
        return new ReaderHealth(p, clock);
    }

    @Test
    @DisplayName("up: the health check answers and the approved model is listed")
    void up() throws IOException {
        ReaderHealth h = health(startServer());
        ReaderHealth.Snapshot s = h.check();
        assertThat(s.state()).isEqualTo(ReaderHealth.State.UP);
        assertThat(s.runningModel()).isEqualTo(APPROVED);
        assertThat(s.modelCheck()).isEqualTo(ReaderHealth.ModelCheck.MATCHES);
        assertThat(s.detail()).isNull();
        assertThat(s.since()).isEqualTo(clock.instant());
        assertThat(s.checkedAt()).isEqualTo(clock.instant());
        assertThat(seen).containsExactly("GET /health", "GET /v1/models");
    }

    @Test
    @DisplayName("another model than the approved one: the reader answers but every read would fall back")
    void wrongModel() throws IOException {
        modelsBody = "{\"data\":[{\"id\":\"some-other-model\"}]}";
        ReaderHealth.Snapshot s = health(startServer()).check();
        assertThat(s.state()).isEqualTo(ReaderHealth.State.WRONG_MODEL);
        assertThat(s.runningModel()).isEqualTo("some-other-model");
        assertThat(s.modelCheck()).isEqualTo(ReaderHealth.ModelCheck.DIFFERS);
        assertThat(s.approvedModel()).isEqualTo(APPROVED);
    }

    @Test
    @DisplayName("the models can't be listed: up, with the name check unknown (the reads still compare the name)")
    void modelsNotListed() throws IOException {
        modelsStatus = 404;
        ReaderHealth.Snapshot s = health(startServer()).check();
        assertThat(s.state()).isEqualTo(ReaderHealth.State.UP);
        assertThat(s.modelCheck()).isEqualTo(ReaderHealth.ModelCheck.UNKNOWN);
        assertThat(s.runningModel()).isNull();
    }

    @Test
    @DisplayName("starting (the server answers 503 while it loads its model)")
    void loading() throws IOException {
        healthStatus = 503;
        ReaderHealth.Snapshot s = health(startServer()).check();
        assertThat(s.state()).isEqualTo(ReaderHealth.State.LOADING);
        assertThat(s.detail()).isEqualTo(ReaderHealth.STARTING);
        assertThat(seen).containsExactly("GET /health");
    }

    @Test
    @DisplayName("down: nothing answers at the address")
    void down() {
        ReaderHealth.Snapshot s = health("http://127.0.0.1:1").check();
        assertThat(s.state()).isEqualTo(ReaderHealth.State.DOWN);
        assertThat(s.detail()).isEqualTo(ReaderHealth.UNREACHABLE);
    }

    @Test
    @DisplayName("down: the health check answers with an error, or not in time")
    void errorOrSlow() throws IOException {
        String url = startServer();
        healthStatus = 500;
        assertThat(health(url).check().detail()).isEqualTo(ReaderHealth.CHECK_ERROR);

        healthStatus = 200;
        healthDelayMs = 2_000;
        ReaderHealth.Snapshot s = health(url).check();
        assertThat(s.state()).isEqualTo(ReaderHealth.State.DOWN);
        assertThat(s.detail()).isEqualTo(ReaderHealth.NO_ANSWER);
    }

    @Test
    @DisplayName("no address set: not set up, nothing is called, and it isn't checked on a schedule")
    void notSetUp() {
        ReaderHealth h = health(" ");
        ReaderHealth.Snapshot s = h.check();
        assertThat(s.state()).isEqualTo(ReaderHealth.State.NOT_SET_UP);
        assertThat(s.detail()).isEqualTo(ReaderHealth.NO_ADDRESS);
        assertThat(s.checkEverySeconds()).isZero();
        h.failed("not-configured");
        assertThat(h.snapshot().state()).isEqualTo(ReaderHealth.State.NOT_SET_UP);
    }

    @Test
    @DisplayName("reads move the state: a refused connection is down, an answer is up again with the time it changed; "
            + "a slow or unsure read changes nothing")
    void readsMoveIt() throws IOException {
        ReaderHealth h = health(startServer());
        h.check();
        Instant upSince = h.snapshot().since();

        clock.move(Duration.ofSeconds(5));
        h.failed("timeout");
        h.outcome("timeout");
        assertThat(h.snapshot().state()).isEqualTo(ReaderHealth.State.UP);
        assertThat(h.snapshot().since()).isEqualTo(upSince);
        assertThat(h.snapshot().checkedAt()).as("a slow read isn't a check").isEqualTo(upSince);
        assertThat(h.snapshot().lastFallbackCause()).isEqualTo("timeout");

        clock.move(Duration.ofSeconds(5));
        h.failed("model-down");
        h.outcome("model-down");
        assertThat(h.snapshot().state()).isEqualTo(ReaderHealth.State.DOWN);
        assertThat(h.snapshot().since()).isEqualTo(clock.instant());
        assertThat(h.snapshot().detail()).isEqualTo(ReaderHealth.UNREACHABLE);
        assertThat(h.snapshot().lastFallbackAt()).isEqualTo(clock.instant());

        clock.move(Duration.ofSeconds(5));
        h.answered(APPROVED);
        h.outcome("unsure");
        assertThat(h.snapshot().state()).isEqualTo(ReaderHealth.State.UP);
        assertThat(h.snapshot().since()).isEqualTo(clock.instant());
        assertThat(h.snapshot().lastSuccessAt()).isNull();
        assertThat(h.snapshot().lastFallbackCause()).isEqualTo("unsure");

        clock.move(Duration.ofSeconds(5));
        h.answered(APPROVED);
        h.outcome("MODEL");
        assertThat(h.snapshot().lastSuccessAt()).isEqualTo(clock.instant());
        assertThat(h.snapshot().since()).isEqualTo(clock.instant().minusSeconds(5));
    }

    @Test
    @DisplayName("a read that ran another model shows the wrong model; the check then sees the approved one again")
    void readRanAnotherModel() throws IOException {
        ReaderHealth h = health(startServer());
        h.answered("some-other-model");
        assertThat(h.snapshot().state()).isEqualTo(ReaderHealth.State.WRONG_MODEL);
        assertThat(h.snapshot().runningModel()).isEqualTo("some-other-model");
        assertThat(h.check().state()).isEqualTo(ReaderHealth.State.UP);
        assertThat(h.snapshot().modelCheck()).isEqualTo(ReaderHealth.ModelCheck.MATCHES);
    }

    @Test
    @DisplayName("down, then the reader comes back: the next check finds it up; while down, the model it runs is "
            + "unknown (the last one seen isn't shown as running)")
    void recovers() throws IOException {
        ReaderHealth h = health(startServer());
        h.check();
        assertThat(h.snapshot().runningModel()).isEqualTo(APPROVED);
        h.failed("model-down");
        assertThat(h.snapshot().state()).isEqualTo(ReaderHealth.State.DOWN);
        assertThat(h.snapshot().runningModel()).isNull();
        assertThat(h.snapshot().modelCheck()).isEqualTo(ReaderHealth.ModelCheck.UNKNOWN);
        assertThat(h.snapshot().approvedModel()).isEqualTo(APPROVED);
        clock.move(Duration.ofSeconds(20));
        assertThat(h.check().state()).isEqualTo(ReaderHealth.State.UP);
        assertThat(h.snapshot().since()).isEqualTo(clock.instant());
        assertThat(h.snapshot().runningModel()).isEqualTo(APPROVED);
        assertThat(h.snapshot().modelCheck()).isEqualTo(ReaderHealth.ModelCheck.MATCHES);
    }

    @Test
    @DisplayName("the schedule checks only where background jobs run (test boots never call the reader)")
    void scheduleOnlyWithBackgroundJobs() throws IOException {
        String url = startServer();
        IntentProperties p = new IntentProperties();
        p.getCapture().setUrl(url);
        p.setBackgroundJobs(false);
        ReaderHealth off = new ReaderHealth(p, clock);
        off.scheduledCheck();
        assertThat(seen).isEmpty();
        assertThat(off.snapshot().state()).isEqualTo(ReaderHealth.State.NOT_CHECKED);
        assertThat(off.snapshot().checkEverySeconds()).isZero();

        p.setBackgroundJobs(true);
        off.scheduledCheck();
        assertThat(seen).contains("GET /health");
        assertThat(off.snapshot().checkEverySeconds()).isEqualTo(20);
        assertThat(off.snapshot().readTimeoutMs()).isEqualTo(4000);
    }

    @Test
    @DisplayName("the model list is read only from its usual shape")
    void modelIds() {
        assertThat(ReaderHealth.modelIds("{\"data\":[{\"id\":\"a\"},{\"id\":\"\"},{\"x\":1},{\"id\":\"b\"}]}"))
                .containsExactly("a", "b");
        assertThat(ReaderHealth.modelIds("{\"data\":{}}")).isNull();
        assertThat(ReaderHealth.modelIds("not json")).isNull();
        assertThat(ReaderHealth.modelIds(null)).isNull();
    }

    /** A clock the test moves. */
    static final class MovableClock extends Clock {
        private volatile Instant now;

        MovableClock(Instant start) {
            this.now = start;
        }

        void move(Duration d) {
            now = now.plus(d);
        }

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
}
