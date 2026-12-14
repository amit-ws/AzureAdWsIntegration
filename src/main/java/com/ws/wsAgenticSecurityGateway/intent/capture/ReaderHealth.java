package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;

/**
 * Whether this gateway's request reader (the local model that reads the person's message) is working, for the
 * Request reader card (build order step 19). The reader is local to each gateway copy, so this is kept in memory, per
 * copy; the counts over time come from the stored requests instead.
 *
 * <p>Two sources keep it current: a check every few seconds (the model server's {@code /health}, then the models it
 * serves, compared with the approved model's name) on gateways that run background jobs, and every real read (an
 * answer shows the reader is up and which model ran; a refused connection shows it is down; a successful read is the
 * last success). A slow or unsure read doesn't change whether the reader is up.
 *
 * <p>Nothing here sees the person's words: the check sends none, and reads only report their outcome.
 */
@Slf4j
@Service
public class ReaderHealth {

    /** Whether the reader can be used. */
    public enum State {
        /** It answers, and runs the approved model (or the models it runs couldn't be listed). */
        UP,
        /** It answers, but runs another model than the approved one: every read falls back. */
        WRONG_MODEL,
        /** It is starting (loading its model). */
        LOADING,
        /** It can't be reached, or answers its health check with an error. */
        DOWN,
        /** No reader address is set. */
        NOT_SET_UP,
        /** Not checked yet. */
        NOT_CHECKED
    }

    /** Whether the running model's name matched the approved one, as last seen. */
    public enum ModelCheck { MATCHES, DIFFERS, UNKNOWN }

    /**
     * The reader as last seen.
     *
     * @param state           whether it can be used
     * @param since           when it last changed to this state (null before the first check or read)
     * @param checkedAt       when it was last checked or used (null before that)
     * @param detail          why it is down or starting, in plain words (null when up)
     * @param approvedModel   the model the gateway is set to use
     * @param runningModel    the model the reader last said it runs (null until it answered)
     * @param modelCheck      whether those two names matched
     * @param lastSuccessAt   when it last read a message (null if never since this gateway started)
     * @param lastFallbackAt  when a message last fell back to the safe defaults (null if never since start)
     * @param lastFallbackCause the capture cause of that fallback, as recorded (null if never)
     * @param checkEverySeconds how often it is checked; 0 where this gateway doesn't check it
     * @param readTimeoutMs   how long a read may take before it falls back
     */
    public record Snapshot(State state, Instant since, Instant checkedAt, String detail, String approvedModel,
                           String runningModel, ModelCheck modelCheck, Instant lastSuccessAt, Instant lastFallbackAt,
                           String lastFallbackCause, long checkEverySeconds, long readTimeoutMs) {
    }

    static final String UNREACHABLE = "It couldn't be reached.";
    static final String NO_ANSWER = "It didn't answer the check in time.";
    static final String CHECK_ERROR = "It answered the check with an error.";
    static final String STARTING = "It is starting (loading its model).";
    static final String NO_ADDRESS = "No reader address is set.";

    private static final ObjectMapper JSON = new ObjectMapper();

    private final IntentProperties properties;
    private final String baseUrl;
    private final HttpClient http;
    private final Duration checkTimeout;
    private final Clock clock;

    private State state = State.NOT_CHECKED;
    private Instant since;
    private Instant checkedAt;
    private String detail;
    private String runningModel;
    private ModelCheck modelCheck = ModelCheck.UNKNOWN;
    private Instant lastSuccessAt;
    private Instant lastFallbackAt;
    private String lastFallbackCause;

    @Autowired
    public ReaderHealth(IntentProperties properties) {
        this(properties, Clock.systemUTC());
    }

    ReaderHealth(IntentProperties properties, Clock clock) {
        this.properties = properties;
        this.clock = clock;
        IntentProperties.Capture c = properties.getCapture();
        String u = c.getUrl() == null ? "" : c.getUrl().trim();
        while (u.endsWith("/")) {
            u = u.substring(0, u.length() - 1);
        }
        this.baseUrl = u;
        this.checkTimeout = c.getHealthCheckTimeout();
        Duration connect = c.getConnectTimeout().compareTo(checkTimeout) < 0 ? c.getConnectTimeout() : checkTimeout;
        this.http = u.isEmpty() ? null : HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(connect)
                .build();
        if (http == null) {
            state = State.NOT_SET_UP;
            detail = NO_ADDRESS;
        }
    }

    /** The scheduled check, on gateways that run background jobs only (test boots and shared-database tests don't). */
    @Scheduled(fixedDelayString = "${ws.gateway.intent.capture.health-check-ms:20000}",
            initialDelayString = "${ws.gateway.intent.capture.health-check-initial-ms:2000}")
    public void scheduledCheck() {
        if (properties.isBackgroundJobs()) {
            check();
        }
    }

    /** Checks the reader now and returns what it found. Never throws. */
    public Snapshot check() {
        if (http == null) {
            return snapshot();
        }
        Answer health = get("/health");
        Instant now = clock.instant();
        if (health.status() == 200) {
            Answer models = get("/v1/models");
            List<String> ids = models.status() == 200 ? modelIds(models.body()) : null;
            synchronized (this) {
                if (ids != null) {
                    String approved = properties.getCapture().getModelId();
                    runningModel = ids.contains(approved) ? approved : ids.isEmpty() ? null : ids.get(0);
                    modelCheck = ids.contains(approved) ? ModelCheck.MATCHES
                            : ids.isEmpty() ? ModelCheck.UNKNOWN : ModelCheck.DIFFERS;
                }
                moveTo(modelCheck == ModelCheck.DIFFERS ? State.WRONG_MODEL : State.UP, null, now);
            }
        } else if (health.status() == 503) {
            moveTo(State.LOADING, STARTING, now);
        } else if (health.status() == TIMED_OUT) {
            moveTo(State.DOWN, NO_ANSWER, now);
        } else if (health.status() == NO_CONNECTION) {
            moveTo(State.DOWN, UNREACHABLE, now);
        } else {
            moveTo(State.DOWN, CHECK_ERROR, now);
        }
        return snapshot();
    }

    /** A read got an answer: the reader is up, and ran this model (as it says). */
    public void answered(String servedModel) {
        Instant now = clock.instant();
        synchronized (this) {
            if (servedModel != null && !servedModel.isBlank()) {
                runningModel = servedModel;
                modelCheck = servedModel.equals(properties.getCapture().getModelId()) ? ModelCheck.MATCHES
                        : ModelCheck.DIFFERS;
            }
            moveTo(modelCheck == ModelCheck.DIFFERS ? State.WRONG_MODEL : State.UP, null, now);
        }
    }

    /**
     * A read got no usable answer, for this capture cause. Only a refused connection says the reader is down; a slow or
     * failed read says nothing about whether it is up, so it changes nothing here (the next check tells).
     */
    public void failed(String cause) {
        if (ReaderCauses.unreachable(cause) && http != null) {
            moveTo(State.DOWN, UNREACHABLE, clock.instant());
        }
    }

    /** How a read ended: {@code MODEL} (the reader read the message) or the fallback's cause. */
    public synchronized void outcome(String outcome) {
        Instant now = clock.instant();
        if ("MODEL".equals(outcome)) {
            lastSuccessAt = now;
        } else {
            lastFallbackAt = now;
            lastFallbackCause = outcome;
        }
    }

    /**
     * The reader as last seen. While it isn't answering (down, starting, not set up or not checked yet), which model it
     * runs isn't known: the last one seen is never reported as running, and the name check reads unknown until it
     * answers again.
     */
    public synchronized Snapshot snapshot() {
        IntentProperties.Capture c = properties.getCapture();
        long every = http != null && properties.isBackgroundJobs()
                ? Math.max(1L, c.getHealthCheckMs() / 1000L) : 0L;
        boolean answering = state == State.UP || state == State.WRONG_MODEL;
        return new Snapshot(state, since, checkedAt, detail, c.getModelId(), answering ? runningModel : null,
                answering ? modelCheck : ModelCheck.UNKNOWN, lastSuccessAt, lastFallbackAt, lastFallbackCause, every,
                c.getTimeout().toMillis());
    }

    // ── Helpers ──────────────────────────────────────────────────────────────────────────────────────

    private static final int NO_CONNECTION = 0;
    private static final int TIMED_OUT = -1;

    private record Answer(int status, String body) {
    }

    private synchronized void moveTo(State next, String why, Instant now) {
        checkedAt = now;
        if (next != state) {
            if (next == State.UP) {
                log.info("Request reader is up (model {})", runningModel != null ? runningModel : "not listed");
            } else if (next == State.WRONG_MODEL) {
                log.warn("Request reader runs model '{}', not the approved '{}': messages fall back to the safe "
                        + "defaults", runningModel, properties.getCapture().getModelId());
            } else {
                log.warn("Request reader is {}: {}", next == State.LOADING ? "starting" : "down", why);
            }
            state = next;
            since = now;
        }
        detail = why;
    }

    private Answer get(String path) {
        try {
            HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + path))
                    .timeout(checkTimeout)
                    .header("Accept", "application/json")
                    .GET()
                    .build();
            HttpResponse<String> response = http.send(request,
                    HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            return new Answer(response.statusCode(), response.body());
        } catch (HttpTimeoutException e) {
            return new Answer(TIMED_OUT, null);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return new Answer(NO_CONNECTION, null);
        } catch (IOException | IllegalArgumentException e) {
            return new Answer(NO_CONNECTION, null);
        }
    }

    /** The model ids a model server lists ({@code {"data": [{"id": ...}]}}), or null when the answer isn't that. */
    static List<String> modelIds(String body) {
        try {
            JsonNode data = body == null ? null : JSON.readTree(body).path("data");
            if (data == null || !data.isArray()) {
                return null;
            }
            List<String> ids = new ArrayList<>();
            for (JsonNode m : data) {
                JsonNode id = m.path("id");
                if (id.isTextual() && !id.asText().isBlank()) {
                    ids.add(id.asText());
                }
            }
            return ids;
        } catch (IOException e) {
            return null;
        }
    }
}
