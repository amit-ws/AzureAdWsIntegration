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
import java.util.concurrent.Executor;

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
 * <p><b>The model file (build order step 76).</b> The reader must run the approved model file, not just a model with
 * the approved name. Each check, and every read before the model is asked, asks the reader which file it loaded (its
 * {@code /props}) and looks at that file ({@link ModelFileMeter}): another file than the approved one, or one that
 * couldn't be checked yet, is a reading failure, so the read falls back to the safe defaults and the model isn't
 * asked. Asking on every read means a reader restarted with another file between two checks is still caught.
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
        /** Build order step 76: it answers, but runs another model file than the approved one: every read falls back. */
        WRONG_FILE,
        /**
         * Build order step 76: it answers, but its model file couldn't be checked, or is being checked: reads fall back
         * until it is.
         */
        FILE_UNCHECKED,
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

    /** Build order step 76: whether the reader's model file is the approved one, as last seen. */
    public enum FileCheck { MATCHES, DIFFERS, CHECKING, UNKNOWN }

    /**
     * Build order step 76: the reader's model file as last seen.
     *
     * @param check      whether it is the approved file
     * @param detail     why that isn't known, in plain words (null when it is known, or the reader isn't answering)
     * @param path       the file the reader said it loaded (null when it didn't say, or isn't answering)
     * @param approved   the approved fingerprint (null when none valid is set)
     * @param measured   the file's fingerprint as measured (null until it was measured as it is now)
     * @param measuredAt when it was measured
     * @param bytes      its size when measured
     */
    public record FileView(FileCheck check, String detail, String path, String approved, String measured,
                           Instant measuredAt, Long bytes) {
    }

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
     * @param file            the reader's model file (build order step 76)
     * @param lastSuccessAt   when it last read a message (null if never since this gateway started)
     * @param lastFallbackAt  when a message last fell back to the safe defaults (null if never since start)
     * @param lastFallbackCause the capture cause of that fallback, as recorded (null if never)
     * @param checkEverySeconds how often it is checked; 0 where this gateway doesn't check it
     * @param readTimeoutMs   how long a read may take before it falls back
     */
    public record Snapshot(State state, Instant since, Instant checkedAt, String detail, String approvedModel,
                           String runningModel, ModelCheck modelCheck, FileView file, Instant lastSuccessAt,
                           Instant lastFallbackAt, String lastFallbackCause, long checkEverySeconds,
                           long readTimeoutMs) {
    }

    static final String UNREACHABLE = "It couldn't be reached.";
    static final String NO_ANSWER = "It didn't answer the check in time.";
    static final String CHECK_ERROR = "It answered the check with an error.";
    static final String STARTING = "It is starting (loading its model).";
    static final String NO_ADDRESS = "No reader address is set.";
    static final String FILE_NOT_YET = "Its model file hasn't been checked yet.";

    /** How long the startup warm-up waits for the model file to be measured before it reads. */
    static final Duration WARM_UP_WAIT = Duration.ofMinutes(2);

    private static final ObjectMapper JSON = new ObjectMapper();

    private final IntentProperties properties;
    private final String baseUrl;
    private final HttpClient http;
    private final Duration checkTimeout;
    private final Clock clock;
    private final ModelFileMeter file;

    private State state = State.NOT_CHECKED;
    private Instant since;
    private Instant checkedAt;
    private String detail;
    private String runningModel;
    private ModelCheck modelCheck = ModelCheck.UNKNOWN;
    private FileView fileView;
    private Instant lastSuccessAt;
    private Instant lastFallbackAt;
    private String lastFallbackCause;

    @Autowired
    public ReaderHealth(IntentProperties properties) {
        this(properties, Clock.systemUTC());
    }

    ReaderHealth(IntentProperties properties, Clock clock) {
        this(properties, clock, ReaderHealth::measureInBackground);
    }

    /** @param measurer where the model file is measured (build order step 76); tests may measure in place */
    ReaderHealth(IntentProperties properties, Clock clock, Executor measurer) {
        this.properties = properties;
        this.clock = clock;
        IntentProperties.Capture c = properties.getCapture();
        this.file = new ModelFileMeter(c.getModelFileS256(), c.getModelFileRecheck(), clock, measurer);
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
            Answer props = get("/props");
            FileView f = view(file.look(props.status() == 200 ? modelPath(props.body()) : null));
            synchronized (this) {
                if (ids != null) {
                    listed(ids);
                }
                fileView = f;
                moveTo(answeringState(), answeringDetail(), now);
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
            moveTo(answeringState(), answeringDetail(), now);
        }
    }

    /**
     * Build order step 76: before the model is asked, whether the reader runs the approved model file. Asks the reader
     * which file it loaded (it may have restarted with another since the last check) and looks at that file. Null when
     * it is the approved file; else the read's capture cause: {@value ReaderCauses#FILE_MISMATCH_CAUSE} for another
     * file, {@value ReaderCauses#FILE_UNCHECKED_CAUSE} for one that couldn't be checked or is being checked, and the
     * usual causes when the reader can't be reached, is starting or doesn't answer in time. With {@code tell} (a
     * person's read), what it found is kept for the card; an admin's sample read leaves the card as it is. Never
     * throws.
     */
    public String fileCause(boolean tell) {
        if (http == null) {
            return null; // no reader address: the read itself falls back
        }
        try {
            Answer props = get("/props");
            if (props.status() == NO_CONNECTION) {
                if (tell) {
                    failed("model-down");
                }
                return "model-down";
            }
            if (props.status() == 503) {
                if (tell) {
                    moveTo(State.LOADING, STARTING, clock.instant());
                }
                return "model-down";
            }
            if (props.status() == TIMED_OUT) {
                return "timeout";
            }
            List<String> ids = null;
            if (tell && !answeringNow()) {
                // It answers again (at start, or after it was down or loading): which model it runs, read as the check
                // reads it, so the card never shows an answering reader whose model just isn't known yet.
                Answer models = get("/v1/models");
                ids = models.status() == 200 ? modelIds(models.body()) : null;
            }
            FileView f = view(file.look(props.status() == 200 ? modelPath(props.body()) : null));
            if (tell) {
                synchronized (this) {
                    if (ids != null) {
                        listed(ids);
                    }
                    fileView = f;
                    moveTo(answeringState(), answeringDetail(), clock.instant());
                }
            }
            return f.check() == FileCheck.MATCHES ? null
                    : f.check() == FileCheck.DIFFERS ? ReaderCauses.FILE_MISMATCH_CAUSE
                    : ReaderCauses.FILE_UNCHECKED_CAUSE;
        } catch (RuntimeException e) {
            log.warn("Request reader's model file couldn't be checked ({})", e.getClass().getSimpleName());
            return ReaderCauses.FILE_UNCHECKED_CAUSE;
        }
    }

    /**
     * Build order step 76: looks at the reader's model file now and waits, up to the time given, while it is being
     * measured, so the startup warm-up reads with a checked file. Changes nothing on the card. Never throws.
     */
    public void awaitFile(Duration atMost) {
        if (http == null) {
            return;
        }
        try {
            Answer props = get("/props");
            if (props.status() == 200) {
                file.await(modelPath(props.body()), atMost);
            }
        } catch (RuntimeException e) {
            // the warm-up goes on: its read checks the file again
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
        boolean answering = answering(state);
        // Which file it runs isn't known either while it isn't answering: only the approved fingerprint is.
        FileView f = answering && fileView != null ? fileView
                : new FileView(FileCheck.UNKNOWN, answering ? FILE_NOT_YET : file.pinProblem(), null, file.approved(),
                null, null, null);
        return new Snapshot(state, since, checkedAt, detail, c.getModelId(), answering ? runningModel : null,
                answering ? modelCheck : ModelCheck.UNKNOWN, f, lastSuccessAt, lastFallbackAt, lastFallbackCause,
                every, c.getTimeout().toMillis());
    }

    // ── Helpers ──────────────────────────────────────────────────────────────────────────────────────

    private static final int NO_CONNECTION = 0;
    private static final int TIMED_OUT = -1;

    private record Answer(int status, String body) {
    }

    /** The models the reader lists: the one it runs (the approved one when listed), and whether it's approved. */
    private void listed(List<String> ids) {
        String approved = properties.getCapture().getModelId();
        runningModel = ids.contains(approved) ? approved : ids.isEmpty() ? null : ids.get(0);
        modelCheck = ids.contains(approved) ? ModelCheck.MATCHES
                : ids.isEmpty() ? ModelCheck.UNKNOWN : ModelCheck.DIFFERS;
    }

    private synchronized boolean answeringNow() {
        return answering(state);
    }

    /** Whether the reader answers in this state (up, or answering with a model or file that isn't approved). */
    private static boolean answering(State s) {
        return s == State.UP || s == State.WRONG_MODEL || s == State.WRONG_FILE || s == State.FILE_UNCHECKED;
    }

    /** The state of a reader that answers: the model's name first, then its file (build order step 76). */
    private State answeringState() {
        if (modelCheck == ModelCheck.DIFFERS) {
            return State.WRONG_MODEL;
        }
        FileCheck f = fileView == null ? FileCheck.UNKNOWN : fileView.check();
        return f == FileCheck.MATCHES ? State.UP : f == FileCheck.DIFFERS ? State.WRONG_FILE : State.FILE_UNCHECKED;
    }

    /** Why a reader that answers can't be used yet, when that is its file; else null. */
    private String answeringDetail() {
        if (answeringState() != State.FILE_UNCHECKED) {
            return null;
        }
        return fileView == null || fileView.detail() == null ? FILE_NOT_YET : fileView.detail();
    }

    private FileView view(ModelFileMeter.Look l) {
        ModelFileMeter.Measured m = l.measured();
        return new FileView(l.check(), l.detail(), l.path(), file.approved(), m == null ? null : m.s256(),
                m == null ? null : m.at(), m == null ? null : m.bytes());
    }

    private static void measureInBackground(Runnable r) {
        Thread t = new Thread(r, "intent-reader-file-check");
        t.setDaemon(true);
        t.start();
    }

    private synchronized void moveTo(State next, String why, Instant now) {
        checkedAt = now;
        if (next != state) {
            if (next == State.UP) {
                log.info("Request reader is up (model {})", runningModel != null ? runningModel : "not listed");
            } else if (next == State.WRONG_MODEL) {
                log.warn("Request reader runs model '{}', not the approved '{}': messages fall back to the safe "
                        + "defaults", runningModel, properties.getCapture().getModelId());
            } else if (next == State.WRONG_FILE) {
                log.warn("Request reader runs another model file than the approved one ({}): messages fall back to "
                        + "the safe defaults", fileView == null ? "not named" : fileView.path());
            } else if (next == State.FILE_UNCHECKED) {
                log.info("Request reader's model file isn't checked yet ({}): messages fall back to the safe "
                        + "defaults until it is", why);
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

    /** The model file a llama.cpp server says it loaded (its {@code /props} {@code model_path}), or null. */
    static String modelPath(String body) {
        try {
            JsonNode p = body == null ? null : JSON.readTree(body).path("model_path");
            return p != null && p.isTextual() && !p.asText().isBlank() ? p.asText() : null;
        } catch (IOException e) {
            return null;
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
