package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.FileTime;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executor;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeFalse;

/**
 * Build order step 19: the reader's state as the checks and the real reads find it. Against a fake model server:
 * up with the approved model, another model, starting, down, an error, too slow, no address; reads move it (a refused
 * connection means down, an answer means up, a slow or unsure read changes nothing), and it recovers.
 *
 * <p>Build order step 76: the model file the reader says it loaded is measured against the approved fingerprint. Up
 * only with the approved file; another file, one it doesn't name, one the gateway can't find or read, and one being
 * measured all keep reads from the model; a file rewritten in place (its modified time set back), one swapped while
 * the reader restarts, and one that changes while it is measured are never taken for the measured one.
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

    @TempDir
    Path dir;
    /** The approved model file, as the fake reader names it unless {@link #propsPath} says otherwise. */
    private Path modelFile;
    private volatile int propsStatus = 200;
    private volatile String propsPath;
    private final List<Runnable> queued = new CopyOnWriteArrayList<>();
    /** Measures a file only when the test says so. */
    private final Executor later = queued::add;

    @BeforeEach
    void approvedFile() throws IOException {
        modelFile = dir.resolve("approved-model.gguf");
        write(modelFile, "approved weights ", 3 * 1024 * 1024); // more than one read of the meter's buffer
    }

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
        server.createContext("/props", ex -> {
            seen.add(ex.getRequestMethod() + " " + ex.getRequestURI().getPath());
            String path = propsPath != null ? propsPath : modelFile.toString();
            reply(ex, propsStatus, propsStatus == 200 ? "{\"model_path\":\"" + path.replace("\\", "\\\\")
                    .replace("\"", "\\\"") + "\",\"model_alias\":\"" + APPROVED + "\"}" : "{\"error\":\"no\"}");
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

    /** A reader health whose approved file is {@link #modelFile}, already measured (in place). */
    private ReaderHealth health(String url) {
        ReaderHealth h = health(url, s256(modelFile), Runnable::run);
        h.awaitFile(Duration.ofSeconds(5));
        seen.clear();
        return h;
    }

    private ReaderHealth health(String url, String pin, Executor measurer) {
        IntentProperties p = new IntentProperties();
        p.getCapture().setUrl(url);
        p.getCapture().setHealthCheckTimeout(Duration.ofMillis(800));
        p.getCapture().setModelFileS256(pin);
        return new ReaderHealth(p, clock, measurer);
    }

    private void runQueued() {
        List<Runnable> now = new ArrayList<>(queued);
        queued.clear();
        now.forEach(Runnable::run);
    }

    private static void write(Path file, String text, int bytes) throws IOException {
        byte[] unit = text.getBytes(StandardCharsets.UTF_8);
        byte[] out = new byte[bytes];
        for (int i = 0; i < bytes; i++) {
            out[i] = unit[i % unit.length];
        }
        Files.write(file, out);
    }

    static String s256(Path file) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(Files.readAllBytes(file)));
        } catch (IOException e) {
            throw new java.io.UncheckedIOException(e);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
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
        assertThat(seen).containsExactly("GET /health", "GET /v1/models", "GET /props");
        assertThat(s.file().check()).isEqualTo(ReaderHealth.FileCheck.MATCHES);
        assertThat(s.file().path()).isEqualTo(modelFile.toString());
        assertThat(s.file().measured()).isEqualTo(s256(modelFile)).isEqualTo(s.file().approved());
        assertThat(s.file().bytes()).isEqualTo(3L * 1024 * 1024);
        assertThat(s.file().measuredAt()).isEqualTo(clock.instant());
        assertThat(s.file().detail()).isNull();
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

    // ── Build order step 76: the model file ────────────────────────────────────────────────────────────

    @Test
    @DisplayName("step 76: another model file under the approved name: the reader answers, but runs another file; "
            + "every read is refused before the model is asked, and the card shows both fingerprints")
    void wrongFile() throws IOException {
        String url = startServer();
        ReaderHealth h = health(url, "0".repeat(64), Runnable::run);
        h.awaitFile(Duration.ofSeconds(5));
        ReaderHealth.Snapshot s = h.check();
        assertThat(s.state()).isEqualTo(ReaderHealth.State.WRONG_FILE);
        assertThat(s.runningModel()).as("the name still matches").isEqualTo(APPROVED);
        assertThat(s.modelCheck()).isEqualTo(ReaderHealth.ModelCheck.MATCHES);
        assertThat(s.file().check()).isEqualTo(ReaderHealth.FileCheck.DIFFERS);
        assertThat(s.file().measured()).isEqualTo(s256(modelFile));
        assertThat(s.file().approved()).isEqualTo("0".repeat(64));
        assertThat(h.fileCause(true)).isEqualTo(ReaderCauses.FILE_MISMATCH_CAUSE);
        h.answered(APPROVED);
        assertThat(h.snapshot().state()).as("an answer under the approved name doesn't clear another file")
                .isEqualTo(ReaderHealth.State.WRONG_FILE);
    }

    @Test
    @DisplayName("step 76: the approved fingerprint is taken in any case, around spaces; the approved file passes")
    void pinAnyCase() throws IOException {
        String url = startServer();
        ReaderHealth h = health(url, "  " + s256(modelFile).toUpperCase(Locale.ROOT) + " ", Runnable::run);
        h.awaitFile(Duration.ofSeconds(5));
        assertThat(h.fileCause(true)).isNull();
        assertThat(h.snapshot().state()).isEqualTo(ReaderHealth.State.UP);
        assertThat(h.snapshot().file().approved()).isEqualTo(s256(modelFile));
    }

    @Test
    @DisplayName("step 76: the reader restarted with another file between two checks: the next read finds it before "
            + "the model is asked (not checked while it is measured, then another file); back on the approved file, "
            + "reads go on once it is measured again")
    void restartedWithAnotherFile() throws IOException {
        String url = startServer();
        ReaderHealth h = health(url, s256(modelFile), later);
        h.fileCause(true);
        runQueued();
        assertThat(h.fileCause(true)).isNull();
        assertThat(h.snapshot().state()).isEqualTo(ReaderHealth.State.UP);

        Path other = dir.resolve("other-model.gguf");
        write(other, "other weights ", 3 * 1024 * 1024);
        propsPath = other.toString();
        clock.move(Duration.ofSeconds(3));
        assertThat(h.fileCause(true)).isEqualTo(ReaderCauses.FILE_UNCHECKED_CAUSE);
        assertThat(h.snapshot().state()).isEqualTo(ReaderHealth.State.FILE_UNCHECKED);
        assertThat(h.snapshot().detail()).isEqualTo(ModelFileMeter.CHECKING);
        assertThat(h.snapshot().file().path()).isEqualTo(other.toString());
        assertThat(h.snapshot().file().measured()).as("not taken for the file measured before").isNull();
        assertThat(queued).hasSize(1);
        assertThat(h.fileCause(true)).as("one measure at a time").isEqualTo(ReaderCauses.FILE_UNCHECKED_CAUSE);
        assertThat(queued).hasSize(1);
        runQueued();
        assertThat(h.fileCause(true)).isEqualTo(ReaderCauses.FILE_MISMATCH_CAUSE);
        assertThat(h.snapshot().state()).isEqualTo(ReaderHealth.State.WRONG_FILE);
        assertThat(h.snapshot().since()).isEqualTo(clock.instant());

        propsPath = null;
        assertThat(h.fileCause(true)).isEqualTo(ReaderCauses.FILE_UNCHECKED_CAUSE);
        runQueued();
        assertThat(h.fileCause(true)).isNull();
        assertThat(h.snapshot().state()).isEqualTo(ReaderHealth.State.UP);
    }

    @Test
    @DisplayName("step 76: the approved file rewritten in place, its size kept and its modified time set back, is "
            + "measured again before any read uses it, and is then another file")
    void rewrittenInPlace() throws IOException, InterruptedException {
        String url = startServer();
        ReaderHealth h = health(url, s256(modelFile), later);
        h.fileCause(true);
        runQueued();
        assertThat(h.fileCause(true)).isNull();

        FileTime modified = Files.getLastModifiedTime(modelFile);
        Thread.sleep(20);
        try (var ch = Files.newByteChannel(modelFile, StandardOpenOption.WRITE)) {
            ch.write(java.nio.ByteBuffer.wrap("tampered".getBytes(StandardCharsets.UTF_8)));
        }
        Files.setLastModifiedTime(modelFile, modified);
        assertThat(Files.size(modelFile)).isEqualTo(3L * 1024 * 1024);

        assertThat(h.fileCause(true)).isEqualTo(ReaderCauses.FILE_UNCHECKED_CAUSE);
        runQueued();
        assertThat(h.fileCause(true)).isEqualTo(ReaderCauses.FILE_MISMATCH_CAUSE);
        assertThat(h.snapshot().state()).isEqualTo(ReaderHealth.State.WRONG_FILE);
    }

    @Test
    @DisplayName("step 76: a file that changes while it is measured isn't taken as measured: it is measured again, "
            + "as it is now")
    void changedWhileMeasured() throws IOException {
        String url = startServer();
        ReaderHealth h = health(url, s256(modelFile), later);
        h.fileCause(true);
        java.lang.reflect.Field meter;
        ModelFileMeter m;
        try {
            meter = ReaderHealth.class.getDeclaredField("file");
            meter.setAccessible(true);
            m = (ModelFileMeter) meter.get(h);
        } catch (ReflectiveOperationException e) {
            throw new IllegalStateException(e);
        }
        m.afterReading = () -> {
            m.afterReading = null;
            try {
                Files.write(modelFile, "x".getBytes(StandardCharsets.UTF_8), StandardOpenOption.APPEND);
            } catch (IOException e) {
                throw new IllegalStateException(e);
            }
        };
        runQueued();
        assertThat(h.fileCause(true)).as("the read that matched the pin isn't kept: the file changed under it")
                .isEqualTo(ReaderCauses.FILE_UNCHECKED_CAUSE);
        assertThat(h.snapshot().file().measured()).isNull();
        runQueued();
        assertThat(h.fileCause(true)).isEqualTo(ReaderCauses.FILE_MISMATCH_CAUSE);
        assertThat(h.snapshot().file().bytes()).isEqualTo(3L * 1024 * 1024 + 1);
    }

    @Test
    @DisplayName("step 76: a file that hasn't changed is measured again only after the recheck time, its verdict "
            + "standing meanwhile")
    void measuredAgainLater() throws IOException {
        String url = startServer();
        ReaderHealth h = health(url, s256(modelFile), later);
        h.fileCause(true);
        runQueued();
        assertThat(h.fileCause(true)).isNull();
        Instant first = h.snapshot().file().measuredAt();
        assertThat(first).isEqualTo(clock.instant());
        clock.move(Duration.ofHours(23));
        assertThat(h.fileCause(true)).isNull();
        assertThat(queued).as("not measured again within the day").isEmpty();
        clock.move(Duration.ofHours(2));
        assertThat(h.fileCause(true)).as("the verdict stands while it is measured again").isNull();
        assertThat(queued).hasSize(1);
        runQueued();
        assertThat(h.fileCause(true)).isNull();
        assertThat(h.snapshot().file().measuredAt()).isEqualTo(clock.instant()).isAfter(first);
    }

    @Test
    @DisplayName("step 76: a file it can't check keeps reads from the model, with why in plain words: no file named, "
            + "a file named without its full location, a file not on this machine, and no valid approved fingerprint")
    void cantBeChecked() throws IOException {
        String url = startServer();
        propsStatus = 404;
        ReaderHealth h = health(url);
        assertThat(h.check().state()).isEqualTo(ReaderHealth.State.FILE_UNCHECKED);
        assertThat(h.snapshot().detail()).isEqualTo(ModelFileMeter.NO_PATH);
        assertThat(h.fileCause(true)).isEqualTo(ReaderCauses.FILE_UNCHECKED_CAUSE);

        propsStatus = 200;
        propsPath = "models/approved-model.gguf";
        assertThat(h.check().detail()).isEqualTo(ModelFileMeter.RELATIVE);
        propsPath = dir.resolve("missing.gguf").toString();
        assertThat(h.check().detail()).isEqualTo(ModelFileMeter.NOT_FOUND);
        assertThat(h.fileCause(true)).isEqualTo(ReaderCauses.FILE_UNCHECKED_CAUSE);
        propsPath = null;
        h.awaitFile(Duration.ofSeconds(5));
        assertThat(h.check().state()).isEqualTo(ReaderHealth.State.UP);

        ReaderHealth blank = health(url, " ", later);
        assertThat(blank.check().detail()).isEqualTo(ModelFileMeter.NO_PIN);
        assertThat(blank.fileCause(true)).isEqualTo(ReaderCauses.FILE_UNCHECKED_CAUSE);
        ReaderHealth bad = health(url, "not-a-fingerprint", later);
        assertThat(bad.check().detail()).isEqualTo(ModelFileMeter.BAD_PIN);
        assertThat(bad.snapshot().file().approved()).isNull();
        assertThat(queued).as("nothing is measured without a valid approved fingerprint").isEmpty();
    }

    @Test
    @DisplayName("step 76: a file the gateway can't read is tried again only after a minute")
    void unreadableFile() throws IOException {
        assumeFalse("root".equals(System.getProperty("user.name")), "root reads any file");
        String url = startServer();
        ReaderHealth h = health(url, s256(modelFile), later);
        assertThat(modelFile.toFile().setReadable(false, false)).isTrue();
        try {
            assertThat(h.fileCause(true)).isEqualTo(ReaderCauses.FILE_UNCHECKED_CAUSE);
            runQueued();
            assertThat(h.fileCause(true)).isEqualTo(ReaderCauses.FILE_UNCHECKED_CAUSE);
            assertThat(h.snapshot().detail()).isEqualTo(ModelFileMeter.UNREADABLE);
            assertThat(queued).isEmpty();
            clock.move(Duration.ofSeconds(30));
            assertThat(h.fileCause(true)).isEqualTo(ReaderCauses.FILE_UNCHECKED_CAUSE);
            assertThat(queued).as("not tried again within a minute").isEmpty();
            clock.move(Duration.ofSeconds(31));
            assertThat(h.fileCause(true)).isEqualTo(ReaderCauses.FILE_UNCHECKED_CAUSE);
            assertThat(h.snapshot().detail()).isEqualTo(ModelFileMeter.CHECKING);
            assertThat(queued).hasSize(1);
            assertThat(modelFile.toFile().setReadable(true, false)).isTrue();
            runQueued();
            assertThat(h.fileCause(true)).isNull();
        } finally {
            modelFile.toFile().setReadable(true, false);
        }
    }

    @Test
    @DisplayName("step 76: before a read, a reader that can't be reached or is starting is the usual failure; an "
            + "admin's sample read tells the card nothing; while it isn't answering only the approved fingerprint "
            + "is shown")
    void fileCauseWhenNotAnswering() throws IOException {
        ReaderHealth down = health("http://127.0.0.1:1");
        assertThat(down.fileCause(false)).isEqualTo("model-down");
        assertThat(down.snapshot().state()).as("a sample read changes nothing").isEqualTo(ReaderHealth.State.NOT_CHECKED);
        assertThat(down.fileCause(true)).isEqualTo("model-down");
        assertThat(down.snapshot().state()).isEqualTo(ReaderHealth.State.DOWN);
        assertThat(down.snapshot().file().check()).isEqualTo(ReaderHealth.FileCheck.UNKNOWN);
        assertThat(down.snapshot().file().path()).isNull();
        assertThat(down.snapshot().file().approved()).isEqualTo(s256(modelFile));

        String url = startServer();
        ReaderHealth h = health(url);
        h.check();
        propsStatus = 503;
        assertThat(h.fileCause(false)).isEqualTo("model-down");
        assertThat(h.snapshot().state()).isEqualTo(ReaderHealth.State.UP);
        assertThat(h.fileCause(true)).isEqualTo("model-down");
        assertThat(h.snapshot().state()).isEqualTo(ReaderHealth.State.LOADING);
        assertThat(h.snapshot().file().measured()).as("which file it runs isn't known while it loads").isNull();
    }

    @Test
    @DisplayName("step 76: a person's read that finds the reader answering again asks which model it runs, as the check "
            + "does, so the card never shows it up with its model unknown; a reader already answering isn't asked again")
    void answeringAgainNamesItsModel() throws IOException {
        String url = startServer();
        ReaderHealth h = health(url);
        assertThat(h.fileCause(true)).isNull();
        assertThat(seen).containsExactly("GET /props", "GET /v1/models");
        assertThat(h.snapshot().state()).isEqualTo(ReaderHealth.State.UP);
        assertThat(h.snapshot().runningModel()).isEqualTo(APPROVED);
        assertThat(h.snapshot().modelCheck()).isEqualTo(ReaderHealth.ModelCheck.MATCHES);

        seen.clear();
        assertThat(h.fileCause(true)).isNull();
        assertThat(seen).as("answering already: only its file is asked about").containsExactly("GET /props");

        h.failed("model-down");
        assertThat(h.snapshot().runningModel()).as("down: its model reads unknown").isNull();
        modelsBody = "{\"data\":[{\"id\":\"some-other-model\"}]}";
        seen.clear();
        assertThat(h.fileCause(true)).as("its file is the approved one").isNull();
        assertThat(seen).containsExactly("GET /props", "GET /v1/models");
        assertThat(h.snapshot().state()).as("back with another model's name: the name comes first")
                .isEqualTo(ReaderHealth.State.WRONG_MODEL);
        assertThat(h.snapshot().runningModel()).isEqualTo("some-other-model");

        ReaderHealth sample = health(url);
        seen.clear();
        assertThat(sample.fileCause(false)).isNull();
        assertThat(seen).as("a sample read asks only about the file").containsExactly("GET /props");
        assertThat(sample.snapshot().state()).isEqualTo(ReaderHealth.State.NOT_CHECKED);
    }

    @Test
    @DisplayName("step 76: the warm-up waits for the file to be measured in the background")
    void awaitFile() throws IOException {
        String url = startServer();
        ReaderHealth h = new ReaderHealth(propsWithPin(url, s256(modelFile)), clock);
        h.awaitFile(Duration.ofSeconds(20));
        assertThat(h.fileCause(true)).isNull();
        assertThat(h.snapshot().state()).isEqualTo(ReaderHealth.State.UP);
    }

    private static IntentProperties propsWithPin(String url, String pin) {
        IntentProperties p = new IntentProperties();
        p.getCapture().setUrl(url);
        p.getCapture().setModelFileS256(pin);
        return p;
    }

    @Test
    @DisplayName("step 76: the loaded file is read only from the reader's usual answer")
    void modelPath() {
        assertThat(ReaderHealth.modelPath("{\"model_path\":\"/m/a.gguf\",\"x\":1}")).isEqualTo("/m/a.gguf");
        assertThat(ReaderHealth.modelPath("{\"model_path\":\" \"}")).isNull();
        assertThat(ReaderHealth.modelPath("{\"model_path\":3}")).isNull();
        assertThat(ReaderHealth.modelPath("{}")).isNull();
        assertThat(ReaderHealth.modelPath("not json")).isNull();
        assertThat(ReaderHealth.modelPath(null)).isNull();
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
