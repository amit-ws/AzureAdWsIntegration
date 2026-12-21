package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.ws.wsAgenticSecurityGateway.intent.capture.ReaderHealth.FileCheck;
import lombok.extern.slf4j.Slf4j;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.attribute.BasicFileAttributes;
import java.nio.file.attribute.FileTime;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Locale;
import java.util.Objects;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

/**
 * Build order step 76: whether the request reader runs the approved model file. A pinned model is checked by what its
 * file holds, not by its name: the file the reader says it loaded is measured (SHA-256 of the whole file) and compared
 * with the approved fingerprint, so a reader that serves another file under the approved name is caught.
 *
 * <p><b>When a file is measured.</b> Off the request path, one file at a time. The result is kept with the file's
 * stamp: its size, its modified and changed times, and its identity on disk. Every later look reads the stamp again (a
 * stat; the file itself isn't read), so a file replaced, rewritten or swapped behind a link since it was measured is
 * never taken for the measured one: until it is measured again it reads as being checked. The changed time can't be
 * set back by an ordinary user, so a rewrite that restores the modified time is caught too. A file that changes while
 * it is being measured isn't taken as measured: it is measured again at the next look. An unchanged file is measured
 * again after the recheck interval, in the background, its verdict standing meanwhile. A file that couldn't be
 * measured is tried again after a minute.
 *
 * <p><b>What it can't see.</b> A reader that names one file and runs another (it misreports what it loaded); a file
 * this gateway can't read (a reader on another machine, or in a container that doesn't share the file at the same
 * path); several readers behind one address. The first needs the reader itself to vouch for what it loaded; the others
 * read as not checked, so reads fall back rather than pass.
 */
@Slf4j
final class ModelFileMeter {

    /** A file as measured. */
    record Measured(String path, Stamp stamp, String s256, long bytes, Instant at) {
    }

    /**
     * What a look found.
     *
     * @param check    whether the file is the approved one
     * @param detail   why that isn't known, in plain words (null when it is known)
     * @param path     the file as the reader named it (null when it didn't say)
     * @param measured the file as measured, when its verdict is known
     */
    record Look(FileCheck check, String detail, String path, Measured measured) {
    }

    /** A file's stamp on disk: any change to what it holds changes it. */
    record Stamp(long size, FileTime modified, Object changed, Object identity) {
    }

    static final String NO_PIN = "No approved fingerprint is set for the model file.";
    static final String BAD_PIN = "The approved fingerprint for the model file isn't a SHA-256 fingerprint.";
    static final String NO_PATH = "It doesn't say which model file it loaded.";
    static final String RELATIVE = "It names its model file without its full location, so the gateway can't tell "
            + "which file it is.";
    static final String NOT_FOUND = "The gateway can't find its model file on this machine.";
    static final String UNREADABLE = "The gateway can't read its model file.";
    static final String CHECKING = "Its model file is being checked.";

    /** How soon a file that couldn't be measured is tried again. */
    static final Duration RETRY = Duration.ofMinutes(1);

    private static final Pattern S256 = Pattern.compile("[0-9a-f]{64}");
    private static final int BUFFER = 1 << 20;

    private final String pin;
    private final String pinProblem;
    private final Duration recheck;
    private final Clock clock;
    private final Executor executor;

    private Measured measured;
    private Failure failure;
    private boolean measuring;

    /** For tests: runs after the file is read and before its stamp is read again. */
    volatile Runnable afterReading;

    private record Failure(String path, Stamp stamp, String detail, Instant at) {
    }

    /**
     * @param pin      the approved fingerprint (hex SHA-256, any case)
     * @param recheck  how often an unchanged file is measured again
     * @param executor where files are measured; never the caller's thread in the gateway
     */
    ModelFileMeter(String pin, Duration recheck, Clock clock, Executor executor) {
        String p = pin == null ? "" : pin.trim().toLowerCase(Locale.ROOT);
        this.pin = S256.matcher(p).matches() ? p : null;
        this.pinProblem = p.isEmpty() ? NO_PIN : this.pin == null ? BAD_PIN : null;
        this.recheck = recheck == null || recheck.isNegative() || recheck.isZero() ? Duration.ofHours(24) : recheck;
        this.clock = clock;
        this.executor = executor;
    }

    /** The approved fingerprint, lower case; null when none valid is set. */
    String approved() {
        return pin;
    }

    /** Why there is no approved fingerprint, in plain words; null when there is one. */
    String pinProblem() {
        return pinProblem;
    }

    /**
     * What is known now about the file at this path (as the reader named it; null when it didn't say). Starts measuring
     * the file when it wasn't measured as it is now. Reads only the file's stamp, never waits, and never throws.
     */
    Look look(String path) {
        if (pin == null) {
            return new Look(FileCheck.UNKNOWN, pinProblem, path, null);
        }
        if (path == null || path.isBlank()) {
            return new Look(FileCheck.UNKNOWN, NO_PATH, null, null);
        }
        Path p;
        try {
            p = Path.of(path);
        } catch (InvalidPathException e) {
            return new Look(FileCheck.UNKNOWN, NOT_FOUND, path, null);
        }
        if (!p.isAbsolute()) {
            return new Look(FileCheck.UNKNOWN, RELATIVE, path, null);
        }
        Stamp now;
        try {
            now = stamp(p);
        } catch (NoSuchFileException e) {
            return new Look(FileCheck.UNKNOWN, NOT_FOUND, path, null);
        } catch (IOException | RuntimeException e) {
            return new Look(FileCheck.UNKNOWN, UNREADABLE, path, null);
        }
        Instant at = clock.instant();
        Look look;
        boolean start;
        synchronized (this) {
            Measured m = measured;
            if (m != null && m.path().equals(path) && m.stamp().equals(now)) {
                look = new Look(m.s256().equals(pin) ? FileCheck.MATCHES : FileCheck.DIFFERS, null, path, m);
                start = !measuring && !m.at().plus(recheck).isAfter(at); // the verdict stands while it's measured again
            } else if (failure != null && failure.path().equals(path) && Objects.equals(failure.stamp(), now)
                    && failure.at().plus(RETRY).isAfter(at)) {
                return new Look(FileCheck.UNKNOWN, failure.detail(), path, null);
            } else {
                look = new Look(FileCheck.CHECKING, CHECKING, path, null);
                start = !measuring; // one at a time: a later look starts this file's once the one under way ends
            }
            if (start) {
                measuring = true;
            }
        }
        if (start) {
            try {
                executor.execute(() -> measure(path));
            } catch (RejectedExecutionException e) {
                synchronized (this) {
                    measuring = false;
                }
            }
        }
        return look;
    }

    /** As {@link #look}, waiting up to the time given while the file is being checked. Never throws. */
    Look await(String path, Duration atMost) {
        long end = System.nanoTime() + atMost.toNanos();
        Look l = look(path);
        while (l.check() == FileCheck.CHECKING) {
            long left = end - System.nanoTime();
            if (left <= 0) {
                return l;
            }
            synchronized (this) {
                if (measuring) {
                    try {
                        wait(Math.max(1L, TimeUnit.NANOSECONDS.toMillis(left)));
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        return l;
                    }
                }
            }
            l = look(path);
        }
        return l;
    }

    // ── Measuring ────────────────────────────────────────────────────────────────────────────────────

    private void measure(String path) {
        long t0 = System.nanoTime();
        Path p = Path.of(path);
        Stamp before = null;
        Measured m = null;
        Failure f = null;
        boolean changed = false;
        try {
            before = stamp(p);
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            long bytes = 0;
            try (InputStream in = Files.newInputStream(p)) {
                byte[] buffer = new byte[BUFFER];
                for (int n; (n = in.read(buffer)) > 0; ) {
                    digest.update(buffer, 0, n);
                    bytes += n;
                }
            }
            Runnable hook = afterReading;
            if (hook != null) {
                hook.run();
            }
            Stamp after = stamp(p);
            if (!after.equals(before) || bytes != before.size()) {
                changed = true; // a torn read: nothing is kept, and the file as it is now is measured at the next look
            } else {
                m = new Measured(path, after, HexFormat.of().formatHex(digest.digest()), bytes, clock.instant());
            }
        } catch (NoSuchFileException e) {
            f = new Failure(path, before, NOT_FOUND, clock.instant());
        } catch (IOException | NoSuchAlgorithmException | RuntimeException e) {
            f = new Failure(path, before, UNREADABLE, clock.instant());
        } finally {
            synchronized (this) {
                if (m != null) {
                    measured = m;
                    failure = null;
                } else if (!changed) {
                    failure = f != null ? f : new Failure(path, before, UNREADABLE, clock.instant());
                }
                measuring = false;
                notifyAll();
            }
        }
        long ms = TimeUnit.NANOSECONDS.toMillis(System.nanoTime() - t0);
        if (changed) {
            log.info("Request reader's model file {} changed while it was being measured; it is measured again",
                    path);
        } else if (m == null) {
            log.warn("Request reader's model file {} couldn't be checked: {}", path, failure(f));
        } else if (m.s256().equals(pin)) {
            log.info("Request reader's model file {} measured in {} ms: it is the approved file (fingerprint {})",
                    path, ms, brief(m.s256()));
        } else {
            log.warn("Request reader's model file {} measured in {} ms: fingerprint {}, not the approved {}; "
                    + "requests fall back to the safe defaults", path, ms, brief(m.s256()), brief(pin));
        }
    }

    private static String failure(Failure f) {
        return f == null ? UNREADABLE : f.detail();
    }

    /** The first characters of a fingerprint, for logs. */
    static String brief(String s256) {
        return s256 == null ? "none" : s256.substring(0, Math.min(12, s256.length())) + "...";
    }

    /** The file's stamp, through links. Its changed time and identity on disk are left out where the disk has none. */
    static Stamp stamp(Path p) throws IOException {
        BasicFileAttributes a = Files.readAttributes(p, BasicFileAttributes.class);
        Object changed;
        try {
            changed = Files.getAttribute(p, "unix:ctime");
        } catch (UnsupportedOperationException | IllegalArgumentException e) {
            changed = null;
        }
        return new Stamp(a.size(), a.lastModifiedTime(), changed, a.fileKey());
    }
}
