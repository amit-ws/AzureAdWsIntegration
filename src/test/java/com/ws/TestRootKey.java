package com.ws;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * A root key for a test run's own database (build order step 55): 32 random bytes in an owner-only file made once per
 * test run and deleted when it ends, so the gateway starts as it would on a customer's mounted key file. Nothing about
 * it outlives the run, as the throwaway database doesn't.
 */
public final class TestRootKey {

    private static Path file;

    private TestRootKey() {
    }

    /** The root key setting for this run: {@code file:} and the file's path. */
    public static synchronized String reference() {
        if (file == null) {
            try {
                Path f = Files.createTempFile("ws-test-root-", ".key",
                        PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")));
                byte[] key = new byte[32];
                new SecureRandom().nextBytes(key);
                Files.writeString(f, Base64.getEncoder().encodeToString(key) + "\n", StandardCharsets.US_ASCII);
                f.toFile().deleteOnExit();
                file = f;
            } catch (IOException e) {
                throw new UncheckedIOException("A test root key file couldn't be made", e);
            }
        }
        return "file:" + file;
    }
}
