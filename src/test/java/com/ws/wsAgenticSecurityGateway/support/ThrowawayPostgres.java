package com.ws.wsAgenticSecurityGateway.support;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.nio.charset.StandardCharsets;
import java.nio.file.DirectoryStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.TimeUnit;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * A PostgreSQL server of the test run's own: a fresh data folder under {@code target/throwaway-pg}, a free local port,
 * the database and schemas the gateway uses, stopped and deleted when the JVM exits. Nothing is shared with the local
 * dev database or a running gateway.
 *
 * <p>The server's programs are found from {@code -Dws.test.pg-bin}, then {@code WS_TEST_PG_BIN}, then the usual install
 * places (Homebrew, Postgres.app, Debian and Ubuntu's {@code /usr/lib/postgresql/<version>/bin}), newest version first,
 * so no version is assumed. When none is found the tests that need it are skipped, saying how to point at one.
 */
public final class ThrowawayPostgres {

    public static final String USER = "ws_test";
    public static final String DATABASE = "ws_test";
    /** Every schema the gateway's tables live in. */
    static final List<String> SCHEMAS = List.of("ws_agentic_security", "azure_test", "ws_agentic_ai_iam",
            "mcp_data-mgmt");

    private static final Pattern VERSION = Pattern.compile("(\\d+)(?:\\.(\\d+))?");
    private static ThrowawayPostgres shared;

    private final Path bin;
    private final Path data;
    private final int port;

    private ThrowawayPostgres(Path bin, Path data, int port) {
        this.bin = bin;
        this.data = data;
        this.port = port;
    }

    /** The folder with initdb, pg_ctl and postgres, if one is found. */
    public static Optional<Path> binaries() {
        List<Path> candidates = new ArrayList<>();
        String property = System.getProperty("ws.test.pg-bin");
        if (property != null && !property.isBlank()) {
            candidates.add(Paths.get(property));
        }
        String env = System.getenv("WS_TEST_PG_BIN");
        if (env != null && !env.isBlank()) {
            candidates.add(Paths.get(env));
        }
        candidates.addAll(versioned(Paths.get("/opt/homebrew/opt"), "postgresql@", "bin"));
        candidates.add(Paths.get("/opt/homebrew/opt/postgresql/bin"));
        candidates.addAll(versioned(Paths.get("/usr/local/opt"), "postgresql@", "bin"));
        candidates.add(Paths.get("/usr/local/opt/postgresql/bin"));
        candidates.addAll(versioned(Paths.get("/Applications/Postgres.app/Contents/Versions"), "", "bin"));
        candidates.addAll(versioned(Paths.get("/usr/lib/postgresql"), "", "bin"));
        candidates.add(Paths.get("/usr/local/pgsql/bin"));
        return candidates.stream().filter(ThrowawayPostgres::complete).findFirst();
    }

    /** The one server for this test run, started on first use. */
    public static synchronized ThrowawayPostgres shared() {
        if (shared == null) {
            Path bin = binaries().orElseThrow(() -> new IllegalStateException(
                    "PostgreSQL binaries not found; set -Dws.test.pg-bin"));
            shared = start(bin);
        }
        return shared;
    }

    public String jdbcUrl(String currentSchema) {
        return "jdbc:postgresql://127.0.0.1:" + port + "/" + DATABASE + "?currentSchema=" + currentSchema
                + "&stringtype=unspecified";
    }

    public int port() {
        return port;
    }

    private static ThrowawayPostgres start(Path bin) {
        try {
            Path root = Paths.get("target", "throwaway-pg").toAbsolutePath();
            Files.createDirectories(root);
            Path data = root.resolve(UUID.randomUUID().toString().substring(0, 8));
            run(List.of(bin.resolve("initdb").toString(), "-D", data.toString(), "-U", USER, "-A", "trust",
                    "-E", "UTF8", "--locale=C"), 120);
            int port = freePort();
            // Each test context the run keeps holds a pool of up to ten connections, so leave room for ten contexts.
            Files.writeString(data.resolve("postgresql.conf"), String.join("\n",
                    "", "port = " + port, "listen_addresses = '127.0.0.1'", "unix_socket_directories = ''",
                    "fsync = off", "synchronous_commit = off", "full_page_writes = off", "max_connections = 110", ""),
                    StandardCharsets.UTF_8, java.nio.file.StandardOpenOption.APPEND);
            ThrowawayPostgres pg = new ThrowawayPostgres(bin, data, port);
            Runtime.getRuntime().addShutdownHook(new Thread(pg::stop, "throwaway-pg-stop"));
            run(List.of(bin.resolve("pg_ctl").toString(), "-D", data.toString(), "-l",
                    data.resolve("server.log").toString(), "-w", "-t", "60", "start"), 90);
            try (Connection c = DriverManager.getConnection("jdbc:postgresql://127.0.0.1:" + port + "/postgres",
                    USER, ""); Statement s = c.createStatement()) {
                s.execute("create database " + DATABASE);
            }
            try (Connection c = DriverManager.getConnection("jdbc:postgresql://127.0.0.1:" + port + "/" + DATABASE,
                    USER, ""); Statement s = c.createStatement()) {
                for (String schema : SCHEMAS) {
                    s.execute("create schema if not exists \"" + schema + "\"");
                }
            }
            return pg;
        } catch (IOException | SQLException e) {
            throw new IllegalStateException("The throwaway PostgreSQL server couldn't be started", e);
        }
    }

    private void stop() {
        try {
            run(List.of(bin.resolve("pg_ctl").toString(), "-D", data.toString(), "-m", "immediate", "stop"), 30);
        } catch (RuntimeException e) {
            // Exiting anyway; the folder is removed below either way.
        }
        try (var files = Files.walk(data)) {
            files.sorted(Comparator.reverseOrder()).forEach(p -> p.toFile().delete());
        } catch (IOException e) {
            // Left under target/, which a clean build removes.
        }
    }

    private static void run(List<String> command, int seconds) {
        try {
            Process p = new ProcessBuilder(command).redirectErrorStream(true).start();
            byte[] out = p.getInputStream().readAllBytes();
            if (!p.waitFor(seconds, TimeUnit.SECONDS)) {
                p.destroyForcibly();
                throw new IllegalStateException(command.get(0) + " didn't finish in " + seconds + "s");
            }
            if (p.exitValue() != 0) {
                throw new IllegalStateException(command.get(0) + " failed (" + p.exitValue() + "): "
                        + new String(out, StandardCharsets.UTF_8));
            }
        } catch (IOException e) {
            throw new IllegalStateException(command.get(0) + " couldn't be run", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException(command.get(0) + " was interrupted", e);
        }
    }

    private static int freePort() throws IOException {
        try (ServerSocket socket = new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            return socket.getLocalPort();
        }
    }

    private static boolean complete(Path dir) {
        return Files.isExecutable(dir.resolve("initdb")) && Files.isExecutable(dir.resolve("pg_ctl"))
                && Files.isExecutable(dir.resolve("postgres"));
    }

    /** {@code parent/<prefix><version>/<sub>} for every version found, newest first. */
    private static List<Path> versioned(Path parent, String prefix, String sub) {
        List<Path> found = new ArrayList<>();
        if (!Files.isDirectory(parent)) {
            return found;
        }
        try (DirectoryStream<Path> dirs = Files.newDirectoryStream(parent, prefix + "*")) {
            for (Path d : dirs) {
                found.add(d);
            }
        } catch (IOException e) {
            return found;
        }
        found.sort(Comparator.comparing((Path d) -> version(d.getFileName().toString().substring(prefix.length())))
                .reversed());
        return found.stream().map(d -> d.resolve(sub)).toList();
    }

    private static long version(String s) {
        Matcher m = VERSION.matcher(s);
        if (!m.lookingAt()) {
            return -1;
        }
        return Long.parseLong(m.group(1)) * 1000 + (m.group(2) != null ? Long.parseLong(m.group(2)) : 0);
    }
}
