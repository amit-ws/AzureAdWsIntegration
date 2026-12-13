package com.ws.wsAgenticSecurityGateway.security;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.time.Duration;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

/**
 * The introspection call a session's opening waits on has a time limit (M1 final review: it had none, and since the
 * answer to an initialize is held until its session is registered, an identity provider that stopped answering held
 * every new session's opening for good). Past the limit the token is classified from its own signals, as after any
 * other failed introspection.
 */
class TokenClassificationIntrospectionTimeoutTest {

    @Test
    @DisplayName("an identity provider that takes the connection but never answers is given up on after the "
            + "configured time limit, and the token falls back to its own signals")
    void aSilentIntrospectionEndpointIsGivenUpOn() throws Exception {
        List<Socket> held = new CopyOnWriteArrayList<>();
        try (ServerSocket silent = new ServerSocket(0, 50, InetAddress.getLoopbackAddress())) {
            Thread acceptor = new Thread(() -> {
                try {
                    while (!silent.isClosed()) {
                        held.add(silent.accept());   // taken, never answered
                    }
                } catch (IOException ignored) {
                    // closed at the end of the test
                }
            });
            acceptor.setDaemon(true);
            acceptor.start();

            TokenClassificationProperties props = new TokenClassificationProperties();
            props.setMode("introspect");
            props.setIntrospectionClientId("gateway");
            props.setIntrospectionClientSecret("test-only");
            props.setIntrospectionUri("http://127.0.0.1:" + silent.getLocalPort() + "/introspect");
            props.setIntrospectionTimeoutMs(300);
            TokenClassificationService service = new TokenClassificationService(props);

            long started = System.nanoTime();
            TokenClassificationService.ClassificationResult result = assertTimeoutPreemptively(Duration.ofSeconds(10),
                    () -> service.classifyViaIntrospection("a.b.c"));
            long tookMs = (System.nanoTime() - started) / 1_000_000;

            assertThat(result).as("no answer: the token's own signals decide").isNull();
            assertThat(tookMs).as("given up on near the configured limit").isLessThan(5_000);
        } finally {
            for (Socket socket : Collections.unmodifiableList(held)) {
                socket.close();
            }
        }
    }
}
