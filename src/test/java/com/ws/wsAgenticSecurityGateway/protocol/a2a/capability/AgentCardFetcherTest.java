package com.ws.wsAgenticSecurityGateway.protocol.a2a.capability;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;
import org.a2aproject.sdk.client.http.A2ACardResolver;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.lang.reflect.Field;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Reading an agent's card within bounds (engine M2, design decision 16): the redirect rule as a pure function over
 * address pairs, then the whole read against a small web server on this machine: size, redirects, time, status, an
 * unreadable card and an address nobody answers. The card's address is the A2A library's own.
 */
class AgentCardFetcherTest {

    private final List<HttpServer> servers = new ArrayList<>();
    private final ExecutorService handlers = Executors.newCachedThreadPool();

    @AfterEach
    void stop() {
        servers.forEach(s -> s.stop(0));
        handlers.shutdownNow();
    }

    // ── the redirect rule ─────────────────────────────────────────────────────────────────────────────────────

    @ParameterizedTest(name = "{0} -> {1} allowed={2}")
    @CsvSource({
            "http://h/, https://h/, true",
            "http://h:80/, https://h:443/, true",
            "http://h/a, http://h/b, true",
            "https://h/a, https://h:443/b, true",
            "http://h:8080/a, http://h:8080/b, true",
            "http://H/a, http://h/b, true",
            "http://h:8080/, https://h:8443/, false",
            "http://h:8080/, https://h:443/, false",
            "http://h/, https://h:8443/, false",
            "https://h/, http://h/, false",
            "https://h:443/, http://h:80/, false",
            "http://h/, http://other/, false",
            "http://h/, https://other/, false",
            "http://h:8080/, http://h:8081/, false",
            "http://h/, ftp://h/, false",
            "http://h/, file:///etc/passwd, false"
    })
    void theRedirectRule(String from, String to, boolean allowed) {
        assertThat(AgentCardFetcher.redirectAllowed(URI.create(from), URI.create(to))).isEqualTo(allowed);
    }

    @Test
    void afterAMoveToHttpsALaterPlainTargetIsRefused() {
        URI first = URI.create("http://h/.well-known/agent-card.json");
        URI second = URI.create("https://h/.well-known/agent-card.json");
        URI third = URI.create("http://h/elsewhere.json");
        assertThat(AgentCardFetcher.redirectAllowed(first, second)).isTrue();
        assertThat(AgentCardFetcher.redirectAllowed(second, third)).isFalse();
        assertThat(AgentCardFetcher.redirectAllowed(null, second)).isFalse();
        assertThat(AgentCardFetcher.redirectAllowed(first, URI.create("/relative"))).isFalse();
    }

    // ── the card's address ────────────────────────────────────────────────────────────────────────────────────

    @ParameterizedTest
    @ValueSource(strings = {"http://127.0.0.1:9001", "http://127.0.0.1:9001/", "http://127.0.0.1:9001/a2a/news/",
            "http://127.0.0.1:9001/.well-known/agent-card.json"})
    void theAddressIsTheResolversOwn(String baseUrl) throws Exception {
        A2ACardResolver resolver = A2ACardResolver.builder().baseUrl(baseUrl).build();
        Field field = A2ACardResolver.class.getDeclaredField("cardUrl");
        field.setAccessible(true);
        assertThat(AgentCardFetcher.cardUrl(baseUrl)).isEqualTo(field.get(resolver));
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "   ", "not an address", "ftp://h/agent", "mailto:someone"})
    void aBaseThatIsNoWebAddressIsSaidSo(String baseUrl) {
        assertThatThrownBy(() -> new AgentCardFetcher().fetch(baseUrl))
                .isInstanceOf(AgentCardFetcher.CardFetchException.class)
                .hasMessage(AgentCardFetcher.NOT_AN_ADDRESS);
    }

    // ── reading ───────────────────────────────────────────────────────────────────────────────────────────────

    @Test
    void aSmallCardComesBackAsItArrivedAndAsTheLibraryReadsIt() throws Exception {
        String card = fixture("card-market-data.json");
        HttpServer server = serve(exchange -> reply(exchange, 200, card.getBytes(StandardCharsets.UTF_8), true));

        AgentCardFetcher.Fetched fetched = new AgentCardFetcher().fetch(base(server));

        assertThat(fetched.raw()).isEqualTo(card);
        assertThat(fetched.card().name()).isEqualTo("Market Data Agent");
        assertThat(fetched.card().skills()).extracting(s -> s.id()).containsExactly("quote");
    }

    @Test
    void aCardOverTheCapIsRefusedWhetherItsLengthIsGivenOrNot() {
        byte[] big = oversized();
        HttpServer sized = serve(exchange -> reply(exchange, 200, big, true));
        HttpServer streamed = serve(exchange -> reply(exchange, 200, big, false));

        for (HttpServer server : List.of(sized, streamed)) {
            assertThatThrownBy(() -> new AgentCardFetcher().fetch(base(server)))
                    .isInstanceOf(AgentCardFetcher.CardFetchException.class)
                    .hasMessage("The agent's card is larger than 256 KiB.")
                    .extracting(e -> ((AgentCardFetcher.CardFetchException) e).failure())
                    .isEqualTo(AgentCardFetcher.Failure.FETCH_FAILED);
        }
    }

    @Test
    void aCardOfExactlyTheCapIsRead() throws Exception {
        String card = fixture("card-news.json");
        StringBuilder padded = new StringBuilder(card.substring(0, card.lastIndexOf('}')));
        padded.append(",\"padding\":\"");
        int room = AgentCardFetcher.MOST_BYTES - padded.length() - 2;
        padded.append("x".repeat(room)).append("\"}");
        byte[] exact = padded.toString().getBytes(StandardCharsets.UTF_8);
        assertThat(exact.length).isEqualTo(AgentCardFetcher.MOST_BYTES);
        HttpServer server = serve(exchange -> reply(exchange, 200, exact, false));

        assertThat(new AgentCardFetcher().fetch(base(server)).raw()).hasSize(AgentCardFetcher.MOST_BYTES);
    }

    @Test
    void upToThreeRedirectsOnTheSameServerAreFollowedAndAFourthIsRefused() throws Exception {
        String card = fixture("card-news.json");
        AtomicInteger hops = new AtomicInteger();
        HttpServer three = serve(chain(3, card, hops));
        assertThat(new AgentCardFetcher().fetch(base(three)).card().name()).isEqualTo("News Agent");
        assertThat(hops.get()).isEqualTo(4);

        HttpServer four = serve(chain(4, card, new AtomicInteger()));
        assertThatThrownBy(() -> new AgentCardFetcher().fetch(base(four)))
                .hasMessage("The agent's card address redirects too many times.");
    }

    @Test
    void aRedirectToAnotherPortIsRefused() {
        HttpServer other = serve(exchange -> reply(exchange, 200, "{}".getBytes(StandardCharsets.UTF_8), true));
        HttpServer first = serve(exchange -> redirect(exchange, base(other) + "/.well-known/agent-card.json"));

        assertThatThrownBy(() -> new AgentCardFetcher().fetch(base(first)))
                .hasMessage("The agent's card address redirects to a different server or to an unencrypted "
                        + "address, which isn't allowed.");
    }

    @Test
    void aRedirectWithNoTargetIsAStatus() {
        HttpServer server = serve(exchange -> reply(exchange, 302, new byte[0], true));
        assertThatThrownBy(() -> new AgentCardFetcher().fetch(base(server)))
                .hasMessage("The agent's card address answered with status 302.");
    }

    @Test
    void aSlowServerRunsOutOfTime() {
        HttpServer slow = serve(exchange -> {
            try {
                Thread.sleep(3_000);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            reply(exchange, 200, "{}".getBytes(StandardCharsets.UTF_8), true);
        });
        AgentCardFetcher quick = new AgentCardFetcher(Duration.ofSeconds(1), Duration.ofMillis(400),
                AgentCardFetcher.MOST_BYTES);

        long started = System.nanoTime();
        assertThatThrownBy(() -> quick.fetch(base(slow))).hasMessage("The agent's card didn't arrive in time.");
        assertThat(Duration.ofNanos(System.nanoTime() - started)).isLessThan(Duration.ofSeconds(2));
    }

    @ParameterizedTest
    @ValueSource(ints = {404, 500, 401})
    void anotherStatusIsSaidAsItIs(int status) {
        HttpServer server = serve(exchange -> reply(exchange, status, "nope".getBytes(StandardCharsets.UTF_8), true));
        assertThatThrownBy(() -> new AgentCardFetcher().fetch(base(server)))
                .hasMessage("The agent's card address answered with status " + status + ".");
    }

    @Test
    void anOpenApiStyleSecurityCardIsUnreadable() throws Exception {
        String card = fixture("card-v03-security.json");
        HttpServer server = serve(exchange -> reply(exchange, 200, card.getBytes(StandardCharsets.UTF_8), true));

        assertThatThrownBy(() -> new AgentCardFetcher().fetch(base(server)))
                .isInstanceOf(AgentCardFetcher.CardFetchException.class)
                .hasMessage("The agent's card couldn't be read.")
                .extracting(e -> ((AgentCardFetcher.CardFetchException) e).failure())
                .isEqualTo(AgentCardFetcher.Failure.UNREADABLE);
    }

    @Test
    void textThatIsNoCardIsUnreadable() {
        HttpServer server = serve(exchange -> reply(exchange, 200, "<html>hi</html>".getBytes(StandardCharsets.UTF_8),
                true));
        assertThatThrownBy(() -> new AgentCardFetcher().fetch(base(server)))
                .hasMessage("The agent's card couldn't be read.");
    }

    @Test
    void anAddressNobodyAnswersIsUnreachable() {
        HttpServer gone = serve(exchange -> reply(exchange, 200, new byte[0], true));
        String base = base(gone);
        gone.stop(0);
        servers.remove(gone);

        assertThatThrownBy(() -> new AgentCardFetcher().fetch(base))
                .isInstanceOf(AgentCardFetcher.CardFetchException.class)
                .hasMessage("The agent's card address couldn't be reached.")
                .extracting(e -> ((AgentCardFetcher.CardFetchException) e).failure())
                .isEqualTo(AgentCardFetcher.Failure.FETCH_FAILED);
    }

    // ── helpers ───────────────────────────────────────────────────────────────────────────────────────────────

    private HttpHandler chain(int redirects, String card, AtomicInteger hops) {
        return exchange -> {
            int hop = hops.incrementAndGet();
            if (hop <= redirects) {
                redirect(exchange, "/hop-" + hop + "/.well-known/agent-card.json");
            } else {
                reply(exchange, 200, card.getBytes(StandardCharsets.UTF_8), true);
            }
        };
    }

    private HttpServer serve(HttpHandler handler) {
        try {
            HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
            server.createContext("/", handler);
            server.setExecutor(handlers);
            server.start();
            servers.add(server);
            return server;
        } catch (IOException e) {
            throw new IllegalStateException(e);
        }
    }

    private static String base(HttpServer server) {
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    private static void redirect(HttpExchange exchange, String target) throws IOException {
        exchange.getResponseHeaders().add("Location", target);
        reply(exchange, 302, new byte[0], true);
    }

    private static void reply(HttpExchange exchange, int status, byte[] body, boolean sized) throws IOException {
        try (InputStream ignored = exchange.getRequestBody()) {
            ignored.readAllBytes();
        }
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, body.length == 0 ? -1 : sized ? body.length : 0);
        if (body.length > 0) {
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(body);
            } catch (IOException e) {
                // the reader stopped early, which is what a refused card looks like from here
            }
        }
        exchange.close();
    }

    private static byte[] oversized() {
        byte[] big = new byte[AgentCardFetcher.MOST_BYTES + 1];
        Arrays.fill(big, (byte) ' ');
        big[0] = '{';
        big[big.length - 1] = '}';
        return big;
    }

    static String fixture(String name) throws IOException {
        try (InputStream in = AgentCardFetcherTest.class.getResourceAsStream("/capability/pin/" + name)) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }
}
