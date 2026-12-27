package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import io.modelcontextprotocol.spec.McpSchema;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import java.net.InetSocketAddress;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.catchThrowable;

/**
 * A tool server that puts the gateway's own credential in what it says (a provider over its limit answers with the key
 * it was called with): the credential is gone from the answer, the error and the log before anything reads them, and an
 * answer without one comes through exactly as it was sent.
 */
class HttpMcpTransportCredentialTest {

    private static final String KEY = "Kq7/Repeat+90=Demo";
    private static final String TOKEN = "Tk-Header-5150-Demo";
    private static final String GONE = "[credential removed]";
    private static final ObjectMapper JSON = new ObjectMapper();

    private HttpServer server;
    private volatile int status = 200;
    private volatile String kind = "application/json";
    private volatile String reply = "";
    private HttpMcpTransport transport;
    private final BlockingQueue<McpSchema.JSONRPCMessage> received = new LinkedBlockingQueue<>();

    private final ListAppender<ILoggingEvent> lines = new ListAppender<>();
    private Logger logger;
    private Level before;

    @BeforeEach
    void start() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/mcp/", exchange -> {
            exchange.getRequestBody().readAllBytes();
            byte[] body = reply.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", kind);
            exchange.sendResponseHeaders(status, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        transport = to(address() + "?apikey=" + URLEncoder.encode(KEY, StandardCharsets.UTF_8),
                Map.of("Authorization", "Bearer " + TOKEN));
        logger = (Logger) LoggerFactory.getLogger(HttpMcpTransport.class);
        before = logger.getLevel();
        logger.setLevel(Level.DEBUG);
        lines.start();
        logger.addAppender(lines);
    }

    @AfterEach
    void stop() {
        logger.detachAppender(lines);
        logger.setLevel(before);
        HttpMcpTransport.clearRequestOverrideHeaders();
        server.stop(0);
        assertThat(lines.list).extracting(ILoggingEvent::getFormattedMessage).as("no line shows a credential")
                .noneMatch(line -> line.contains(KEY) || line.contains(TOKEN));
    }

    private String address() {
        return "http://127.0.0.1:" + server.getAddress().getPort() + "/mcp/";
    }

    private HttpMcpTransport to(String url, Map<String, String> headers) {
        HttpMcpTransport t = new HttpMcpTransport(url, headers, 5);
        t.connect(message -> message.doOnNext(received::add)).block();
        return t;
    }

    private String answered() throws Exception {
        transport.sendMessage(new McpSchema.JSONRPCRequest("2.0", "tools/call", 1, Map.of())).block();
        McpSchema.JSONRPCMessage message = received.poll(5, TimeUnit.SECONDS);
        assertThat(message).isInstanceOf(McpSchema.JSONRPCResponse.class);
        return JSON.writeValueAsString(((McpSchema.JSONRPCResponse) message).result());
    }

    private static String result(String text) throws Exception {
        return JSON.writeValueAsString(Map.of("jsonrpc", "2.0", "id", 1, "result", JSON.readTree(text)));
    }

    private List<ILoggingEvent> repeats(Level level) {
        return lines.list.stream().filter(l -> l.getLevel() == level
                && l.getMessage().contains("repeated a credential")).toList();
    }

    @Test
    @DisplayName("an answer that repeats the key and the token comes in without them, the rest of it as sent")
    void anAnswer() throws Exception {
        reply = result("{\"content\":[{\"type\":\"text\",\"text\":\"We have detected your API key as "
                + KEY + "; 25 requests per day.\"}],\"structuredContent\":{\"" + TOKEN + "\":25,\"price\":12.50},"
                + "\"isError\":false}");

        assertThat(answered()).isEqualTo("{\"content\":[{\"type\":\"text\",\"text\":\"We have detected your API key as "
                + GONE + "; 25 requests per day.\"}],\"structuredContent\":{\"" + GONE + "\":25,\"price\":12.5},"
                + "\"isError\":false}");
    }

    @Test
    @DisplayName("it's said once per connection as a warning, with the server's address and nothing from its query")
    void saidOnce() throws Exception {
        reply = result("{\"content\":[{\"type\":\"text\",\"text\":\"key Kq7/Repeat+90=Demo\"}]}");
        answered();
        answered();
        answered();

        assertThat(repeats(Level.WARN)).hasSize(1);
        assertThat(repeats(Level.WARN).get(0).getFormattedMessage())
                .contains("127.0.0.1:" + server.getAddress().getPort()).doesNotContain("apikey");
        assertThat(repeats(Level.DEBUG)).hasSize(2);
    }

    @Test
    @DisplayName("an answer that repeats none comes in exactly as it was sent, and nothing is said")
    void anOrdinaryAnswer() throws Exception {
        String sent = "{\"content\":[{\"type\":\"text\",\"text\":\"TSLA 412.50, apikey is a word here\"}],"
                + "\"big\":123456789012345678901,\"small\":0.1,\"none\":null}";
        reply = "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":" + sent + "}";

        assertThat(answered()).isEqualTo(sent);
        assertThat(repeats(Level.WARN)).isEmpty();
        assertThat(repeats(Level.DEBUG)).isEmpty();
    }

    @Test
    @DisplayName("an error status whose text repeats the key: the error says everything but the key")
    void anErrorStatus() {
        status = 429;
        reply = "{\"error\":\"key Kq7\\/Repeat+90=Demo is over its limit\","
                + "\"see\":\"/q?apikey=Kq7%2FRepeat%2B90%3DDemo\"}";

        Throwable failure = catchThrowable(this::answered);

        assertThat(failure).hasMessageContaining("HTTP 429: {\"error\":\"key " + GONE + " is over its limit\",\"see\":"
                + "\"/q?apikey=" + GONE + "\"}");
        for (Throwable t = failure; t != null; t = t.getCause()) {
            assertThat(String.valueOf(t.getMessage())).doesNotContain("Repeat");
        }
        assertThat(LinkProblem.of(failure)).as("still read as the server's own error")
                .isEqualTo(LinkProblem.ERROR_ANSWER);
        assertThat(repeats(Level.WARN)).hasSize(1);
    }

    @Test
    @DisplayName("an answer that comes as a stream is cleaned the same way")
    void aStream() throws Exception {
        kind = "text/event-stream";
        reply = "event: message\ndata: " + result("{\"content\":[{\"type\":\"text\",\"text\":\"key " + TOKEN + "!\"}]}")
                + "\n\n";

        assertThat(answered()).isEqualTo("{\"content\":[{\"type\":\"text\",\"text\":\"key " + GONE + "!\"}]}");
    }

    @Test
    @DisplayName("a token the agent brought for the call is taken out of that call's answer too")
    void theAgentsOwnToken() throws Exception {
        String own = "Ag-Own-Token-6060";
        reply = result("{\"content\":[{\"type\":\"text\",\"text\":\"" + own + " and Kq7/Repeat+90=Demo\"}]}");

        HttpMcpTransport.setRequestOverrideHeaders(Map.of("Authorization", "Bearer " + own));
        assertThat(answered()).contains("\"" + GONE + " and " + GONE + "\"");

        assertThat(answered()).as("the next call didn't bring it").contains(own + " and " + GONE);
    }

    @Test
    @DisplayName("a failure of Java's own that quotes a header says what went wrong without the header's value")
    void aHeaderThatCantBeSent() {
        transport = to(address(), Map.of("X-Api-Key", "Ln-Broken\n-Value-77"));

        Throwable failure = catchThrowable(this::answered);

        assertThat(failure).hasMessageContaining("Illegal character(s) in message header value: " + GONE);
        for (Throwable t = failure; t != null; t = t.getCause()) {
            assertThat(String.valueOf(t.getMessage())).doesNotContain("Broken");
        }
        assertThat(repeats(Level.WARN)).as("the server didn't say it").isEmpty();
    }
}
