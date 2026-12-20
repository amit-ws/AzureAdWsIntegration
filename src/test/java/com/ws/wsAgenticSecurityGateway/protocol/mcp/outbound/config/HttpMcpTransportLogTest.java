package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config;

import ch.qos.logback.classic.Level;
import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.sun.net.httpserver.HttpServer;
import io.modelcontextprotocol.spec.McpSchema;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The connection to a tool server never writes a message to the log, even at debug level (build order step 58): a
 * request carries the call's inputs and an answer the tool's whole reply. Only their sizes are written.
 */
class HttpMcpTransportLogTest {

    private static final String INPUT = "input-value-7f3a";
    private static final String REPLY = "reply-text-91c2";

    private HttpServer server;
    private final ListAppender<ILoggingEvent> lines = new ListAppender<>();
    private Logger logger;
    private Level before;

    @BeforeEach
    void start() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/mcp/", exchange -> {
            exchange.getRequestBody().readAllBytes();
            byte[] body = ("{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\""
                    + REPLY + "\"}]}}").getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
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
        server.stop(0);
    }

    @Test
    @DisplayName("a call and its answer, with the log at debug: sizes are written, never the input or the reply")
    void sizesOnly() {
        HttpMcpTransport transport = new HttpMcpTransport(
                "http://127.0.0.1:" + server.getAddress().getPort() + "/mcp/", Map.of(), 5);
        transport.sendMessage(new McpSchema.JSONRPCRequest("2.0", "tools/call", 1,
                Map.of("name", "lookup", "arguments", Map.of("account", INPUT)))).block();
        String all = lines.list.stream().map(ILoggingEvent::getFormattedMessage).collect(Collectors.joining("\n"));
        assertThat(all).contains("Sending a message (").contains("Got a JSON answer (");
        assertThat(all).doesNotContain(INPUT).doesNotContain(REPLY).doesNotContain("arguments");
    }
}
