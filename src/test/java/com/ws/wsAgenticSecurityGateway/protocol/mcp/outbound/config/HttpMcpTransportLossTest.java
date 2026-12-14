package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config;

import com.sun.net.httpserver.HttpServer;
import io.modelcontextprotocol.spec.McpSchema;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * How the gateway's connection to a tool server tells a lost session from a tool's error (engine plan section 19,
 * Step 50). The MCP specification has a server that ended a session answer 404 to every request on it, run none of
 * them, and the client open a new session: that is a lost session, reported once, and the call can be sent again. An
 * error status is the server answering, so the connection stays up. A server that can't be reached is a lost link.
 */
class HttpMcpTransportLossTest {

    private HttpServer server;
    private final AtomicInteger status = new AtomicInteger(200);
    private final AtomicBoolean closeAfter = new AtomicBoolean(false);
    private final List<String> redirected = new CopyOnWriteArrayList<>();
    private final List<String> sessionsSeen = new CopyOnWriteArrayList<>();
    private final List<LinkProblem> lost = new CopyOnWriteArrayList<>();
    private HttpMcpTransport transport;

    @BeforeEach
    void start() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/mcp/", exchange -> {
            exchange.getRequestBody().readAllBytes();
            String session = exchange.getRequestHeaders().getFirst("mcp-session-id");
            sessionsSeen.add(session == null ? "none" : session);
            int code = status.get();
            if (code == 0) {
                exchange.close(); // read the whole request, then hang up without an answer
                return;
            }
            if (session == null && code == 200) {
                exchange.getResponseHeaders().add("mcp-session-id", "s1");
            }
            if (closeAfter.get()) {
                exchange.getResponseHeaders().add("Connection", "close"); // the next call needs a new connection
            }
            byte[] body = code == 404
                    ? "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32600,\"message\":\"Session not found\"}}"
                    .getBytes(StandardCharsets.UTF_8)
                    : code >= 400 ? "rate limited".getBytes(StandardCharsets.UTF_8) : new byte[0];
            exchange.sendResponseHeaders(code, body.length == 0 ? -1 : body.length);
            if (body.length > 0) {
                exchange.getResponseBody().write(body);
            }
            exchange.close();
        });
        server.createContext("/old/", exchange -> redirect(exchange, "/mcp/"));
        server.createContext("/away/", exchange -> redirect(exchange,
                "http://localhost:" + exchange.getLocalAddress().getPort() + "/mcp/"));
        server.start();
        transport = new HttpMcpTransport("http://127.0.0.1:" + server.getAddress().getPort() + "/mcp/", Map.of(), 5);
        transport.onLost(lost::add);
    }

    @AfterEach
    void stop() {
        if (server != null) {
            server.stop(0);
        }
    }

    private void redirect(com.sun.net.httpserver.HttpExchange exchange, String location) throws java.io.IOException {
        exchange.getRequestBody().readAllBytes();
        redirected.add(exchange.getRequestURI().getPath());
        exchange.getResponseHeaders().add("Location", location);
        exchange.sendResponseHeaders(307, -1);
        exchange.close();
    }

    private HttpMcpTransport at(String path) {
        HttpMcpTransport t = new HttpMcpTransport("http://127.0.0.1:" + server.getAddress().getPort() + path, Map.of(), 5);
        t.onLost(lost::add);
        return t;
    }

    private void send() {
        transport.sendMessage(new McpSchema.JSONRPCNotification("2.0", "notifications/initialized", null)).block();
    }

    @Test
    @DisplayName("a 404 on a request that carried the session: the session is lost, reported once, and the call wasn't run")
    void sessionNotFoundIsALostSession() {
        send(); // opens: the server hands out session s1
        assertThat(transport.isConnected()).isTrue();
        assertThat(transport.lastSuccessAt()).isPositive();

        status.set(404);
        assertThatThrownBy(this::send).isInstanceOf(ToolServerSessionLostException.class);
        assertThat(sessionsSeen).containsExactly("none", "s1");
        assertThat(transport.isConnected()).isFalse();
        assertThat(lost).containsExactly(LinkProblem.SESSION_ENDED);

        // Another refused request on the same lost session isn't a second loss.
        assertThatThrownBy(this::send).isInstanceOf(ToolServerSessionLostException.class);
        assertThat(lost).containsExactly(LinkProblem.SESSION_ENDED);
    }

    @Test
    @DisplayName("a 404 before any session was handed out is the server's error, not a lost session")
    void aPlain404IsNotALostSession() {
        status.set(404);
        assertThatThrownBy(this::send).isNotInstanceOf(ToolServerSessionLostException.class);
        assertThat(lost).isEmpty();
    }

    @Test
    @DisplayName("an error status (a tool error, a rate limit) keeps the connection up and reports nothing")
    void anErrorAnswerKeepsTheLinkUp() {
        send();
        status.set(500);
        assertThatThrownBy(this::send).isInstanceOf(RuntimeException.class)
                .isNotInstanceOf(ToolServerSessionLostException.class);
        assertThat(transport.isConnected()).isTrue();
        assertThat(lost).isEmpty();
    }

    @Test
    @DisplayName("a server that can't be reached any more: the link is lost, once, as unreachable, and the request is "
            + "known not to have been sent (Step 50 live check)")
    void anUnreachableServerIsALostLink() {
        closeAfter.set(true);
        send();
        server.stop(0);
        server = null;
        assertThatThrownBy(this::send).isInstanceOf(ToolServerNotReachedException.class)
                .hasMessage("The tool server couldn't be reached")
                .satisfies(e -> assertThat(((ToolServerNotReachedException) e).problem())
                        .isEqualTo(LinkProblem.UNREACHABLE));
        assertThat(transport.isConnected()).isFalse();
        assertThat(lost).containsExactly(LinkProblem.UNREACHABLE);

        assertThatThrownBy(this::send).isInstanceOf(ToolServerNotReachedException.class);
        assertThat(lost).as("still the same loss").containsExactly(LinkProblem.UNREACHABLE);
    }

    @Test
    @DisplayName("a server that took the request and hung up without an answer may have run it: never reported as not "
            + "sent, and the link is lost")
    void aRequestTheServerTookMayHaveRun() {
        send();
        status.set(0);
        assertThatThrownBy(this::send).isInstanceOf(RuntimeException.class)
                .satisfies(e -> assertThat(ToolServerNotReachedException.in(e)).isNull())
                .satisfies(e -> assertThat(ToolServerSessionLostException.in(e)).isFalse());
        assertThat(sessionsSeen).hasSize(2);
        assertThat(transport.isConnected()).isFalse();
        assertThat(lost).hasSize(1);
    }

    @Test
    @DisplayName("a server nothing could ever connect to: not sent, and no loss (it was never up)")
    void aServerNeverReachedIsNotSent() {
        HttpMcpTransport nowhere = new HttpMcpTransport("http://127.0.0.1:" + server.getAddress().getPort() + "/mcp/",
                Map.of(), 5);
        nowhere.onLost(lost::add);
        server.stop(0);
        server = null;
        assertThatThrownBy(() -> nowhere.sendMessage(new McpSchema.JSONRPCNotification("2.0",
                "notifications/initialized", null)).block()).isInstanceOf(ToolServerNotReachedException.class);
        assertThat(lost).isEmpty();
    }

    @Test
    @DisplayName("a redirect within the same server address is followed, and the call goes once (Step 50)")
    void aRedirectOnTheSameServerIsFollowed() {
        HttpMcpTransport moved = at("/old/");
        moved.sendMessage(new McpSchema.JSONRPCNotification("2.0", "notifications/initialized", null)).block();
        assertThat(redirected).containsExactly("/old/");
        assertThat(sessionsSeen).containsExactly("none");
        assertThat(moved.isConnected()).isTrue();
    }

    @Test
    @DisplayName("a redirect to another address isn't followed: the call and its credentials stay put, and the link "
            + "stays up")
    void aRedirectElsewhereIsNotFollowed() {
        HttpMcpTransport away = at("/away/");
        assertThatThrownBy(() -> away.sendMessage(new McpSchema.JSONRPCNotification("2.0",
                "notifications/initialized", null)).block())
                .hasMessageContaining("HTTP 307: the tool server asked for the call at another address");
        assertThat(redirected).containsExactly("/away/");
        assertThat(sessionsSeen).as("nothing reached the other address").isEmpty();
        assertThat(lost).isEmpty();
    }

    @Test
    @DisplayName("which redirects count as the same server address")
    void sameServerAddress() throws Exception {
        java.net.URL from = new java.net.URL("https://tools.example:8443/mcp/");
        assertThat(HttpMcpTransport.sameServer(from, "/mcp")).hasToString("https://tools.example:8443/mcp");
        assertThat(HttpMcpTransport.sameServer(from, "https://TOOLS.example:8443/v2/mcp")).isNotNull();
        assertThat(HttpMcpTransport.sameServer(new java.net.URL("https://tools.example/mcp/"),
                "https://tools.example:443/mcp")).isNotNull();
        assertThat(HttpMcpTransport.sameServer(from, "https://tools.example:9443/mcp")).isNull();
        assertThat(HttpMcpTransport.sameServer(from, "http://tools.example:8443/mcp")).isNull();
        assertThat(HttpMcpTransport.sameServer(from, "https://other.example:8443/mcp")).isNull();
        assertThat(HttpMcpTransport.sameServer(from, null)).isNull();
        assertThat(HttpMcpTransport.sameServer(from, "http://[bad")).isNull();
    }

    @Test
    @DisplayName("a connection the gateway closed on purpose isn't reported as lost")
    void aCloseOnPurposeIsNotALoss() {
        send();
        transport.closeGracefully().block();
        status.set(404);
        assertThatThrownBy(this::send).isInstanceOf(ToolServerSessionLostException.class);
        assertThat(lost).isEmpty();
    }
}
