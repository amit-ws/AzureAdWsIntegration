package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config;

import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.EndpointFingerprint;
import com.ws.wsAgenticSecurityGateway.common.crypto.CredentialMask;
import io.modelcontextprotocol.spec.McpClientTransport;
import io.modelcontextprotocol.spec.McpSchema;
import lombok.extern.slf4j.Slf4j;
import reactor.core.publisher.Mono;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.function.Function;

@Slf4j
public class HttpMcpTransport implements McpClientTransport {

    private static final ThreadLocal<Map<String, String>> requestOverrideHeaders = new ThreadLocal<>();

    private final String baseUrl;
    private final Map<String, String> headers;
    private final ObjectMapper mapper;
    private final AtomicBoolean connected;
    private final int timeout;
    /**
     * The gateway's own credentials every call to this server carries, in its address or its headers. Whatever the
     * server says comes in through this class, so they're taken out of it here, before anything else reads it: a
     * provider over its limit, for one, answers with the key it was called with.
     */
    private final CredentialMask sent;
    private final AtomicBoolean repeatReported = new AtomicBoolean(false);

    private Thread sseThread;
    private volatile HttpURLConnection sseConnection;
    private volatile boolean closed = false;
    // Streamable-HTTP session id: session-strict servers (e.g. Alpha Vantage) hand this back on
    // initialize and require it echoed on every follow-up. Session-lax servers (e.g. github) omit it.
    private volatile String mcpSessionId;
    /**
     * Told once when the connection is lost after it was set up (engine plan section 19, Step 50): a network failure, or
     * the server no longer knowing the session. Set by the session manager once the session is up, so a failed connect
     * reports only through its own error.
     */
    private volatile Consumer<LinkProblem> onLost = problem -> { };
    /** When the server last answered a request with success, in milliseconds; 0 before the first. */
    private volatile long lastSuccessAt;
    private Function<Mono<McpSchema.JSONRPCMessage>, Mono<McpSchema.JSONRPCMessage>> messageHandler;

    public HttpMcpTransport(String baseUrl, Map<String, String> headers, int timeout) {
        // Only normalize a trailing slash for path-style base URLs. A URL carrying a query string
        // (e.g. ...?apikey=KEY) must be left intact — appending "/" would corrupt the query value.
        this.baseUrl = (baseUrl.endsWith("/") || baseUrl.contains("?")) ? baseUrl : baseUrl + "/";
        this.headers = headers;
        // Be lenient in what we accept: real-world MCP servers (e.g. Alpha Vantage) add non-spec
        // capability fields like tools.{list,call}. Ignore unknown JSON fields so an extra property
        // never aborts the whole initialize handshake.
        this.mapper = new ObjectMapper()
                .configure(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES, false);
        this.connected = new AtomicBoolean(false);
        this.timeout = timeout;
        this.sent = CredentialMask.sentWith(baseUrl, headers);

 log.debug("HTTP MCP Transport created for: {}", baseUrl);
    }

    @Override
    public Mono<Void> connect(Function<Mono<McpSchema.JSONRPCMessage>, Mono<McpSchema.JSONRPCMessage>> handler) {
        this.messageHandler = handler;
 log.debug("HTTP transport ready");
        return Mono.empty();
    }

    /** Redirects followed for one call, within the same server address (Step 50). */
    static final int MAX_REDIRECTS = 3;

    @Override
    public Mono<Void> sendMessage(McpSchema.JSONRPCMessage message) {
        return Mono.fromRunnable(() -> {
            CredentialMask hidden = carriedBy(requestOverrideHeaders.get());
            try {
                String json = mapper.writeValueAsString(message);
 log.debug("Sending a message ({} characters)", json.length()); // never its body: inputs (build order step 58)

                byte[] body = json.getBytes(StandardCharsets.UTF_8);
                // Carry the negotiated streamable-HTTP session on every follow-up request.
                String sentSession = mcpSessionId;
                Map<String, String> overrides = requestOverrideHeaders.get();
                if (overrides != null && !overrides.isEmpty()) {
 log.debug("Using agent-provided token override ({} headers)", overrides.size());
                }

                URL target = new URL(baseUrl);
                HttpURLConnection conn = post(target, body, sentSession, overrides);
                int code = conn.getResponseCode();
                for (int redirects = 0; (code == 307 || code == 308) && redirects < MAX_REDIRECTS; redirects++) {
                    // A 307 or 308 means the server didn't take the call and asks for it at another address, so sending
                    // it there is safe. Only within the same server address: the call's credentials never go elsewhere.
                    URL next = sameServer(target, conn.getHeaderField("Location"));
                    if (next == null) {
                        break;
                    }
                    drain(conn);
                    target = next;
                    conn = post(target, body, sentSession, overrides);
                    code = conn.getResponseCode();
                }
                if (code == 404 && sentSession != null) {
                    // The MCP specification: a server that ended a session answers 404 to every request on it, runs
                    // none of them, and the client opens a new session (Step 50). The session is gone, not the server.
                    try (var es = conn.getErrorStream()) {
                        if (es != null) {
                            log.debug("Session not found at the tool server: {}",
                                    hidden.mask(new String(es.readAllBytes(), StandardCharsets.UTF_8)));
                        }
                    } catch (Exception ignored) {
                        // the answer's text is only for the debug log
                    }
                    lose(LinkProblem.SESSION_ENDED);
                    throw new ToolServerSessionLostException("HTTP 404: the tool server no longer knows this session");
                }
                if (code < 200 || code >= 300) {
                    // A status code came back → the server is reachable and replied → tool/application error,
                    // NOT a transport failure. Read the error body best-effort; even if the body is unreadable,
                    // still throw DownstreamHttpException so the connection is never dropped on a status alone.
                    String error = "HTTP " + code;
                    if (code >= 300 && code < 400) {
                        error += ": the tool server asked for the call at another address, which the gateway doesn't "
                                + "follow";
                    }
                    try (var es = conn.getErrorStream()) {
                        if (es != null) {
                            error += ": " + new String(es.readAllBytes(), StandardCharsets.UTF_8);
                        }
                    } catch (Exception bodyReadFailure) {
                        error += " (error body unreadable: " + bodyReadFailure.getMessage() + ")";
                    }
                    throw new DownstreamHttpException(error);
                }

                // Capture (or refresh) the server-assigned session id from the initialize response
                // so subsequent requests stay in the same session. Header name is case-insensitive.
                String sid = conn.getHeaderField("mcp-session-id");
                if (sid != null && !sid.isBlank()) {
                    mcpSessionId = sid;
                }
                lastSuccessAt = System.currentTimeMillis();

                String ct = conn.getHeaderField("Content-Type");
                if (ct != null && ct.contains("text/event-stream")) {
 log.debug("Got SSE stream");
                    connected.set(true);
                    sseConnection = conn;
                    startSseReader(conn, hidden);
                } else {
                    try (var is = conn.getInputStream()) {
                        String resp = new String(is.readAllBytes(), StandardCharsets.UTF_8);
                        if (!resp.trim().isEmpty()) {
 log.debug("Got a JSON answer ({} characters)", resp.length()); // never its body: a tool's reply
                            processMessage(resp, hidden);
                        }
                    }
                    connected.set(true);
                    conn.disconnect();
                }

            } catch (ToolServerSessionLostException | ToolServerNotReachedException e) {
                // Its caller says what it meant (a call not sent, a reconnect try that failed), once (Step 50).
                log.debug("Send failed: {}", e.getMessage());
                throw e;
            } catch (Exception e) {
                // Only a genuine transport / I-O failure means we are disconnected. A downstream HTTP error
                // RESPONSE (the server replied with a tool error or a rate-limit 500) is NOT a disconnect —
                // keep the connection alive. Otherwise one bad tool call (e.g. a model's empty-arg call, or
                // an Alpha Vantage rate-limit) would flip `connected=false` and knock the whole server
                // offline for the broker path (isConnected → false → every later call rejected "not connected").
                if (!(e instanceof DownstreamHttpException)) {
                    lose(LinkProblem.of(e));
                }
                Exception told = withoutCredentials(e, hidden);
                log.error("Send failed: {}", told.getMessage());
                throw new RuntimeException(told);
            } finally {
                requestOverrideHeaders.remove();
            }
        });
    }

    /**
     * Opens a connection to {@code target} and sends the call's body (Step 50, live check).
     *
     * <p>The body goes in streaming mode, so the JDK never sends a call a second time by itself: in its default mode it
     * re-sends a POST once when a reused connection fails before the answer, which ran a call twice on a server that
     * took it and then hung up. A redirect isn't followed by the JDK either (it can't be, in streaming mode); the caller
     * follows the safe ones.
     *
     * <p>Until the headers are written, the server can't have the call: no connection could be opened, or the request
     * couldn't start (the JDK re-tries only that part, on a new connection). Then nothing ran, and the error says so
     * ({@link ToolServerNotReachedException}). Once the body may have gone, a failure may have run the call.
     */
    private HttpURLConnection post(URL target, byte[] body, String sentSession, Map<String, String> overrides)
            throws IOException {
        HttpURLConnection conn = (HttpURLConnection) target.openConnection();
        conn.setRequestMethod("POST");
        conn.setDoOutput(true);
        conn.setDoInput(true);
        conn.setInstanceFollowRedirects(false);
        conn.setFixedLengthStreamingMode(body.length);
        conn.setRequestProperty("Accept", "application/json, text/event-stream");
        conn.setRequestProperty("Content-Type", "application/json");
        conn.setRequestProperty("Cache-Control", "no-cache");
        if (sentSession != null) {
            conn.setRequestProperty("mcp-session-id", sentSession);
        }
        if (overrides != null && !overrides.isEmpty()) {
            overrides.forEach(conn::setRequestProperty);
        } else if (headers != null) {
            headers.forEach(conn::setRequestProperty);
        }
        conn.setConnectTimeout(timeout * 1000);
        conn.setReadTimeout(0);

        OutputStream os;
        try {
            conn.connect();
            os = conn.getOutputStream();
        } catch (IOException notReached) {
            LinkProblem problem = LinkProblem.of(notReached);
            lose(problem);
            throw new ToolServerNotReachedException(problem, notReached);
        }
        try (os) {
            os.write(body);
            os.flush();
        }
        return conn;
    }

    /**
     * Where a redirect asks for the call, when that is on the same server address (scheme, host and port) as the call;
     * null otherwise, and then the redirect comes back as the server's answer (Step 50).
     */
    static URL sameServer(URL from, String location) {
        if (location == null || location.isBlank()) {
            return null;
        }
        try {
            URL to = from.toURI().resolve(location.trim()).toURL();
            boolean same = from.getProtocol().equalsIgnoreCase(to.getProtocol())
                    && from.getHost().equalsIgnoreCase(to.getHost())
                    && portOf(from) == portOf(to);
            return same ? to : null;
        } catch (Exception notAnAddress) {
            return null;
        }
    }

    private static int portOf(URL u) {
        return u.getPort() != -1 ? u.getPort() : u.getDefaultPort();
    }

    /** Reads and closes a redirect's answer, so its connection can be used again. */
    private static void drain(HttpURLConnection conn) {
        try (var es = conn.getErrorStream()) {
            if (es != null) {
                es.readAllBytes();
            }
        } catch (Exception ignored) {
            // nothing to keep from a redirect's text
        }
        try (var is = conn.getInputStream()) {
            is.readAllBytes();
        } catch (Exception ignored) {
            // a redirect usually has no body to read
        }
    }

    private void startSseReader(HttpURLConnection conn, CredentialMask hidden) {
        sseThread = new Thread(() -> {
            try (BufferedReader r = new BufferedReader(
                    new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8))) {

 log.debug("SSE reader started");
                String line;
                StringBuilder data = new StringBuilder();

                while (!closed && (line = r.readLine()) != null) {
                    if (line.startsWith("data: ")) {
                        data.append(line.substring(6));
                    } else if (line.isEmpty() && data.length() > 0) {
                        String msg = data.toString().trim();
                        data.setLength(0);
                        if (!msg.isEmpty()) {
 log.debug("Got a stream message ({} characters)", msg.length()); // never its body
                            processMessage(msg, hidden);
                        }
                    }
                }

 log.debug("SSE ended (closed={})", closed);
                if (closed) {
                    connected.set(false);
                }

            } catch (Exception e) {
                if (!closed) {
 log.error("SSE error: {}", e.getMessage());
                    lose(LinkProblem.of(e));
                }
            }
        });

        sseThread.setName("SSE-Reader");
        sseThread.setDaemon(true);
        sseThread.start();
    }

    /** What one call carries: this server's credentials, and the agent's own when it brought them for the call. */
    private CredentialMask carriedBy(Map<String, String> overrides) {
        return overrides == null || overrides.isEmpty() ? sent
                : sent.and(CredentialMask.sentWith(null, overrides));
    }

    /**
     * A failure without the credentials the call carried: an error's text is the server's own, and Java's can quote the
     * address or a header (one with a line break in it, say). The same failure when it holds none.
     */
    private Exception withoutCredentials(Exception failure, CredentialMask hidden) {
        String cleaned = hidden.mask(failure.getMessage());
        if (Objects.equals(cleaned, failure.getMessage())) {
            return failure;
        }
        if (failure instanceof DownstreamHttpException) {
            reportRepeat();
            return new DownstreamHttpException(cleaned);
        }
        return new IOException(cleaned);
    }

    /**
     * A message from the server, without the credentials the call carried. It's cleaned as JSON, value by value, so its
     * shape stays as it was; one that holds none is read exactly as it came.
     */
    @SuppressWarnings("unchecked")
    private Map<String, Object> read(String json, CredentialMask hidden) throws IOException {
        if (!hidden.isEmpty()) {
            JsonNode answer = mapper.readTree(json);
            JsonNode cleaned = hidden.maskTree(answer);
            if (cleaned != answer) {
                reportRepeat();
                return mapper.convertValue(cleaned, Map.class);
            }
        }
        return mapper.readValue(json, Map.class);
    }

    /** Says that this server repeats credentials: once per connection as a warning, never which one or its value. */
    private void reportRepeat() {
        String said = "The tool server at {} repeated a credential the gateway called it with; it was taken out of the "
                + "answer";
        if (repeatReported.compareAndSet(false, true)) {
            log.warn(said, EndpointFingerprint.originOf(baseUrl));
        } else {
            log.debug(said, EndpointFingerprint.originOf(baseUrl));
        }
    }

    private void processMessage(String json, CredentialMask hidden) {
        try {
            McpSchema.JSONRPCMessage msg = parseMessage(read(json, hidden));

            if (messageHandler != null) {
                messageHandler.apply(Mono.just(msg))
                        .onErrorResume(e -> Mono.empty())
                        .subscribe();
            }
        } catch (Exception e) {
 log.error("Process failed: {}", e.getClass().getSimpleName()); // a parser's message can quote the reply
        }
    }

    private McpSchema.JSONRPCMessage parseMessage(Map<String, Object> raw) {
        boolean hasMethod = raw.containsKey("method");
        boolean hasId = raw.containsKey("id");
        boolean hasResult = raw.containsKey("result");
        boolean hasError = raw.containsKey("error");

        if (hasResult || hasError) {
            return unmarshalFrom(raw, new TypeReference<McpSchema.JSONRPCResponse>() {});
        } else if (hasMethod && hasId) {
            return unmarshalFrom(raw, new TypeReference<McpSchema.JSONRPCRequest>() {});
        } else if (hasMethod) {
            return unmarshalFrom(raw, new TypeReference<McpSchema.JSONRPCNotification>() {});
        }
        throw new IllegalArgumentException("Unknown message: " + raw);
    }

    @Override
    public Mono<Void> closeGracefully() {
        return Mono.fromRunnable(() -> {
            closed = true;
            connected.set(false);
            if (sseConnection != null) sseConnection.disconnect();
            if (sseThread != null) sseThread.interrupt();
        });
    }

    @Override
    public <T> T unmarshalFrom(Object data, TypeReference<T> typeRef) {
        return mapper.convertValue(data, typeRef);
    }

    /**
     * A downstream HTTP error RESPONSE (4xx/5xx): the server was reachable and replied — with a tool error
     * or a rate-limit — so it is a request-level failure, NOT a transport disconnect. Distinguishing it keeps
     * one bad tool call from marking the whole server "disconnected" for the broker path.
     */
    private static final class DownstreamHttpException extends RuntimeException {
        DownstreamHttpException(String message) { super(message); }
    }

    public boolean isConnected() {
        return connected.get();
    }

    /**
     * Marks the connection lost and tells the listener, once per loss (Step 50). A transport closed on purpose isn't
     * lost, and a connection that was never up (its connect failing) reports through the connect's own error.
     */
    private void lose(LinkProblem problem) {
        boolean wasUp = connected.getAndSet(false);
        if (wasUp && !closed) {
            try {
                onLost.accept(problem);
            } catch (RuntimeException listenerFailure) {
                log.warn("Couldn't report the lost connection: {}", listenerFailure.getMessage());
            }
        }
    }

    /** Who is told when the connection is lost after it was set up (Step 50). */
    public void onLost(Consumer<LinkProblem> listener) {
        this.onLost = listener != null ? listener : problem -> { };
    }

    /** When the server last answered with success, in milliseconds since the epoch; 0 before the first answer. */
    public long lastSuccessAt() {
        return lastSuccessAt;
    }

    public static void setRequestOverrideHeaders(Map<String, String> overrideHeaders) {
        requestOverrideHeaders.set(overrideHeaders);
    }

    public static void clearRequestOverrideHeaders() {
        requestOverrideHeaders.remove();
    }

    public Map<String, String> getConfigHeaders() {
        return headers;
    }
}