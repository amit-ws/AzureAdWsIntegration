package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The client that asks the local model (intent-authZ MVP, piece 4), against a real in-process HTTP server standing in
 * for llama-server. It must send exactly the request we designed, bound the whole call by the timeout, and turn every
 * kind of failure into a named cause, never an exception.
 */
class CaptureModelClientTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private HttpServer server;
    private final AtomicReference<String> lastBody = new AtomicReference<>();

    @AfterEach
    void stop() {
        if (server != null) {
            server.stop(0);
        }
    }

    private String start(int status, String body, long delayMs) throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/v1/chat/completions", ex -> {
            lastBody.set(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            try {
                Thread.sleep(delayMs);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(status, bytes.length);
            try (OutputStream os = ex.getResponseBody()) {
                os.write(bytes);
            } catch (IOException ignored) {
                // the client may have given up already
            }
        });
        server.start();
        return "http://127.0.0.1:" + server.getAddress().getPort();
    }

    private static String reply(String content, String finish) throws IOException {
        return JSON.writeValueAsString(JSON.readTree("{\"model\":\"served-model\",\"choices\":[{\"finish_reason\":\"" + finish
                + "\",\"message\":{\"role\":\"assistant\",\"content\":" + JSON.writeValueAsString(content) + "}}],"
                + "\"timings\":{\"cache_n\":300,\"prompt_n\":12,\"prompt_ms\":40.5,\"predicted_n\":50,\"predicted_ms\":700.0}}"));
    }

    private static CaptureModelClient client(String url, Duration timeout) {
        return new CaptureModelClient(url, timeout, Duration.ofSeconds(1), "test-model", 256);
    }

    private static CaptureModelClient.Answer ask(CaptureModelClient c) {
        return c.ask("SYSTEM PROMPT", "share me the news", "{\"type\":\"object\"}");
    }

    @Test
    @DisplayName("a good answer returns the model's text, and the request is exactly the designed one")
    void goodAnswerAndRequestShape() throws IOException {
        String url = start(200, reply("{\"mode\":\"READ\"}", "stop"), 0);
        CaptureModelClient.Answer a = ask(client(url, Duration.ofSeconds(2)));

        assertThat(a.ok()).isTrue();
        assertThat(a.content()).isEqualTo("{\"mode\":\"READ\"}");
        assertThat(a.servedModel()).as("the model the server says it ran").isEqualTo("served-model");
        assertThat(a.timings()).containsEntry("cache_n", 300.0).containsEntry("predicted_n", 50.0);

        JsonNode body = JSON.readTree(lastBody.get());
        assertThat(body.path("model").asText()).isEqualTo("test-model");
        assertThat(body.path("messages").get(0).path("role").asText()).isEqualTo("system");
        assertThat(body.path("messages").get(0).path("content").asText()).isEqualTo("SYSTEM PROMPT");
        assertThat(body.path("messages").get(1).path("role").asText()).isEqualTo("user");
        assertThat(body.path("messages").get(1).path("content").asText()).isEqualTo("share me the news");
        assertThat(body.path("messages")).hasSize(2);
        assertThat(body.path("response_format").path("type").asText()).isEqualTo("json_schema");
        assertThat(body.path("response_format").path("json_schema").path("schema").path("type").asText())
                .isEqualTo("object");
        assertThat(body.path("chat_template_kwargs").path("enable_thinking").isBoolean()).isTrue();
        assertThat(body.path("chat_template_kwargs").path("enable_thinking").asBoolean()).isFalse();
        assertThat(body.path("temperature").asDouble()).isZero();
        assertThat(body.path("top_k").asInt()).isEqualTo(1);
        assertThat(body.path("max_tokens").asInt()).isEqualTo(256);
        assertThat(body.path("stream").asBoolean()).isFalse();
        assertThat(body.has("logprobs")).as("logprobs would switch off greedy decoding").isFalse();
    }

    @Test
    @DisplayName("model still loading (503) → model-down")
    void loading() throws IOException {
        assertThat(ask(client(start(503, "{\"error\":\"loading\"}", 0), Duration.ofSeconds(2))).cause())
                .isEqualTo("model-down");
    }

    @Test
    @DisplayName("any other error status → model-error")
    void errorStatus() throws IOException {
        assertThat(ask(client(start(500, "{}", 0), Duration.ofSeconds(2))).cause()).isEqualTo("model-error");
        stop();
        assertThat(ask(client(start(400, "{}", 0), Duration.ofSeconds(2))).cause()).isEqualTo("model-error");
    }

    @Test
    @DisplayName("a body that isn't a chat answer, or an answer cut off by the length limit → invalid-output")
    void badBodies() throws IOException {
        assertThat(ask(client(start(200, "garbage", 0), Duration.ofSeconds(2))).cause()).isEqualTo("invalid-output");
        stop();
        assertThat(ask(client(start(200, "{\"choices\":[]}", 0), Duration.ofSeconds(2))).cause())
                .isEqualTo("invalid-output");
        stop();
        assertThat(ask(client(start(200, reply("{\"mode\":", "length"), 0), Duration.ofSeconds(2))).cause())
                .isEqualTo("invalid-output");
    }

    @Test
    @DisplayName("a model slower than the timeout → timeout, and the call returns at about the timeout")
    void slow() throws IOException {
        String url = start(200, reply("{}", "stop"), 3000);
        long t0 = System.nanoTime();
        CaptureModelClient.Answer a = ask(client(url, Duration.ofMillis(400)));
        long ms = (System.nanoTime() - t0) / 1_000_000;
        assertThat(a.cause()).isEqualTo("timeout");
        assertThat(ms).isLessThan(2500);
    }

    @Test
    @DisplayName("nothing listening → model-down")
    void nothingListening() {
        // Port 1 is a privileged port nothing listens on, so the call is refused at once. A port picked as free and
        // then released can be taken by another test's server before the call, which made this test flaky.
        assertThat(ask(client("http://127.0.0.1:1", Duration.ofSeconds(2))).cause()).isEqualTo("model-down");
    }

    @Test
    @DisplayName("no address configured → not-configured, without any network call")
    void notConfigured() {
        assertThat(ask(client(" ", Duration.ofSeconds(2))).cause()).isEqualTo("not-configured");
    }

    @Test
    @DisplayName("build order step 77: a form's budget is sent and waited for: its tokens and its time, never more than "
            + "the gateway's own; its output form goes by its name")
    void formBudget() throws IOException {
        String url = start(200, reply("{}", "stop"), 700);
        CaptureModelClient c = client(url, Duration.ofSeconds(2));
        CaptureModelClient.Answer a = c.ask("SYSTEM PROMPT", "share me the news", "{\"type\":\"object\"}",
                "capture_form", Duration.ofMillis(300), 100);
        assertThat(a.cause()).as("the form's own time").isEqualTo("timeout");
        JsonNode body = JSON.readTree(lastBody.get());
        assertThat(body.path("max_tokens").asInt()).isEqualTo(100);
        assertThat(body.path("response_format").path("json_schema").path("name").asText()).isEqualTo("capture_form");

        assertThat(c.ask("SYSTEM PROMPT", "share me the news", "{\"type\":\"object\"}", "capture_form",
                Duration.ofSeconds(9), 999).ok()).as("held to the gateway's 2 s, which is long enough").isTrue();
        assertThat(JSON.readTree(lastBody.get()).path("max_tokens").asInt()).as("held to the gateway's 256")
                .isEqualTo(256);
        c.ask("SYSTEM PROMPT", "share me the news", "{\"type\":\"object\"}", "capture_form", null, 0);
        assertThat(JSON.readTree(lastBody.get()).path("max_tokens").asInt()).isEqualTo(256);
    }

    @Test
    @DisplayName("build order step 77: a person's read never waits longer than the gateway's time, whatever the form "
            + "asks; a background read waits up to three times it")
    void timesWaited() throws Exception {
        String url = start(200, reply("{}", "stop"), 700);
        CaptureModelClient c = client(url, Duration.ofMillis(400));
        // The fake server answers one call at a time, so the background read goes first.
        java.net.http.HttpResponse<String> later = c.askLater("SYSTEM PROMPT", "share me the news",
                "{\"type\":\"object\"}", "capture_form", Duration.ofMillis(1200), 100).get(5, TimeUnit.SECONDS);
        assertThat(later.statusCode()).as("a background read waits past the gateway's time").isEqualTo(200);

        long t0 = System.nanoTime();
        CaptureModelClient.Answer a = c.ask("SYSTEM PROMPT", "share me the news", "{\"type\":\"object\"}",
                "capture_form", Duration.ofSeconds(5), 100);
        assertThat(a.cause()).as("held to the gateway's 400 ms").isEqualTo("timeout");
        assertThat(Duration.ofNanos(System.nanoTime() - t0)).isLessThan(Duration.ofSeconds(3));
    }

    @Test
    @DisplayName("build order step 77: a background read may wait up to three times the gateway's time, to load a form")
    void backgroundTime() {
        CaptureModelClient c = client("http://127.0.0.1:1", Duration.ofSeconds(4));
        assertThat(c.backgroundTime(Duration.ofSeconds(12))).isEqualTo(Duration.ofSeconds(12));
        assertThat(c.backgroundTime(Duration.ofSeconds(13))).isEqualTo(Duration.ofSeconds(12));
        assertThat(c.backgroundTime(Duration.ofSeconds(1))).isEqualTo(Duration.ofSeconds(1));
        assertThat(c.backgroundTime(null)).isEqualTo(Duration.ofSeconds(4));
        assertThat(c.backgroundTime(Duration.ZERO)).isEqualTo(Duration.ofSeconds(4));
        assertThat(c.backgroundTime(Duration.ofSeconds(-1))).isEqualTo(Duration.ofSeconds(4));
    }

    @Test
    @DisplayName("a trailing slash in the address is fine")
    void trailingSlash() throws IOException {
        String url = start(200, reply("{}", "stop"), 0);
        assertThat(ask(client(url + "/", Duration.ofSeconds(2))).ok()).isTrue();
    }
}
