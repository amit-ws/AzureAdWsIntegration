package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpConnectTimeoutException;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Asks the local model to fill the fixed output form (intent-authZ MVP, piece 4), over llama-server's
 * OpenAI-compatible chat endpoint.
 *
 * <p>The request is always the same shape: the fixed instructions as the system message, the person's words as the
 * only user message (so the server can reuse the instructions between calls), the output form forced by the server,
 * thinking off, greedy decoding (temperature 0, no log-probabilities, which would switch greedy decoding off).
 *
 * <p>The whole call is bounded by the timeout (the server answers only when the answer is complete). Every failure
 * comes back as a named cause, never as an exception: {@code model-down}, {@code timeout}, {@code model-error},
 * {@code invalid-output}, {@code not-configured}, {@code interrupted}. No retries.
 */
public final class CaptureModelClient {

    /**
     * The model's answer text, or why there isn't one; plus the server's timing figures and the model the server says
     * it ran (llama-server reports its own model id in every answer, whatever the request asked for).
     */
    public record Answer(boolean ok, String content, String cause, Map<String, Double> timings, String servedModel) {
        static Answer answered(String content, Map<String, Double> timings, String servedModel) {
            return new Answer(true, content, null, timings, servedModel);
        }

        static Answer failed(String cause) {
            return new Answer(false, null, cause, Map.of(), null);
        }
    }

    /** The most times the gateway's own time a background read may wait (build order step 77). */
    public static final int BACKGROUND_TIMES = 3;

    private static final ObjectMapper JSON = new ObjectMapper();

    private final String baseUrl;
    private final Duration timeout;
    private final String modelId;
    private final int maxTokens;
    private final HttpClient http;

    public CaptureModelClient(String url, Duration timeout, Duration connectTimeout, String modelId, int maxTokens) {
        String u = url == null ? "" : url.trim();
        while (u.endsWith("/")) {
            u = u.substring(0, u.length() - 1);
        }
        this.baseUrl = u;
        this.timeout = timeout;
        this.modelId = modelId;
        this.maxTokens = maxTokens;
        Duration connect = connectTimeout.compareTo(timeout) < 0 ? connectTimeout : timeout;
        this.http = u.isEmpty() ? null : HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(connect)
                .build();
    }

    /**
     * @param systemPrompt the fixed instructions
     * @param words        the person's exact words
     * @param schemaJson   the fixed output form (JSON schema)
     */
    public Answer ask(String systemPrompt, String words, String schemaJson) {
        return ask(systemPrompt, words, schemaJson, IntentCaptureService.SCHEMA_NAME, timeout, maxTokens);
    }

    /**
     * As above, with a request form's own name and budget (build order step 77): the time the read may take and the
     * most tokens the answer may have, each never more than the gateway's own.
     *
     * @param schemaName the output form's name, as the model server records it
     * @param time       the time allowed; null for the gateway's own
     * @param tokens     the most tokens the answer may have; 0 or less for the gateway's own
     */
    public Answer ask(String systemPrompt, String words, String schemaJson, String schemaName, Duration time,
                      int tokens) {
        if (http == null) {
            return Answer.failed("not-configured");
        }
        String body;
        try {
            body = JSON.writeValueAsString(requestBody(systemPrompt, words, schemaJson, schemaName, tokens(tokens)));
        } catch (IOException e) {
            return Answer.failed("model-error");
        }

        HttpResponse<String> response;
        try {
            HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + "/v1/chat/completions"))
                    .timeout(time(time))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8))
                    .build();
            response = http.send(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        } catch (HttpConnectTimeoutException e) {
            return Answer.failed("model-down");
        } catch (HttpTimeoutException e) {
            return Answer.failed("timeout");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Answer.failed("interrupted");
        } catch (IOException | IllegalArgumentException e) {
            return Answer.failed("model-down");
        }

        return answer(response);
    }

    /**
     * Asks without waiting (build order step 42): the raw call, which the caller may cancel to free the model at once
     * (cancel this future itself, not one derived from it), and reads with {@link #answer}. Null when the client
     * isn't configured or the request can't be written.
     *
     * @param schemaName the output form's name, as the model server records it
     */
    public java.util.concurrent.CompletableFuture<HttpResponse<String>> askLater(String systemPrompt, String words,
                                                                                 String schemaJson,
                                                                                 String schemaName) {
        return askLater(systemPrompt, words, schemaJson, schemaName, timeout, maxTokens);
    }

    /**
     * As above, with a request form's own budget (build order step 77): its tokens never more than the gateway's own,
     * and its time at most {@value #BACKGROUND_TIMES} times the gateway's own, so a background read can wait while the
     * reader loads a form's instructions the first time. A person's request is never read this way.
     */
    public java.util.concurrent.CompletableFuture<HttpResponse<String>> askLater(String systemPrompt, String words,
                                                                                 String schemaJson,
                                                                                 String schemaName, Duration time,
                                                                                 int tokens) {
        if (http == null) {
            return null;
        }
        try {
            String body = JSON.writeValueAsString(requestBody(systemPrompt, words, schemaJson, schemaName,
                    tokens(tokens)));
            HttpRequest request = HttpRequest.newBuilder(URI.create(baseUrl + "/v1/chat/completions"))
                    .timeout(backgroundTime(time))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(body, StandardCharsets.UTF_8))
                    .build();
            return http.sendAsync(request, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        } catch (IOException | IllegalArgumentException e) {
            return null;
        }
    }

    /** The answer in a response from the model server, or why there isn't one. */
    public static Answer answer(HttpResponse<String> response) {
        if (response.statusCode() == 503) {
            return Answer.failed("model-down");
        }
        if (response.statusCode() != 200) {
            return Answer.failed("model-error");
        }
        try {
            JsonNode root = JSON.readTree(response.body());
            JsonNode choices = root == null ? null : root.path("choices");
            if (choices == null || !choices.isArray() || choices.size() != 1) {
                return Answer.failed("invalid-output");
            }
            JsonNode choice = choices.get(0);
            if (!"stop".equals(choice.path("finish_reason").asText())) {
                return Answer.failed("invalid-output");
            }
            JsonNode content = choice.path("message").path("content");
            if (!content.isTextual()) {
                return Answer.failed("invalid-output");
            }
            JsonNode served = root.path("model");
            return Answer.answered(content.asText(), timings(root.path("timings")),
                    served.isTextual() ? served.asText() : null);
        } catch (IOException e) {
            return Answer.failed("invalid-output");
        }
    }

    /** A form's time, never more than the gateway's own (nor zero or less). */
    private Duration time(Duration time) {
        return time == null || time.isZero() || time.isNegative() || time.compareTo(timeout) > 0 ? timeout : time;
    }

    /** A background read's time, at most {@value #BACKGROUND_TIMES} times the gateway's own. */
    Duration backgroundTime(Duration time) {
        Duration most = timeout.multipliedBy(BACKGROUND_TIMES);
        return time == null || time.isZero() || time.isNegative() ? timeout : time.compareTo(most) > 0 ? most : time;
    }

    /** A form's most tokens, never more than the gateway's own (nor zero or less). */
    private int tokens(int tokens) {
        return tokens <= 0 || tokens > maxTokens ? maxTokens : tokens;
    }

    private ObjectNode requestBody(String systemPrompt, String words, String schemaJson, String schemaName,
                                   int tokens) throws IOException {
        ObjectNode body = JSON.createObjectNode();
        body.put("model", modelId);
        ArrayNode messages = body.putArray("messages");
        messages.addObject().put("role", "system").put("content", systemPrompt);
        messages.addObject().put("role", "user").put("content", words);

        ObjectNode format = body.putObject("response_format");
        format.put("type", "json_schema");
        ObjectNode jsonSchema = format.putObject("json_schema");
        jsonSchema.put("name", schemaName);
        jsonSchema.put("strict", true);
        jsonSchema.set("schema", JSON.readTree(schemaJson));

        body.putObject("chat_template_kwargs").put("enable_thinking", false);
        body.put("temperature", 0);
        body.put("top_k", 1);
        body.put("seed", 0);
        body.put("max_tokens", tokens);
        body.put("stream", false);
        return body;
    }

    private static Map<String, Double> timings(JsonNode node) {
        Map<String, Double> out = new LinkedHashMap<>();
        if (node != null && node.isObject()) {
            Iterator<Map.Entry<String, JsonNode>> it = node.fields();
            while (it.hasNext()) {
                Map.Entry<String, JsonNode> e = it.next();
                if (e.getValue().isNumber()) {
                    out.put(e.getKey(), e.getValue().asDouble());
                }
            }
        }
        return out;
    }
}
