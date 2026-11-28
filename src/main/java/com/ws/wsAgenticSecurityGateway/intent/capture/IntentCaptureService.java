package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson;
import lombok.extern.slf4j.Slf4j;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;

/**
 * Capture (intent-authZ MVP, piece 4): the person's words go to the local model once, the model fills a fixed form,
 * and code checks every value against the words. Whatever happens, the result is a task the task store accepts: the
 * model's checked task, or the safe fallback.
 *
 * <p><b>Fallback</b> (model down, too slow, an error, an answer that doesn't fit, or the model can't tell): read only,
 * open (reads of a limited number of companies), no send, no side or quantity, marked with the cause. Changes then
 * ask a person, sends are refused.
 *
 * <p><b>Off switch.</b> With intent off nothing is loaded and capture answers with the fallback without calling
 * anything (it isn't called then anyway). With intent on, the instructions and the output form are loaded at startup;
 * if either is broken the gateway refuses to start. An unreachable model never stops startup: captures then fall back.
 *
 * <p><b>Privacy.</b> Nothing here logs the person's words, the quotes, or the model's answer: only the outcome, time,
 * the server's timing figures and drop reasons.
 */
@Slf4j
@Service
public class IntentCaptureService {

    static final String PROMPT_PATH = "intent/capture-prompt-v1.txt";
    static final String SCHEMA_PATH = "intent/capture-schema-v1.json";
    static final String PROMPT_LABEL = "capture-v1/";
    private static final String WARM_UP_WORDS = "warm up: what is the latest price of one share?";

    /**
     * What capture produced.
     *
     * @param spec      the task to store (never null)
     * @param outcome   {@code MODEL}, or the fallback cause
     * @param latencyMs how long capture took
     * @param drops     values the checks dropped, and why (no words from the message)
     * @param timings   the model server's timing figures, when it answered
     */
    public record CaptureResult(TaskSpec spec, String outcome, long latencyMs, List<String> drops,
                                Map<String, Double> timings) {
    }

    private final IntentProperties properties;
    private final boolean ready;
    private final String systemPrompt;
    private final String schemaJson;
    private final String promptVersion;
    private final CaptureModelClient client;
    private final CaptureValidator validator;

    public IntentCaptureService(IntentProperties properties) {
        this.properties = properties;
        if (!properties.isEnabled()) {
            this.ready = false;
            this.systemPrompt = null;
            this.schemaJson = null;
            this.promptVersion = null;
            this.client = null;
            this.validator = null;
            log.info("Intent is off: capture not loaded");
            return;
        }
        IntentProperties.Capture c = properties.getCapture();
        if (c.getModelId() == null || c.getModelId().isBlank()) {
            throw new IllegalStateException("Intent is on but ws.gateway.intent.capture.model-id is empty: "
                    + "every task the model writes must say which model wrote it");
        }
        this.systemPrompt = load(PROMPT_PATH);
        if (systemPrompt.isBlank()) {
            throw new IllegalStateException("Intent is on but the capture instructions " + PROMPT_PATH + " are empty");
        }
        String schema = load(SCHEMA_PATH);
        JsonNode schemaNode;
        try {
            schemaNode = new ObjectMapper().readTree(schema);
        } catch (IOException e) {
            throw new IllegalStateException("Intent is on but the capture output form " + SCHEMA_PATH
                    + " isn't valid JSON: " + e.getMessage(), e);
        }
        if (schemaNode == null || !schemaNode.isObject()) {
            throw new IllegalStateException("Intent is on but the capture output form " + SCHEMA_PATH
                    + " isn't a JSON object");
        }
        this.schemaJson = schema;
        this.promptVersion = PROMPT_LABEL + CanonicalJson.s256(systemPrompt + "\n"
                + new String(CanonicalJson.bytes(schemaNode), StandardCharsets.UTF_8));

        Pattern targetPattern;
        try {
            targetPattern = Pattern.compile(c.getTargetPattern());
        } catch (PatternSyntaxException | NullPointerException e) {
            throw new IllegalStateException("Intent is on but ws.gateway.intent.capture.target-pattern is invalid", e);
        }
        this.client = new CaptureModelClient(c.getUrl(), c.getTimeout(), c.getConnectTimeout(), c.getModelId(),
                c.getMaxOutputTokens());
        this.validator = new CaptureValidator(targetPattern, c.getMaxTargets());
        this.ready = true;
        log.info("Intent is on: capture ready (model {} at {}, timeout {} ms, {})",
                c.getModelId(), c.getUrl(), c.getTimeout().toMillis(), promptVersion);
        if (c.isWarmUp()) {
            Thread warm = new Thread(this::warmUp, "intent-capture-warm-up");
            warm.setDaemon(true);
            warm.start();
        }
    }

    /**
     * Writes the task for these words. Never throws, and always returns a task the task store accepts.
     */
    public CaptureResult capture(String words) {
        long t0 = System.nanoTime();
        if (!ready) {
            return fallback("intent-off", t0, List.of(), Map.of());
        }
        if (words == null || words.isBlank()) {
            return fallback("no-words", t0, List.of(), Map.of());
        }
        try {
            CaptureModelClient.Answer answer = client.ask(systemPrompt, words, schemaJson);
            if (!answer.ok()) {
                return fallback(answer.cause(), t0, List.of(), answer.timings());
            }
            // Record only what really ran: if the server ran another model than the one configured (and recorded
            // with the task), the answer isn't used.
            if (!properties.getCapture().getModelId().equals(answer.servedModel())) {
                log.warn("Capture: the model server ran '{}', not the configured '{}'; using the fallback",
                        answer.servedModel(), properties.getCapture().getModelId());
                return fallback("model-mismatch", t0, List.of(), answer.timings());
            }
            CaptureValidator.Validated v = validator.validate(words, answer.content(), modelInfo());
            if (v.spec() == null) {
                return fallback(v.fallbackCause(), t0, v.drops(), answer.timings());
            }
            CaptureResult r = new CaptureResult(v.spec(), "MODEL", ms(t0), v.drops(), answer.timings());
            log.info("Capture: model wrote a {} task, {} target(s), open={}, send={}, {} ms, {} dropped {}",
                    v.spec().mode(), v.spec().targets().size(), v.spec().open(), v.spec().sendAsked(),
                    r.latencyMs(), v.drops().size(), timingSummary(answer.timings()));
            if (!v.drops().isEmpty()) {
                log.info("Capture dropped: {}", v.drops());
            }
            return r;
        } catch (RuntimeException e) {
            log.warn("Capture failed unexpectedly: {}", e.getClass().getSimpleName());
            return fallback("model-error", t0, List.of(), Map.of());
        }
    }

    /** True when intent is on and capture is loaded. */
    public boolean isReady() {
        return ready;
    }

    /** The fixed instructions given to the model. */
    public String systemPrompt() {
        return systemPrompt;
    }

    /** Version of the instructions and output form, recorded with every task. */
    public String promptVersion() {
        return promptVersion;
    }

    // ── Helpers ──────────────────────────────────────────────────────────────────────────────────────

    private CaptureInfo modelInfo() {
        IntentProperties.Capture c = properties.getCapture();
        return new CaptureInfo(CaptureMethod.MODEL, null, c.getModelId(), c.getModelFileS256(), promptVersion,
                CaptureValidator.VERSION);
    }

    private CaptureResult fallback(String cause, long t0, List<String> drops, Map<String, Double> timings) {
        IntentProperties.Capture c = properties.getCapture();
        CaptureInfo info = new CaptureInfo(CaptureMethod.FALLBACK, cause, c.getModelId(), c.getModelFileS256(),
                promptVersion, CaptureValidator.VERSION);
        TaskSpec spec = new TaskSpec(TaskMode.READ, true, List.of(), null, null, false, null, info);
        CaptureResult r = new CaptureResult(spec, cause, ms(t0), drops, timings == null ? Map.of() : timings);
        if (ready) {
            log.info("Capture: fallback ({}) after {} ms {}", cause, r.latencyMs(), drops.isEmpty() ? "" : drops);
        }
        return r;
    }

    private void warmUp() {
        CaptureResult r = capture(WARM_UP_WORDS);
        if ("MODEL".equals(r.outcome())) {
            log.info("Capture warm-up done in {} ms {}", r.latencyMs(), timingSummary(r.timings()));
        } else {
            log.warn("Capture warm-up: the local model isn't answering ({}); captures will use the fallback until it is",
                    r.outcome());
        }
    }

    private static String timingSummary(Map<String, Double> t) {
        if (t == null || t.isEmpty()) {
            return "";
        }
        return String.format("(model: %.0f cached + %.0f new prompt tokens in %.0f ms, %.0f answer tokens in %.0f ms)",
                t.getOrDefault("cache_n", 0.0), t.getOrDefault("prompt_n", 0.0), t.getOrDefault("prompt_ms", 0.0),
                t.getOrDefault("predicted_n", 0.0), t.getOrDefault("predicted_ms", 0.0));
    }

    private static long ms(long t0) {
        return (System.nanoTime() - t0) / 1_000_000;
    }

    private static String load(String path) {
        ClassPathResource resource = new ClassPathResource(path);
        if (!resource.exists()) {
            throw new IllegalStateException("Intent is on but " + path + " is missing");
        }
        try (InputStream in = resource.getInputStream()) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException("Intent is on but " + path + " can't be read: " + e.getMessage(), e);
        }
    }
}
