package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.capture.CaptureModelClient;
import com.ws.wsAgenticSecurityGateway.intent.capture.ReaderCauses;
import com.ws.wsAgenticSecurityGateway.intent.capture.ReaderHealth;
import com.ws.wsAgenticSecurityGateway.intent.capture.LocalModelSlot;
import com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.core.io.ClassPathResource;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.InputStream;
import java.net.ConnectException;
import java.net.http.HttpResponse;
import java.net.http.HttpTimeoutException;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.LocalDateTime;
import java.time.ZoneOffset;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CancellationException;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * The local model fills only what a draft leaves blank (build order step 42): a tool whose effect no signal names, or
 * an input no signal gives a role. It is asked in the background, with a fixed prompt and answer form, its own budget,
 * and it gives way to reading people's requests (see {@link LocalModelSlot}), so a large sync may leave blanks unasked.
 *
 * <p>What it says is evidence only. Every claim must quote the tool's own text, or it is dropped; an answer about
 * anything it wasn't asked is ignored; and nothing it says changes the draft: not its content, how sure it is, its
 * questions, or whether it can be approved with others. An admin may use a suggestion, which is the admin's own change
 * to the draft, checked like any other: one that loosens it needs a reason (for a tool whose effect no signal named,
 * choosing any effect loosens it), so text planted in a tool's description can't loosen anything unseen.
 *
 * <p>Build order step 76: like a request, it isn't asked while the reader runs another model file than the approved
 * one, or one that couldn't be checked: the draft waits (it isn't a try) until the file is the approved one.
 */
@Slf4j
@Component
public class ModelGapFiller {

    static final String PROMPT_PATH = "intent/engine/draft-prompt-v1.txt";
    static final String SCHEMA_PATH = "intent/engine/draft-schema-v1.json";
    static final String SCHEMA_NAME = "draft_blanks_v1";
    static final String PROMPT_LABEL = "draft-blanks-v1/";
    /** An input with no role, as the kept roles write it. */
    static final String BLANK_ROLE = "%\"role\":null%";
    /** A failed answer is asked again no sooner than this. */
    static final Duration RETRY_AFTER = Duration.ofMinutes(10);
    /** A quote shorter than this, without spaces, proves nothing. */
    static final int MIN_QUOTE = 4;
    static final int MAX_QUOTE = 200;
    static final int MAX_DESCRIPTION = 3000;
    static final int MAX_INPUT_TEXT = 300;
    static final int MAX_INPUTS = 40;

    public static final String SUGGESTED = "SUGGESTED";
    public static final String NOTHING = "NOTHING";
    public static final String DROPPED = "DROPPED";
    public static final String FAILED = "FAILED";

    static final String NO_QUOTE = "Its quote isn't in the tool's own text.";
    static final String NOT_AN_ANSWER = "It isn't one of the allowed answers.";
    static final String NO_SUCH_INPUT = "The tool has no input by that name.";

    static final Set<String> EFFECTS = Set.of("READ", "WRITE", "SEND");
    static final Set<String> ROLES = Set.of("RECIPIENT", "AUDIENCE", "DESTINATION", "AMOUNT", "QUANTITY", "NEW_VALUE",
            "ACTION", "TARGET", "SCOPE", "QUERY", "PAYLOAD", "PAGE_SIZE", "FORMAT");

    private static final ObjectMapper JSON = new ObjectMapper();

    /** How a question ended. */
    enum Outcome { ANSWERED, FAILED, NOTHING_ASKED, YIELDED }

    /** What one question asks: the message, the tool's own text to check quotes against, and the blanks asked. */
    record Question(String message, String corpus, boolean effectAsked, Set<String> inputs, Set<String> allInputs) {
    }

    /** The checked answer: its state, the suggestions kept and what was dropped, and why. */
    record Checked(String state, Map<String, Object> effect, List<Map<String, Object>> roles,
                   List<Map<String, Object>> dropped) {
    }

    private final IntentLabelDraftRepository drafts;
    private final IntentCapabilityDefinitionRepository definitions;
    private final IntentProperties properties;
    private final LocalModelSlot slot;
    private final Executor executor;
    private final boolean on;
    private final CaptureModelClient client;
    private final String systemPrompt;
    private final String schemaJson;
    private final String promptVersion;
    private final Deque<Long> asked = new ArrayDeque<>();
    private final AtomicBoolean running = new AtomicBoolean();
    private volatile ReaderHealth health;

    /** Build order step 76: the reader's health, which checks its model file. Optional, so tests can leave it out. */
    @Autowired(required = false)
    public void setReaderHealth(ReaderHealth health) {
        this.health = health;
    }

    @Autowired
    public ModelGapFiller(IntentLabelDraftRepository drafts, IntentCapabilityDefinitionRepository definitions,
                          IntentProperties properties, LocalModelSlot slot,
                          @Qualifier(SetupExecutors.MODEL_SUGGEST_EXECUTOR) Executor executor, SetupGate gate) {
        this(drafts, definitions, properties, slot, executor, gate.isOpen() && properties.getSetup().getModel()
                .isEnabled(), client(properties));
    }

    ModelGapFiller(IntentLabelDraftRepository drafts, IntentCapabilityDefinitionRepository definitions,
                   IntentProperties properties, LocalModelSlot slot, Executor executor, boolean on,
                   CaptureModelClient client) {
        this.drafts = drafts;
        this.definitions = definitions;
        this.properties = properties;
        this.slot = slot;
        this.executor = executor;
        this.client = client;
        this.systemPrompt = load(PROMPT_PATH);
        this.schemaJson = load(SCHEMA_PATH);
        JsonNode schema;
        try {
            schema = JSON.readTree(schemaJson);
        } catch (IOException e) {
            throw new IllegalStateException("The model's answer form " + SCHEMA_PATH + " isn't valid JSON", e);
        }
        this.promptVersion = PROMPT_LABEL + CanonicalJson.s256(systemPrompt + "\n"
                + new String(CanonicalJson.bytes(schema), StandardCharsets.UTF_8));
        this.on = on && client != null;
        if (this.on) {
            log.info("The local model fills drafts' blanks as evidence only ({}, at most {} questions an hour)",
                    promptVersion, properties.getSetup().getModel().getPerHour());
        }
    }

    private static CaptureModelClient client(IntentProperties properties) {
        IntentProperties.Capture c = properties.getCapture();
        IntentProperties.Model m = properties.getSetup().getModel();
        if (c == null || c.getUrl() == null || c.getUrl().isBlank()) {
            return null;
        }
        return new CaptureModelClient(c.getUrl(), m.getTimeout(), c.getConnectTimeout(), c.getModelId(),
                m.getMaxOutputTokens());
    }

    /** The prompt's and answer form's version, recorded with every suggestion. */
    public String promptVersion() {
        return promptVersion;
    }

    @Scheduled(fixedDelayString = "${ws.gateway.intent.setup.model.pass-ms:60000}",
            initialDelayString = "${ws.gateway.intent.setup.model.pass-ms:60000}")
    public void tick() {
        kick();
    }

    /** Starts a pass on its own thread unless one runs or waits; called after drafting and on a timer. */
    public void kick() {
        if (!on) {
            return;
        }
        try {
            executor.execute(this::pass);
        } catch (RejectedExecutionException e) {
            // a pass is waiting already: it covers this one
        }
    }

    /** One pass: the oldest drafts with blanks, while the budget lasts and no request is being read. */
    void pass() {
        if (!running.compareAndSet(false, true)) {
            return;
        }
        try {
            IntentProperties.Model m = properties.getSetup().getModel();
            List<IntentLabelDraftEntity> due = drafts.modelCandidates(BLANK_ROLE, Math.max(1, m.getMaxTries()),
                    LocalDateTime.now(ZoneOffset.UTC).minus(RETRY_AFTER), Math.max(1, m.getPerPass()));
            int answered = 0;
            int failed = 0;
            for (IntentLabelDraftEntity d : due) {
                if (!slot.quiet(Math.max(0L, m.getQuietMs()) * 1_000_000L)) {
                    break; // a request is being read, or just was: the next pass goes on
                }
                if (!takeBudget(m.getPerHour())) {
                    log.info("The local model's hourly budget for drafts' blanks is used up; the next pass goes on");
                    break;
                }
                Outcome o = ask(d, m);
                if (o == Outcome.YIELDED) {
                    break;
                }
                if (o == Outcome.ANSWERED) {
                    answered++;
                } else if (o == Outcome.FAILED) {
                    failed++;
                }
            }
            if (answered + failed > 0) {
                log.info("The local model was asked about {} draft(s) with blanks: {} answered, {} without a usable "
                        + "answer", answered + failed, answered, failed);
            }
        } catch (RuntimeException e) {
            log.warn("The local model couldn't be asked about drafts' blanks this time ({})",
                    e.getClass().getSimpleName());
        } finally {
            running.set(false);
        }
    }

    private synchronized boolean takeBudget(int perHour) {
        long now = System.nanoTime();
        long hour = TimeUnit.HOURS.toNanos(1);
        while (!asked.isEmpty() && now - asked.peekFirst() >= hour) {
            asked.pollFirst();
        }
        if (perHour > 0 && asked.size() >= perHour) {
            return false;
        }
        asked.addLast(now);
        return true;
    }

    /** Asks about one draft's blanks and keeps the checked answer beside it. Never throws. */
    Outcome ask(IntentLabelDraftEntity d, IntentProperties.Model m) {
        int tries = (d.getModelTries() == null ? 0 : d.getModelTries()) + 1;
        LocalDateTime at = LocalDateTime.now(ZoneOffset.UTC);
        Question q = question(d, definition(d));
        if (q == null) {
            save(d, FAILED, Math.max(tries, m.getMaxTries()), at, failure("unreadable", null));
            return Outcome.FAILED;
        }
        if (!q.effectAsked() && q.inputs().isEmpty()) {
            save(d, NOTHING, tries - 1, at, json(new Checked(NOTHING, null, List.of(), List.of()), q, null));
            return Outcome.NOTHING_ASKED;
        }
        ReaderHealth h = health;
        String file = h == null ? null : h.fileCause(false);
        if (ReaderCauses.FILE_MISMATCH_CAUSE.equals(file) || ReaderCauses.FILE_UNCHECKED_CAUSE.equals(file)) {
            return Outcome.YIELDED; // build order step 76: never asked while its model file isn't the approved one
        }
        CompletableFuture<HttpResponse<String>> call = client.askLater(systemPrompt, q.message(), schemaJson,
                SCHEMA_NAME);
        if (call == null) {
            return Outcome.YIELDED;
        }
        if (!slot.background(call)) {
            return Outcome.YIELDED;
        }
        HttpResponse<String> response = null;
        String cause = null;
        try {
            response = call.get(m.getTimeout().toMillis() + 2_000L, TimeUnit.MILLISECONDS);
        } catch (CancellationException e) {
            return Outcome.YIELDED; // a request is being read: not a try
        } catch (TimeoutException e) {
            call.cancel(true);
            cause = "timeout";
        } catch (ExecutionException e) {
            Throwable c = e.getCause();
            cause = c instanceof HttpTimeoutException ? "timeout" : c instanceof ConnectException ? "model-down"
                    : c instanceof CancellationException ? null : "model-error";
            if (cause == null) {
                return Outcome.YIELDED;
            }
        } catch (InterruptedException e) {
            call.cancel(true);
            Thread.currentThread().interrupt();
            return Outcome.YIELDED;
        } finally {
            slot.backgroundDone(call);
        }
        if (cause == null) {
            CaptureModelClient.Answer a = CaptureModelClient.answer(response);
            if (!a.ok()) {
                cause = a.cause();
            } else if (!properties.getCapture().getModelId().equals(a.servedModel())) {
                cause = "model-mismatch"; // only what really ran is recorded, as for capture
            } else {
                Checked c = check(q, a.content());
                if (c == null) {
                    cause = "invalid-output";
                } else {
                    save(d, c.state(), tries, at, json(c, q, a.servedModel()));
                    return Outcome.ANSWERED;
                }
            }
        }
        save(d, FAILED, tries, at, failure(cause, null));
        return Outcome.FAILED;
    }

    private void save(IntentLabelDraftEntity d, String state, int tries, LocalDateTime at, String json) {
        try {
            drafts.saveModel(d.getId(), d.getPin(), state, tries, at, json);
        } catch (RuntimeException e) {
            log.warn("The local model's answer for a draft couldn't be kept ({})", e.getClass().getSimpleName());
        }
    }

    private String json(Checked c, Question q, String model) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("effect", c.effect());
        out.put("roles", c.roles());
        out.put("dropped", c.dropped());
        Map<String, Object> asked = new LinkedHashMap<>();
        asked.put("effect", q.effectAsked());
        asked.put("inputs", new ArrayList<>(q.inputs()));
        out.put("asked", asked);
        out.put("model", model);
        out.put("promptVersion", promptVersion);
        return write(out);
    }

    private String failure(String cause, String model) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("cause", cause);
        out.put("model", model);
        out.put("promptVersion", promptVersion);
        return write(out);
    }

    private static String write(Map<String, Object> m) {
        try {
            return JSON.writeValueAsString(m);
        } catch (IOException e) {
            return "{}";
        }
    }

    /** What the tool declared at the version the draft was written for, as kept; null when it isn't. */
    private String definition(IntentLabelDraftEntity d) {
        for (IntentCapabilityDefinitionEntity def : definitions.findBySnapshotIdOrderByFirstSeenAtAsc(
                d.getSnapshotId())) {
            if (d.getPin().equals(def.getPin())) {
                return def.getDefinitionText();
            }
        }
        return null;
    }

    // ── The question, and the checks on its answer (no I/O: unit-tested) ───────────────────────────────────────

    /** The question about a draft's blanks, from what the tool declared; null when that can't be read. */
    static Question question(IntentLabelDraftEntity d, String definitionText) {
        if (definitionText == null) {
            return null;
        }
        JsonNode def;
        try {
            def = JSON.readTree(definitionText);
        } catch (IOException e) {
            return null;
        }
        if (def == null || !def.isObject()) {
            return null;
        }
        List<String> corpus = new ArrayList<>();
        StringBuilder msg = new StringBuilder();
        String name = d.getUpstreamKey();
        corpus.add(name);
        msg.append("Tool name: ").append(name).append('\n');
        String title = text(def.get("title"));
        String annotated = text(def.path("annotations").get("title"));
        String shownTitle = title != null ? title : annotated;
        corpus.add(title);
        corpus.add(annotated);
        msg.append("Title: ").append(shownTitle == null ? "(none)" : clip(shownTitle, 200)).append('\n');
        String description = text(def.get("description"));
        corpus.add(description);
        msg.append("Description: ").append(description == null ? "(none)" : clip(description, MAX_DESCRIPTION))
                .append('\n');

        Set<String> all = new LinkedHashSet<>();
        Set<String> shownInputs = new HashSet<>();
        JsonNode schema = def.get("inputSchema");
        JsonNode props = schema == null ? null : schema.get("properties");
        Set<String> required = new HashSet<>();
        JsonNode req = schema == null ? null : schema.get("required");
        if (req != null && req.isArray()) {
            req.forEach(r -> {
                if (r.isTextual()) {
                    required.add(r.asText());
                }
            });
        }
        msg.append("Inputs:\n");
        if (props != null && props.isObject()) {
            Iterator<Map.Entry<String, JsonNode>> it = props.fields();
            int n = 0;
            while (it.hasNext()) {
                Map.Entry<String, JsonNode> e = it.next();
                all.add(e.getKey());
                if (n++ >= MAX_INPUTS) {
                    continue;
                }
                corpus.add(e.getKey());
                shownInputs.add(e.getKey());
                JsonNode p = e.getValue();
                String desc = text(p.get("description"));
                String ptitle = text(p.get("title"));
                corpus.add(desc);
                corpus.add(ptitle);
                msg.append("- ").append(e.getKey()).append(required.contains(e.getKey()) ? " (required)" : " (optional)");
                if (desc != null || ptitle != null) {
                    msg.append(": ").append(clip(desc != null ? desc : ptitle, MAX_INPUT_TEXT));
                }
                JsonNode values = p.get("enum");
                if (values != null && values.isArray() && !values.isEmpty()) {
                    List<String> shown = new ArrayList<>();
                    for (JsonNode v : values) {
                        String t = v.isValueNode() ? v.asText() : null;
                        if (t != null && shown.size() < 12) {
                            shown.add(clip(t, 40));
                            corpus.add(t);
                        }
                    }
                    msg.append(" One of: ").append(String.join(", ", shown)).append('.');
                }
                msg.append('\n');
            }
        }
        if (all.isEmpty()) {
            msg.append("(none)\n");
        }

        boolean effectAsked = d.getEffect() == null;
        Set<String> blanks = new LinkedHashSet<>();
        try {
            JsonNode roles = JSON.readTree(d.getRolesJson() == null ? "[]" : d.getRolesJson());
            for (JsonNode r : roles) {
                String input = text(r.get("input"));
                if (input != null && r.path("role").isNull() && shownInputs.contains(input)) {
                    blanks.add(input);
                }
            }
        } catch (IOException e) {
            return null;
        }
        msg.append('\n').append("Effect asked: ").append(effectAsked ? "yes" : "no").append('\n');
        msg.append("Inputs to answer about: ").append(blanks.isEmpty() ? "(none)" : String.join(", ", blanks));
        StringBuilder text = new StringBuilder();
        for (String c : corpus) {
            if (c != null) {
                text.append(normalise(c)).append(" \n ");
            }
        }
        return new Question(msg.toString(), text.toString(), effectAsked, blanks, all);
    }

    /**
     * Checks the model's answer against the question: only what was asked counts, only the allowed answers, and each
     * with a quote from the tool's own text. Null when the answer isn't JSON at all.
     */
    static Checked check(Question q, String content) {
        JsonNode root;
        try {
            root = content == null ? null : JSON.readTree(content);
        } catch (IOException e) {
            return null;
        }
        if (root == null || !root.isObject()) {
            return null;
        }
        Map<String, Object> effect = null;
        List<Map<String, Object>> roles = new ArrayList<>();
        List<Map<String, Object>> dropped = new ArrayList<>();
        if (q.effectAsked()) {
            JsonNode e = root.path("effect");
            String answer = e.path("answer").asText("");
            String quote = clip(e.path("quote").asText(""), MAX_QUOTE);
            if (EFFECTS.contains(answer)) {
                if (quoted(q.corpus(), quote)) {
                    effect = new LinkedHashMap<>();
                    effect.put("answer", answer);
                    effect.put("quote", quote);
                } else {
                    dropped.add(drop("effect", null, answer, quote, NO_QUOTE));
                }
            } else if (!"UNSURE".equals(answer)) {
                dropped.add(drop("effect", null, clip(answer, 40), quote, NOT_AN_ANSWER));
            }
        }
        Set<String> seen = new HashSet<>();
        for (JsonNode r : root.path("roles")) {
            String input = r.path("input").asText("");
            String role = r.path("role").asText("");
            String quote = clip(r.path("quote").asText(""), MAX_QUOTE);
            if (!q.inputs().contains(input)) {
                if (!q.allInputs().contains(input)) {
                    dropped.add(drop("role", clip(input, 80), clip(role, 40), quote, NO_SUCH_INPUT));
                }
                continue; // an input it wasn't asked about: ignored
            }
            if (!seen.add(input) || "UNSURE".equals(role)) {
                continue;
            }
            if (!ROLES.contains(role)) {
                dropped.add(drop("role", input, clip(role, 40), quote, NOT_AN_ANSWER));
            } else if (!quoted(q.corpus(), quote)) {
                dropped.add(drop("role", input, role, quote, NO_QUOTE));
            } else {
                Map<String, Object> kept = new LinkedHashMap<>();
                kept.put("input", input);
                kept.put("role", role);
                kept.put("quote", quote);
                roles.add(kept);
            }
        }
        String state = effect != null || !roles.isEmpty() ? SUGGESTED : !dropped.isEmpty() ? DROPPED : NOTHING;
        return new Checked(state, effect, roles, dropped);
    }

    /** Whether the quote appears in the tool's own text, spaces and case aside, and is long enough to prove it. */
    static boolean quoted(String corpus, String quote) {
        String q = normalise(quote);
        return q.replace(" ", "").length() >= MIN_QUOTE && corpus.contains(q);
    }

    static String normalise(String s) {
        return s == null ? "" : s.replaceAll("\\s+", " ").trim().toLowerCase(Locale.ROOT);
    }

    private static Map<String, Object> drop(String about, String input, String answer, String quote, String why) {
        Map<String, Object> out = new LinkedHashMap<>();
        out.put("about", about);
        out.put("input", input);
        out.put("answer", answer);
        out.put("quote", quote);
        out.put("why", why);
        return out;
    }

    private static String text(JsonNode n) {
        return n != null && n.isTextual() && !n.asText().isBlank() ? n.asText() : null;
    }

    private static String clip(String s, int max) {
        return s == null ? null : s.length() <= max ? s : s.substring(0, max);
    }

    private static String load(String path) {
        try (InputStream in = new ClassPathResource(path).getInputStream()) {
            String text = new String(in.readAllBytes(), StandardCharsets.UTF_8);
            if (text.isBlank()) {
                throw new IllegalStateException("The model's instructions " + path + " are empty");
            }
            return text;
        } catch (IOException e) {
            throw new IllegalStateException("The model's instructions " + path + " can't be read", e);
        }
    }
}
