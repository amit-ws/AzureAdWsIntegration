package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureMethod;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TypedWords;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackFile;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackStore;
import com.ws.wsAgenticSecurityGateway.intent.service.CanonicalJson;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Service;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeMap;
import java.util.TreeSet;

/**
 * Capture (intent-authZ MVP, piece 4): the person's words go to the local model once, the model fills a fixed form,
 * and code checks every value against the words. Whatever happens, the result is a task the task store accepts: the
 * model's checked task, or the safe fallback.
 *
 * <p><b>Fallback</b> (model down, too slow, an error, another model than the approved one, an answer that doesn't fit,
 * or the model can't tell): no parts at all, open because it wasn't read (reads of a limited number of companies,
 * within the open-request limit), no send, no side or quantity, marked with the cause. Every change and every send is then refused, never widened and
 * never offered to the person as a card (IntentFactsService). Screens show the cause only by its plain name
 * ({@link ReaderCauses}).
 *
 * <p><b>Health.</b> Every read tells {@link ReaderHealth} how it went (answered, unreachable, read or fell back), so
 * the Request reader card shows the reader as the requests found it.
 *
 * <p><b>The model file (build order step 76).</b> Before the model is asked, every read (a person's, an admin's sample
 * and the warm-up alike) checks that the reader runs the approved model file ({@link ReaderHealth#fileCause}). Another
 * file, or one that couldn't be checked, is a reading failure: the model isn't asked and the read falls back, so what
 * is recorded with a request as the model file is the file that was checked.
 *
 * <p><b>Loading.</b> The instructions and the output form are loaded at startup in every intent state, since a step
 * may run in On whatever state the gateway started in; if either is broken the gateway refuses to start. Capture is
 * only called for steps in a state that reads the request. An unreachable model never stops startup: captures then
 * fall back.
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
    /** Build order step 77: the setting's value that reads each door with the form generated from its pack. */
    static final String FORM_GENERATED = "generated";
    /** Build order step 77: the setting's value that reads every door with the legacy form, until its gate passes. */
    static final String FORM_LEGACY = "legacy";
    /** The name the legacy form's output form is sent to the reader's server under. */
    static final String LEGACY_SCHEMA_NAME = "capture_v1";
    /** The name a generated form's output form is sent under. */
    static final String GENERATED_SCHEMA_NAME = "capture_form";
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

        /** The same result, its request keeping what of the person's message they typed (build order step 74). */
        CaptureResult withTyped(TypedWords typed) {
            TaskSpec s = spec;
            TaskSpec kept = new TaskSpec(s.clauses(), s.excluded(), s.ceilings(), s.offer(),
                    s.capture() == null ? null : s.capture().withTyped(typed), s.earlier(), s.unmatched());
            return new CaptureResult(kept, outcome, latencyMs, drops, timings);
        }
    }

    private final IntentProperties properties;
    private final String systemPrompt;
    private final String schemaJson;
    private final String promptVersion;
    private final CaptureModelClient client;
    private final CaptureValidator validator;
    private final CaptureFormGenerator generator;
    private final CaptureForm legacyForm;
    private final boolean generatedForms;
    private volatile ReaderHealth health;

    /** Step 19: every read tells the reader's health how it went. Optional, so tests can leave it out. */
    @Autowired(required = false)
    public void setReaderHealth(ReaderHealth health) {
        this.health = health;
    }

    public IntentCaptureService(IntentProperties properties) {
        this.properties = properties;
        IntentProperties.Capture c = properties.getCapture();
        if (c.getModelId() == null || c.getModelId().isBlank()) {
            throw new IllegalStateException("ws.gateway.intent.capture.model-id is empty: every task the model writes "
                    + "must say which model wrote it");
        }
        this.systemPrompt = load(PROMPT_PATH);
        if (systemPrompt.isBlank()) {
            throw new IllegalStateException("The capture instructions " + PROMPT_PATH + " are empty");
        }
        String schema = load(SCHEMA_PATH);
        JsonNode schemaNode;
        try {
            schemaNode = new ObjectMapper().readTree(schema);
        } catch (IOException e) {
            throw new IllegalStateException("The capture output form " + SCHEMA_PATH + " isn't valid JSON: "
                    + e.getMessage(), e);
        }
        if (schemaNode == null || !schemaNode.isObject()) {
            throw new IllegalStateException("The capture output form " + SCHEMA_PATH + " isn't a JSON object");
        }
        this.schemaJson = schema;
        this.promptVersion = PROMPT_LABEL + CanonicalJson.s256(systemPrompt + "\n"
                + new String(CanonicalJson.bytes(schemaNode), StandardCharsets.UTF_8));

        this.client = new CaptureModelClient(c.getUrl(), c.getTimeout(), c.getConnectTimeout(), c.getModelId(),
                c.getMaxOutputTokens());
        this.validator = new CaptureValidator(c.getMaxTargets(), c.baseCurrencyOrNull());
        // Build order step 77: each door is read with the form generated from its config pack; the legacy form stays
        // for the reader's own checks and as the setting's fallback until the generated forms have passed their gate.
        this.generator = new CaptureFormGenerator(c.getTimeout(), c.getMaxOutputTokens(), c.getMaxTargets());
        this.legacyForm = generator.legacy(systemPrompt, schema, promptVersion);
        if (!legacyForm.usable()) {
            throw new IllegalStateException("The capture output form " + SCHEMA_PATH + " uses what the reader's server "
                    + "wouldn't enforce: " + legacyForm.problems());
        }
        String which = c.getForm() == null ? "" : c.getForm().strip().toLowerCase(java.util.Locale.ROOT);
        if (!which.equals(FORM_GENERATED) && !which.equals(FORM_LEGACY)) {
            throw new IllegalStateException("ws.gateway.intent.capture.form must be " + FORM_GENERATED + " or "
                    + FORM_LEGACY);
        }
        this.generatedForms = which.equals(FORM_GENERATED);
        log.info("Intent capture is ready (model {} at {}, timeout {} ms, {}, each door read with {} form)",
                c.getModelId(), c.getUrl(), c.getTimeout().toMillis(), promptVersion,
                generatedForms ? "the generated" : "the legacy");
    }

    /**
     * Build order step 77: the form generated from every config pack shipped with the gateway is checked as it starts.
     * One the reader's server wouldn't enforce in full stops the gateway from starting, with the pack and the problems
     * named, so a shipped pack can never give a door a form that can't be used.
     */
    @Autowired(required = false)
    public void setPackFiles(com.ws.wsAgenticSecurityGateway.intent.pack.PackFiles files) {
        for (PackFile p : files.all()) {
            CaptureForm f = generator.form(PackStore.formItemsOf(p));
            if (!f.usable()) {
                throw new IllegalStateException("The request form generated from the shipped config pack \""
                        + p.name() + "\" can't be used: " + f.problems());
            }
        }
    }

    /**
     * The form a request at a door is read with (build order step 77): the one generated from the items its config pack
     * has in force; the legacy form for the reader's own checks, for forms with no pack items, and while the gateway's
     * setting says to read every door with it.
     */
    public CaptureForm formFor(PackStore.DoorForms forms) {
        if (!generatedForms || forms == null || forms.items().isEmpty()) {
            return legacyForm;
        }
        return generator.form(forms.items());
    }

    /** Whether each door is read with the form generated from its config pack (build order step 77). */
    public boolean generatedForms() {
        return generatedForms;
    }

    /** The legacy form (build order step 77). */
    public CaptureForm legacyForm() {
        return legacyForm;
    }

    /**
     * Starts the warm-up once the reader's health is wired in (build order step 76: it first waits for the model file
     * to be checked, so it needs the health). Like the reader's scheduled check, only on gateways that run background
     * jobs: test boots and shared-database tests never call the reader, or measure its model file.
     */
    @jakarta.annotation.PostConstruct
    void startWarmUp() {
        if (properties.getCapture().isWarmUp() && properties.isBackgroundJobs()) {
            Thread warm = new Thread(this::warmUp, "intent-capture-warm-up");
            warm.setDaemon(true);
            warm.start();
        }
    }

    /** The one local model, shared with the background questions about drafts (build order step 42). */
    private volatile LocalModelSlot slot;

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setModelSlot(LocalModelSlot slot) {
        this.slot = slot;
    }

    /**
     * Writes the task for these words, read through the request forms the door's config pack has in force (build
     * order step 45): a door with none in force reads nothing (the model isn't asked), and a request that needs a part
     * whose form isn't in force there falls back to the safe defaults. Never throws, and always returns a task the task
     * store accepts.
     *
     * @param forms the request forms the door's pack has in force
     * @param kinds the kinds of value the door's pack has in force, in the door's time zone (build order step 61): the
     *              values the model gives are kept only when they are values of the kind the door reads them as
     */
    public CaptureResult capture(String words, PackStore.DoorForms forms, DoorKinds kinds) {
        return capture(words, forms, kinds, 0);
    }

    /**
     * As above, with the most values one request may name at the door (build order step 62): its config pack's limit,
     * never above the gateway's own; 0 for the gateway's own.
     */
    public CaptureResult capture(String words, PackStore.DoorForms forms, DoorKinds kinds, int namedMost) {
        CaptureResult r = read(words, forms == null ? PackStore.DoorForms.NONE : forms, kinds, namedMost, true);
        ReaderHealth h = health;
        if (h != null && !ReaderCauses.NOT_THE_READER.contains(r.outcome())) {
            h.outcome(r.outcome()); // a door with no form for this request says nothing about the reader's health
        }
        return r;
    }

    /**
     * Build order step 74: a person's message read from what they typed only, as the app they typed in marked it. The
     * reader reads the message with every pasted part blanked ({@link SegmentMarks#typedView()}), at the same places,
     * so whatever it finds points at typed words: a pasted line can't open look-ups, name a value, or ask for a send.
     * A message with nothing typed in it, and one whose app sent no readable marks, isn't read at all: it gets the safe
     * defaults, and a cause that says why ({@value ReaderCauses#NOTHING_TYPED_CAUSE}, {@value
     * ReaderCauses#NOT_MARKED_CAUSE}, {@value ReaderCauses#MARKS_UNREADABLE_CAUSE}); that isn't the reader's doing, so
     * it is never counted in the reader's health. Either way the request keeps what of the message was typed.
     */
    public CaptureResult captureTyped(SegmentMarks marks, PackStore.DoorForms forms, DoorKinds kinds, int namedMost) {
        TypedWords typed = marks.summary();
        if (!marks.anyTyped()) {
            String cause = switch (marks.marks()) {
                case MARKED -> ReaderCauses.NOTHING_TYPED_CAUSE;
                case NOT_MARKED -> ReaderCauses.NOT_MARKED_CAUSE;
                case UNREADABLE -> ReaderCauses.MARKS_UNREADABLE_CAUSE;
            };
            return fallback(cause, System.nanoTime(), List.of(), Map.of()).withTyped(typed);
        }
        return capture(marks.typedView(), forms, kinds, namedMost).withTyped(typed);
    }

    /**
     * The same reading of an admin's sample request, for a policy test run (engine plan M6): read exactly as a
     * person's message through the door's forms, but the reader's health isn't told about it, so the Request reader
     * card shows only what people's requests found. Never throws.
     */
    public CaptureResult captureSample(String words, PackStore.DoorForms forms, DoorKinds kinds) {
        return captureSample(words, forms, kinds, 0);
    }

    /** As above, with the most values one request may name at the door (build order step 62); 0: the gateway's own. */
    public CaptureResult captureSample(String words, PackStore.DoorForms forms, DoorKinds kinds, int namedMost) {
        return read(words, forms == null ? PackStore.DoorForms.NONE : forms, kinds, namedMost, false);
    }

    /**
     * The reader on its own, every part allowed, with the kinds given: for the reader's own checks only, never for a
     * person's request.
     */
    CaptureResult capture(String words, DoorKinds kinds) {
        return capture(words, EVERY_PART, kinds);
    }

    /** Every part a request can have: what the reader's own checks read with. */
    static final PackStore.DoorForms EVERY_PART = new PackStore.DoorForms(PackFile.PARTS, null);

    private CaptureResult read(String words, PackStore.DoorForms forms, DoorKinds kinds, int namedMost,
                               boolean counts) {
        long t0 = System.nanoTime();
        if (words == null || words.isBlank()) {
            return fallback("no-words", t0, List.of(), Map.of());
        }
        if (!forms.any()) {
            return fallback(ReaderCauses.NO_FORM_CAUSE, t0, List.of("form: this door has no request form in force"),
                    Map.of());
        }
        CaptureForm form = legacyForm;
        try {
            // Build order step 77: the door's own form, generated from its config pack. One the reader's server
            // wouldn't enforce in full isn't used: the model isn't asked, and the request falls back.
            form = formFor(forms);
            if (!form.usable()) {
                return fallback(ReaderCauses.FORM_UNUSABLE_CAUSE, t0, List.of("form: the door's request form can't "
                        + "be used"), Map.of(), form.version());
            }
            // Build order step 76: the reader must run the approved model file, checked before it's asked. Another
            // file, or one that couldn't be checked, is a reading failure: the model isn't asked. Every read is
            // checked, counted or not; only a counted one tells the card what it found.
            ReaderHealth fh = health;
            String unchecked = fh == null ? null : fh.fileCause(counts);
            if (unchecked != null) {
                return fallback(unchecked, t0, List.of(), Map.of(), form.version());
            }
            CaptureModelClient.Answer answer;
            // The model reads this request first: a background question about drafts gives way (build order step 42).
            LocalModelSlot s = slot;
            try (LocalModelSlot.Lease lease = s == null ? LocalModelSlot.Lease.NONE : s.reading()) {
                answer = client.ask(form.prompt(), words, form.schemaJson(), schemaName(form),
                        form.budget().timeout(), form.budget().tokens());
            }
            ReaderHealth h = counts ? health : null;
            if (h != null) {
                if (answer.ok()) {
                    h.answered(answer.servedModel());
                } else {
                    h.failed(answer.cause());
                }
            }
            if (!answer.ok()) {
                return fallback(answer.cause(), t0, List.of(), answer.timings(), form.version());
            }
            // Record only what really ran: if the server ran another model than the one configured (and recorded
            // with the task), the answer isn't used.
            if (!properties.getCapture().getModelId().equals(answer.servedModel())) {
                log.warn("Capture: the model server ran '{}', not the configured '{}'; using the fallback",
                        answer.servedModel(), properties.getCapture().getModelId());
                return fallback("model-mismatch", t0, List.of(), answer.timings(), form.version());
            }
            CaptureValidator.Validated v = validator.validate(words, form.read(answer.content()),
                    modelInfo(form.version()), kinds == null ? DoorKinds.NONE : kinds, namedMost, forms.actions(),
                    actionWords(forms));
            if (v.spec() == null) {
                return fallback(v.fallbackCause(), t0, v.drops(), answer.timings(), form.version());
            }
            List<String> missing = missingParts(v.spec(), forms);
            if (!missing.isEmpty()) {
                List<String> drops = new java.util.ArrayList<>(v.drops());
                missing.forEach(part -> drops.add("form: no " + part + " form in force at this door"));
                return fallback(ReaderCauses.NO_FORM_CAUSE, t0, drops, answer.timings(), form.version());
            }
            CaptureResult r = new CaptureResult(v.spec(), "MODEL", ms(t0), v.drops(), answer.timings());
            log.info("Capture: model wrote a {} task, {} part(s), {} target(s), offer={}, send={}, {} amount(s), {} ms, "
                            + "{} dropped {}", v.spec().mode(), v.spec().clauses().size(), v.spec().targets().size(),
                    v.spec().offer(), v.spec().sendAsked(), v.spec().ceilings().size(), r.latencyMs(),
                    v.drops().size(), timingSummary(answer.timings()));
            if (!v.drops().isEmpty()) {
                log.info("Capture dropped: {}", v.drops());
            }
            return r;
        } catch (RuntimeException e) {
            log.warn("Capture failed unexpectedly: {}", e.getClass().getSimpleName());
            return fallback("model-error", t0, List.of(), Map.of(), form.version());
        }
    }

    private static String schemaName(CaptureForm form) {
        return form.source() == CaptureForm.Source.LEGACY ? LEGACY_SCHEMA_NAME : GENERATED_SCHEMA_NAME;
    }

    /**
     * How one read of a form's quality went (build order step 77).
     *
     * @param outcome {@code MODEL}, a fallback cause, or {@link #YIELDED} when a person's request took the model first
     * @param spec    the checked request, when the model's answer was kept
     * @param ms      how long the read took
     * @param tokens  how many tokens the answer had, when the server said
     */
    record Sample(String outcome, TaskSpec spec, long ms, int tokens) {
    }

    /** A sample read that gave way to a person's request: it isn't a result, and is tried again. */
    static final String YIELDED = "yielded";

    /**
     * Reads one example request with a form in the background lane (build order step 77): exactly as a person's
     * request is read and checked, but behind people's requests. A request read meanwhile cancels it at once, and it
     * then reports {@link #YIELDED}. Its model file is checked first; the reader's health isn't told about it.
     *
     * @param wait how long to wait for the answer: the form's own time when measuring, longer to load the form
     */
    Sample sample(CaptureForm form, String words, PackStore.DoorForms forms, DoorKinds kinds, int namedMost,
                  java.time.Duration wait) {
        long t0 = System.nanoTime();
        ReaderHealth fh = health;
        String unchecked = fh == null ? null : fh.fileCause(false);
        if (unchecked != null) {
            return new Sample(unchecked, null, 0, 0);
        }
        java.util.concurrent.CompletableFuture<java.net.http.HttpResponse<String>> call = client.askLater(
                form.prompt(), words, form.schemaJson(), schemaName(form), wait, form.budget().tokens());
        if (call == null) {
            return new Sample("not-configured", null, 0, 0);
        }
        LocalModelSlot s = slot;
        if (s != null && !s.background(call)) {
            return new Sample(YIELDED, null, 0, 0);
        }
        java.net.http.HttpResponse<String> response;
        try {
            response = call.get(wait.toMillis() + 2_000L, java.util.concurrent.TimeUnit.MILLISECONDS);
        } catch (java.util.concurrent.CancellationException e) {
            return new Sample(YIELDED, null, ms(t0), 0);
        } catch (java.util.concurrent.TimeoutException e) {
            call.cancel(true);
            return new Sample("timeout", null, ms(t0), 0);
        } catch (java.util.concurrent.ExecutionException e) {
            Throwable c = e.getCause();
            String cause = c instanceof java.net.http.HttpTimeoutException ? "timeout"
                    : c instanceof java.net.ConnectException ? "model-down"
                    : c instanceof java.util.concurrent.CancellationException ? YIELDED : "model-error";
            return new Sample(cause, null, ms(t0), 0);
        } catch (InterruptedException e) {
            call.cancel(true);
            Thread.currentThread().interrupt();
            return new Sample(YIELDED, null, ms(t0), 0);
        } finally {
            if (s != null) {
                s.backgroundDone(call);
            }
        }
        long took = ms(t0);
        CaptureModelClient.Answer a = CaptureModelClient.answer(response);
        int tokens = a.timings() == null ? 0 : a.timings().getOrDefault("predicted_n", 0.0).intValue();
        if (!a.ok()) {
            return new Sample(a.cause(), null, took, tokens);
        }
        if (!properties.getCapture().getModelId().equals(a.servedModel())) {
            return new Sample("model-mismatch", null, took, tokens);
        }
        CaptureValidator.Validated v = validator.validate(words, form.read(a.content()), modelInfo(form.version()),
                kinds == null ? DoorKinds.NONE : kinds, namedMost, forms.actions(), actionWords(forms));
        if (v.spec() == null) {
            return new Sample(v.fallbackCause(), null, took, tokens);
        }
        if (!missingParts(v.spec(), forms).isEmpty()) {
            return new Sample(ReaderCauses.NO_FORM_CAUSE, null, took, tokens);
        }
        return new Sample("MODEL", v.spec(), took, tokens);
    }

    /**
     * What the gateway's checks make of a reading given as the reader's answer (build order step 77): an example
     * request's own reading, checked as if the model had written it, so a form's quality compares what the gateway
     * would keep. Null when the checks don't keep it.
     */
    CaptureValidator.Validated check(String words, CaptureOutput reading, CaptureForm form,
                                     PackStore.DoorForms forms, DoorKinds kinds, int namedMost) {
        return validator.validate(words, reading, modelInfo(form.version()), kinds == null ? DoorKinds.NONE : kinds,
                namedMost, forms.actions(), actionWords(forms));
    }

    /** The model id the gateway approves, for an admin. */
    String modelId() {
        return properties.getCapture().getModelId();
    }

    /** The words the door's config pack lists for its actions in force, as the negation part reads them (step 67). */
    static List<ClauseScanner.ActionWord> actionWords(PackStore.DoorForms forms) {
        if (forms == null) {
            return List.of();
        }
        return forms.cues().stream()
                .map(c -> new ClauseScanner.ActionWord(c.phrase(), c.effect(), c.direction(), c.action())).toList();
    }

    /**
     * The parts of a request this task needs that the door has no form in force for: a change for a task that makes
     * one, a send for one that asks for a send, a read for everything else.
     */
    static List<String> missingParts(TaskSpec spec, PackStore.DoorForms forms) {
        List<String> needed = new java.util.ArrayList<>();
        needed.add(spec.mode() == TaskMode.WRITE ? "change" : "read");
        if (spec.sendAsked()) {
            needed.add("send");
        }
        return needed.stream().filter(p -> !forms.has(p)).toList();
    }

    /** The fixed instructions given to the model. */
    public String systemPrompt() {
        return systemPrompt;
    }

    /** Version of the instructions and output form, recorded with every task. */
    public String promptVersion() {
        return promptVersion;
    }

    /**
     * The fingerprint of the form a request is read with at a door (build order step 65), sealed into the request: the
     * reader's instructions and output form, the version of its checks, the currency a bare "$" is read as, the most
     * values one request may name there, the cue words its negation part reads with (build order step 67), and the
     * door's request forms, kinds of value and actions in force. The same setup
     * always gives the same fingerprint; a change to any part of it gives another.
     *
     * @param forms     the request forms the door's config pack has in force
     * @param namedMost the most values one request may name at the door; 0 for the gateway's own limit
     */
    public String formDigest(PackStore.DoorForms forms, int namedMost) {
        // Build order step 77: the reader's version is the version of the form the door's requests are read with.
        return formDigest(formFor(forms).version(), validator.grammarDigest(),
                properties.getCapture().baseCurrencyOrNull(), forms, namedMost);
    }

    /** The same fingerprint from its pieces: the reader's version, the cue words' fingerprint and the currency. */
    static String formDigest(String reader, String grammar, String currency, PackStore.DoorForms forms,
                             int namedMost) {
        PackStore.DoorForms f = forms == null ? PackStore.DoorForms.NONE : forms;
        Map<String, Object> form = new LinkedHashMap<>();
        form.put("reader", reader);
        form.put("checks", CaptureValidator.VERSION);
        form.put("grammar", grammar);
        form.put("currency", currency);
        form.put("namedMost", namedMost);
        form.put("pack", f.pack());
        form.put("parts", new ArrayList<>(new TreeSet<>(f.parts())));
        form.put("actions", new TreeMap<>(f.actions()));
        form.put("door", f.digest());
        return CanonicalJson.s256(CanonicalJson.bytes(form));
    }

    // ── Helpers ──────────────────────────────────────────────────────────────────────────────────────

    private CaptureInfo modelInfo(String formVersion) {
        IntentProperties.Capture c = properties.getCapture();
        return new CaptureInfo(CaptureMethod.MODEL, null, c.getModelId(), c.getModelFileS256(), formVersion,
                CaptureValidator.VERSION);
    }

    private CaptureResult fallback(String cause, long t0, List<String> drops, Map<String, Double> timings) {
        return fallback(cause, t0, drops, timings, promptVersion);
    }

    /** A fallback recording the version of the form the request was to be read with (build order step 77). */
    private CaptureResult fallback(String cause, long t0, List<String> drops, Map<String, Double> timings,
                                   String formVersion) {
        IntentProperties.Capture c = properties.getCapture();
        CaptureInfo info = new CaptureInfo(CaptureMethod.FALLBACK, cause, c.getModelId(), c.getModelFileS256(),
                formVersion, CaptureValidator.VERSION);
        TaskSpec spec = LegacyFormMapper.notRead(info);
        CaptureResult r = new CaptureResult(spec, cause, ms(t0), drops, timings == null ? Map.of() : timings);
        log.info("Capture: fallback ({}) after {} ms {}", cause, r.latencyMs(), drops.isEmpty() ? "" : drops);
        return r;
    }

    /**
     * Loads the model before the first person's message. Its answer tells the reader's health whether the reader is up
     * and which model it runs, but it isn't a person's message: it is never counted as a message read or fallen back
     * (step 19). It first waits for the reader's model file to be checked (build order step 76), since an unchecked
     * file isn't read.
     */
    void warmUp() {
        ReaderHealth h = health;
        if (h != null) {
            h.awaitFile(ReaderHealth.WARM_UP_WAIT);
        }
        // The reader's own check, not a person's request: no door, so no kinds.
        CaptureResult r = read(WARM_UP_WORDS, EVERY_PART, DoorKinds.NONE, 0, true);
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
            throw new IllegalStateException("The capture file " + path + " is missing");
        }
        try (InputStream in = resource.getInputStream()) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        } catch (IOException e) {
            throw new IllegalStateException("The capture file " + path + " can't be read: " + e.getMessage(), e);
        }
    }
}
