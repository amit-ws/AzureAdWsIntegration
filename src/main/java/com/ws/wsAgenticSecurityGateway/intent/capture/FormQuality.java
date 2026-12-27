package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.fasterxml.jackson.databind.JsonNode;
import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackSection;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackStore;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Component;

import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * How well a door's request form reads requests like its pack's examples (build order step 77), measured on the live
 * reader and shown to admins with the form.
 *
 * <p><b>How.</b> Each example the form shows is read by a form built without that example (leave one out), so the
 * score says how the form reads requests it wasn't shown word for word. Each answer goes through the gateway's checks,
 * exactly as a person's request; so does the example's own reading, as if the model had written it. The example reads
 * right when both give the same request: whether it only reads or asks for a change, the values it names, whether it
 * may reach values it doesn't name, whether it asks for a send, which way a change goes, how many, and who it goes to.
 * An example whose own reading the checks change is listed, with what they keep, so its author can fix it.
 *
 * <p><b>Behind people's requests.</b> The reads take the background lane ({@link LocalModelSlot}): a person's request
 * cancels one at once and it is tried again once the reader is quiet. The reader's model file is checked before
 * each. One measurement runs at a time across the gateway; results are kept in memory by form version, so a changed
 * form is not measured until an admin asks.
 */
@Slf4j
@Component
public class FormQuality {

    /** How long the reader must have been free of people's requests before a measuring read starts. */
    static final Duration QUIET = Duration.ofSeconds(2);
    /** How long a measurement waits for the reader to be quiet, in all, before it gives up. */
    static final Duration MOST_WAIT = Duration.ofMinutes(10);
    /** The longest the first read may take, in times the form's own, when the reader loads its instructions. */
    static final int LOAD_TIMES = CaptureModelClient.BACKGROUND_TIMES;
    /** The most results kept, one per form version measured. */
    static final int KEPT_MOST = 64;
    /** How the checks' notes about the words themselves begin, as opposed to notes about a reading. */
    static final List<String> WORD_NOTES = List.of("mood:", "negation:", "amount:");

    /** Where a form's measurement stands. */
    public enum Status {
        NOT_MEASURED, MEASURING, MEASURED, FAILED
    }

    /**
     * One example that didn't read right.
     *
     * @param key      the example's key in the pack
     * @param words    its words
     * @param expected what the gateway keeps from its own reading
     * @param got      what it kept from the reader's answer, or why the answer wasn't kept
     */
    public record Miss(String key, String words, String expected, String got) {
    }

    /**
     * An example whose own reading the gateway's checks change.
     *
     * @param key   the example's key in the pack
     * @param words its words
     * @param kept  what the checks keep from its reading
     */
    public record Changed(String key, String words, String kept) {
    }

    /**
     * A form's measurement.
     *
     * @param status    where it stands
     * @param version   the form version measured
     * @param done      examples read so far
     * @param of        examples to read
     * @param exact     examples that read right
     * @param misses    examples that didn't
     * @param changed   examples whose own reading the checks change
     * @param slowestMs the slowest read, in milliseconds
     * @param mostTokens the longest answer, in tokens
     * @param at        when it finished
     * @param model     the model that read them
     * @param why       why it couldn't finish, for {@link Status#FAILED}
     */
    public record Result(Status status, String version, int done, int of, int exact, List<Miss> misses,
                         List<Changed> changed, long slowestMs, int mostTokens, Instant at, String model,
                         String why) {

        static Result notMeasured(String version) {
            return new Result(Status.NOT_MEASURED, version, 0, 0, 0, List.of(), List.of(), 0, 0, null, null, null);
        }
    }

    private final IntentCaptureService capture;
    private final AtomicBoolean running = new AtomicBoolean();
    private final Map<String, Result> results = new LinkedHashMap<>(16, 0.75f, true) {
        @Override
        protected boolean removeEldestEntry(Map.Entry<String, Result> eldest) {
            return size() > KEPT_MOST;
        }
    };
    private volatile LocalModelSlot slot;

    public FormQuality(IntentCaptureService capture) {
        this.capture = capture;
    }

    @org.springframework.beans.factory.annotation.Autowired(required = false)
    public void setModelSlot(LocalModelSlot slot) {
        this.slot = slot;
    }

    /** The measurement of this form version: its result, the one under way, or not measured. */
    public Result result(String version) {
        synchronized (results) {
            Result r = results.get(version);
            return r != null ? r : Result.notMeasured(version);
        }
    }

    /**
     * Starts measuring a door's form in the background. False when a measurement is already under way (one at a time
     * across the gateway) or the form shows no examples.
     *
     * @param forms     the door's request forms in force, with the items its form is built from
     * @param kinds     the door's kinds of value
     * @param namedMost the most values one request may name at the door
     */
    public boolean start(PackStore.DoorForms forms, DoorKinds kinds, int namedMost) {
        CaptureForm form = capture.formFor(forms);
        long shown = form.examples().stream().filter(e -> e.why() == null).count();
        if (shown == 0 || form.source() != CaptureForm.Source.GENERATED || !running.compareAndSet(false, true)) {
            return false;
        }
        put(new Result(Status.MEASURING, form.version(), 0, (int) shown, 0, List.of(), List.of(), 0, 0, null,
                null, null));
        Thread t = new Thread(() -> {
            try {
                put(measure(form, forms, kinds, namedMost));
            } catch (RuntimeException e) {
                log.warn("A request form's quality couldn't be measured ({})", e.getClass().getSimpleName());
                put(failed(form.version(), "The measurement stopped unexpectedly."));
            } finally {
                running.set(false);
            }
        }, "intent-form-quality");
        t.setDaemon(true);
        t.start();
        return true;
    }

    /** Whether a measurement is under way. */
    public boolean running() {
        return running.get();
    }

    private void put(Result r) {
        synchronized (results) {
            results.put(r.version(), r);
        }
    }

    private static Result failed(String version, String why) {
        return new Result(Status.FAILED, version, 0, 0, 0, List.of(), List.of(), 0, 0, Instant.now(), null, why);
    }

    /** Measures the form: every example it shows, each read by the form without it. */
    Result measure(CaptureForm form, PackStore.DoorForms forms, DoorKinds kinds, int namedMost) {
        List<PackStore.FormItem> items = forms.items();
        List<PackStore.FormItem> examples = new ArrayList<>();
        for (CaptureForm.Example e : form.examples()) {
            if (e.why() != null) {
                continue;
            }
            items.stream().filter(i -> i.section() == PackSection.EXAMPLE && i.key().equals(e.key())).findFirst()
                    .ifPresent(examples::add);
        }
        if (examples.isEmpty()) {
            return failed(form.version(), "The form shows no example requests to measure it with.");
        }
        // The reader loads the whole form once (not counted), so each read after it only adds what differs: the
        // examples come last in the instructions, and leaving one out changes little after it.
        Attempt warm = read(form, examples.get(0).body().path("words").asText(""), forms, kinds,
                namedMost, form.budget().timeout().multipliedBy(LOAD_TIMES));
        if (warm.failure() != null) {
            return failed(form.version(), warm.failure());
        }
        int exact = 0;
        long slowest = 0;
        int most = 0;
        List<Miss> misses = new ArrayList<>();
        List<Changed> changed = new ArrayList<>();
        // Leaving out the last example first keeps the most of what the reader loaded.
        for (int n = examples.size() - 1, done = 0; n >= 0; n--, done++) {
            PackStore.FormItem e = examples.get(n);
            String words = e.body().path("words").asText("");
            List<PackStore.FormItem> without = new ArrayList<>(items);
            without.remove(e);
            CaptureForm heldOut = capture.formFor(new PackStore.DoorForms(forms.parts(), forms.pack(),
                    forms.actions(), forms.digest(), forms.cues(), without));
            String expected = expected(e, form, forms, kinds, namedMost, changed);
            Attempt s = read(heldOut, words, forms, kinds, namedMost, form.budget().timeout());
            if (s.failure() != null) {
                return failed(form.version(), s.failure());
            }
            IntentCaptureService.Sample got = s.sample();
            slowest = Math.max(slowest, got.ms());
            most = Math.max(most, got.tokens());
            String gotText = got.spec() != null ? summary(got.spec()) : "not kept (" + ReaderCauses.reason(
                    got.outcome()).label() + ")";
            if (gotText.equals(expected)) {
                exact++;
            } else {
                misses.add(new Miss(e.key(), words, expected, gotText));
            }
            put(new Result(Status.MEASURING, form.version(), done + 1, examples.size(), exact, List.copyOf(misses),
                    List.copyOf(changed), slowest, most, null, null, null));
        }
        log.info("A request form's quality was measured: {} of {} examples read right (slowest {} ms)", exact,
                examples.size(), slowest);
        return new Result(Status.MEASURED, form.version(), examples.size(), examples.size(), exact, misses, changed,
                slowest, most, Instant.now(), capture.modelId(), null);
    }

    /** One read and, when it couldn't be made at all, why. */
    private record Attempt(IntentCaptureService.Sample sample, String failure) {
    }

    /**
     * Reads an example with a form behind people's requests: waits for the reader to be quiet and tries again each time
     * a person's request takes it first, for at most {@link #MOST_WAIT} in all.
     */
    private Attempt read(CaptureForm form, String words, PackStore.DoorForms forms, DoorKinds kinds,
                                     int namedMost, Duration wait) {
        long until = System.nanoTime() + MOST_WAIT.toNanos();
        while (System.nanoTime() < until) {
            LocalModelSlot s = slot;
            if (s != null && !s.quiet(QUIET.toNanos())) {
                pause();
                continue;
            }
            IntentCaptureService.Sample r = capture.sample(form, words, forms, kinds, namedMost, wait);
            if (IntentCaptureService.YIELDED.equals(r.outcome())) {
                pause();
                continue;
            }
            if (ReaderCauses.FILE_MISMATCH_CAUSE.equals(r.outcome())
                    || ReaderCauses.FILE_UNCHECKED_CAUSE.equals(r.outcome())) {
                return new Attempt(null, "The reader's model file isn't the approved one, or couldn't be "
                        + "checked.");
            }
            if ("model-down".equals(r.outcome()) || "not-configured".equals(r.outcome())) {
                return new Attempt(null, "The request reader isn't answering.");
            }
            return new Attempt(r, null);
        }
        return new Attempt(null, "People's requests kept the reader busy; try again later.");
    }

    private static void pause() {
        try {
            Thread.sleep(250);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("interrupted", e);
        }
    }

    /**
     * What the gateway keeps from an example's own reading, given as the reader's answer; an example whose reading the
     * checks change is noted.
     */
    private String expected(PackStore.FormItem e, CaptureForm form, PackStore.DoorForms forms, DoorKinds kinds,
                            int namedMost, List<Changed> changed) {
        String words = e.body().path("words").asText("");
        CaptureOutput reading = reading(e.body().path("reading"));
        CaptureValidator.Validated v = capture.check(words, reading, form, forms, kinds, namedMost);
        String kept = v.spec() != null ? summary(v.spec())
                : "not kept (" + ReaderCauses.reason(v.fallbackCause()).label() + ")";
        if (v.spec() == null || v.drops().stream().anyMatch(FormQuality::changesReading)) {
            changed.add(new Changed(e.key(), words, kept));
        }
        return kept;
    }

    /**
     * Whether a note of the checks takes something out of a reading. Notes about the words themselves (how an action
     * is asked, what the person ruled out, the amounts they name) are the same whatever the reading, so they don't.
     */
    static boolean changesReading(String note) {
        return WORD_NOTES.stream().noneMatch(note::startsWith);
    }

    /** An example's reading as the reader's answer would give it. */
    static CaptureOutput reading(JsonNode r) {
        String mode = switch (r.path("mode").asText("")) {
            case "change" -> CaptureOutput.CHANGE;
            case "unclear" -> CaptureOutput.UNCLEAR;
            default -> CaptureOutput.READ;
        };
        List<CaptureOutput.Target> targets = new ArrayList<>();
        CaptureOutput.Pick way = null;
        CaptureOutput.Quote count = null;
        CaptureOutput.Quote to = null;
        for (JsonNode v : r.path("values")) {
            String quote = v.path("quote").asText("");
            switch (v.path("role").asText("")) {
                case "target" -> targets.add(new CaptureOutput.Target(v.hasNonNull("value")
                        ? v.path("value").asText() : quote, quote));
                case "direction" -> way = new CaptureOutput.Pick(v.path("value").asText(""), quote);
                case "quantity" -> count = new CaptureOutput.Quote(quote);
                case "recipient" -> to = new CaptureOutput.Quote(quote);
                default -> {
                }
            }
        }
        return new CaptureOutput(mode, targets, r.path("unnamed").asBoolean(false), way, count,
                r.path("send").asBoolean(false), to);
    }

    /**
     * A request as the comparison reads it, in plain words: whether it only reads or asks for a change, the values it
     * names, whether it may reach values it doesn't name, whether it asks for a send, which way a change goes, how
     * many, and who it goes to. Two readings that give the same request give the same text.
     */
    public static String summary(TaskSpec s) {
        if (s == null) {
            return "not kept";
        }
        TreeSet<String> values = new TreeSet<>();
        for (TaskTarget t : s.targets()) {
            values.add(t.value());
        }
        StringBuilder b = new StringBuilder(s.mode() == com.ws.wsAgenticSecurityGateway.intent.model.TaskMode.WRITE
                ? "change" : "read");
        b.append(values.isEmpty() ? ", names nothing" : ", names " + String.join(" ", values));
        if (s.mayOffer()) {
            b.append(", may reach others");
        }
        if (s.sendAsked()) {
            b.append(", sends");
        }
        if (s.direction() != null) {
            b.append(", goes ").append(s.direction().value());
        }
        if (s.quantity() != null) {
            b.append(", how many ").append(s.quantity().value());
        }
        if (s.quantityMost() != null) {
            b.append(", how many up to ").append(s.quantityMost().value());
        }
        if (s.recipient() != null) {
            b.append(", to ").append(s.recipient().value());
        }
        return b.toString();
    }
}
