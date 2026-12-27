package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackFiles;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackSection;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyInt;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.spy;

/**
 * Build order step 77: a door's request form is measured on the reader with its pack's examples, each read by the
 * form without it, through the gateway's own checks, behind people's requests. Here the reader is stood in for, so
 * each way a read can go is shown: right, wrong, not kept, given way to a person, and a reader that can't be used.
 */
class FormQualityTest {

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final DoorKinds KINDS = TestKinds.finance();
    private static final List<PackStore.FormItem> ITEMS = CaptureFormGeneratorTest.finance();
    private static final PackStore.DoorForms FORMS = new PackStore.DoorForms(Set.of("read", "change", "send"),
            "finance", Map.of("read", "look-up", "change", "order", "send", "send"), null, TestCues.finance().stream()
            .map(w -> new PackStore.ActionCue(w.phrase(), w.effect(), w.direction(), w.action())).toList(), ITEMS);

    /** One read the stand-in reader was asked for. */
    private record Asked(CaptureForm form, String words, Duration time) {
    }

    private final List<Asked> asked = Collections.synchronizedList(new ArrayList<>());

    private IntentCaptureService capture(Function<Asked, IntentCaptureService.Sample> reader) {
        IntentProperties p = new IntentProperties();
        p.getCapture().setUrl("http://127.0.0.1:1");
        p.getCapture().setWarmUp(false);
        IntentCaptureService svc = spy(new IntentCaptureService(p));
        doAnswer(inv -> {
            Asked a = new Asked(inv.getArgument(0), inv.getArgument(1), inv.getArgument(5));
            asked.add(a);
            return reader.apply(a);
        }).when(svc).sample(any(), anyString(), any(), any(), anyInt(), any());
        return svc;
    }

    /** A reader that reads every example exactly as the example says it reads. */
    private static Function<Asked, IntentCaptureService.Sample> perfect(IntentCaptureService[] svc) {
        return a -> new IntentCaptureService.Sample("MODEL", own(svc[0], a.words()), 120, 40);
    }

    /** What the gateway keeps from an example's own reading. */
    private static com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec own(IntentCaptureService svc, String words) {
        PackStore.FormItem e = ITEMS.stream().filter(i -> i.section() == PackSection.EXAMPLE
                && i.body().path("words").asText().equals(words)).findFirst().orElseThrow();
        return svc.check(words, FormQuality.reading(e.body().path("reading")), svc.formFor(FORMS), FORMS, KINDS, 10)
                .spec();
    }

    @Test
    @DisplayName("Every example reads right: the score is all of them, each read by the form without it")
    void allRight() {
        IntentCaptureService[] svc = new IntentCaptureService[1];
        svc[0] = capture(perfect(svc));
        CaptureForm form = svc[0].formFor(FORMS);
        FormQuality.Result r = new FormQuality(svc[0]).measure(form, FORMS, KINDS, 10);
        assertThat(r.status()).isEqualTo(FormQuality.Status.MEASURED);
        assertThat(r.changed()).as("the finance pack's examples read as written").isEmpty();
        assertThat(r.misses()).isEmpty();
        assertThat(r.exact()).isEqualTo(12);
        assertThat(r.of()).isEqualTo(12);
        assertThat(r.version()).isEqualTo(form.version());
        assertThat(r.model()).isEqualTo("qwen3.5-4b-q4km");
        assertThat(r.slowestMs()).isEqualTo(120);
        assertThat(r.mostTokens()).isEqualTo(40);
        assertThat(r.at()).isNotNull();
        // One read to load the form, then each example by the form without it, the last one first.
        assertThat(asked).hasSize(13);
        assertThat(asked.get(0).form()).isSameAs(form);
        assertThat(asked.get(0).time()).isEqualTo(Duration.ofSeconds(12));
        List<String> shown = form.examples().stream().map(CaptureForm.Example::words).toList();
        assertThat(asked.get(1).words()).isEqualTo(shown.get(shown.size() - 1));
        for (Asked a : asked.subList(1, asked.size())) {
            assertThat(a.time()).isEqualTo(Duration.ofSeconds(4));
            assertThat(a.form().prompt()).doesNotContain("Message: " + a.words() + "\n");
            assertThat(a.form().examples()).hasSize(11);
            assertThat(a.form().version()).isNotEqualTo(form.version());
        }
    }

    @Test
    @DisplayName("The support pack's examples read as written too (build order step 104): the checks keep each one")
    void supportReadsAsWritten() {
        String pack = "intent/packs/support/pack.json";
        List<PackStore.FormItem> items = PackStore.formItemsOf(new PackFiles().find("support").orElseThrow());
        DoorKinds kinds = TestKinds.of(pack);
        PackStore.DoorForms forms = new PackStore.DoorForms(Set.of("read", "change", "send"), "support",
                Map.of("read", "look-up", "change", "refund", "send", "reply"), null, TestCues.of(pack).stream()
                .map(w -> new PackStore.ActionCue(w.phrase(), w.effect(), w.direction(), w.action())).toList(), items);
        IntentCaptureService[] svc = new IntentCaptureService[1];
        svc[0] = capture(a -> {
            PackStore.FormItem e = items.stream().filter(i -> i.section() == PackSection.EXAMPLE
                    && i.body().path("words").asText().equals(a.words())).findFirst().orElseThrow();
            return new IntentCaptureService.Sample("MODEL", svc[0].check(a.words(), FormQuality.reading(
                    e.body().path("reading")), svc[0].formFor(forms), forms, kinds, 10).spec(), 120, 40);
        });
        FormQuality.Result r = new FormQuality(svc[0]).measure(svc[0].formFor(forms), forms, kinds, 10);
        assertThat(r.status()).isEqualTo(FormQuality.Status.MEASURED);
        assertThat(r.changed()).as("the support pack's examples read as written").isEmpty();
        assertThat(r.misses()).isEmpty();
        assertThat(r.exact()).isEqualTo(16);
        assertThat(r.of()).isEqualTo(16);
    }

    @Test
    @DisplayName("An example read wrong, or not kept, is a miss: what the gateway expected and what it got")
    void misses() {
        IntentCaptureService[] svc = new IntentCaptureService[1];
        svc[0] = capture(a -> switch (a.words()) {
            case "sell 3 shares of Intel" -> new IntentCaptureService.Sample("MODEL", svc[0].check(a.words(),
                    new CaptureOutput(CaptureOutput.CHANGE, List.of(new CaptureOutput.Target("INTC", "Intel")), false,
                            new CaptureOutput.Pick("BUY", "sell"), new CaptureOutput.Quote("3"), false, null),
                    a.form(), FORMS, KINDS, 10).spec(), 300, 60);
            case "how did the market do today?" -> new IntentCaptureService.Sample("invalid-output", null, 90, 0);
            default -> new IntentCaptureService.Sample("MODEL", own(svc[0], a.words()), 100, 30);
        });
        FormQuality.Result r = new FormQuality(svc[0]).measure(svc[0].formFor(FORMS), FORMS, KINDS, 10);
        assertThat(r.exact()).isEqualTo(10);
        assertThat(r.misses()).extracting(FormQuality.Miss::key).containsExactlyInAnyOrder("sell-shares",
                "market-as-a-whole");
        FormQuality.Miss sell = r.misses().stream().filter(m -> m.key().equals("sell-shares")).findFirst()
                .orElseThrow();
        assertThat(sell.expected()).isEqualTo("change, names INTC, goes SELL, how many 3");
        assertThat(sell.got()).isNotEqualTo(sell.expected());
        FormQuality.Miss market = r.misses().stream().filter(m -> m.key().equals("market-as-a-whole")).findFirst()
                .orElseThrow();
        assertThat(market.expected()).isEqualTo("read, names nothing, may reach others");
        assertThat(market.got()).startsWith("not kept (");
        assertThat(r.slowestMs()).isEqualTo(300);
    }

    @Test
    @DisplayName("An example whose own reading the checks change is listed with what they keep; notes about the words "
            + "alone don't count")
    void changedByChecks() {
        List<PackStore.FormItem> items = CaptureFormGeneratorTest.with(ITEMS, PackSection.EXAMPLE, "two-codes",
                b -> ((com.fasterxml.jackson.databind.node.ObjectNode) b.get("reading")).put("send", true));
        PackStore.DoorForms forms = new PackStore.DoorForms(FORMS.parts(), FORMS.pack(), FORMS.actions(), null,
                FORMS.cues(), items);
        IntentCaptureService[] svc = new IntentCaptureService[1];
        svc[0] = capture(a -> new IntentCaptureService.Sample("MODEL", own(svc[0], a.words()), 100, 30));
        FormQuality.Result r = new FormQuality(svc[0]).measure(svc[0].formFor(forms), forms, KINDS, 10);
        assertThat(r.changed()).singleElement().satisfies(c -> {
            assertThat(c.key()).isEqualTo("two-codes");
            assertThat(c.kept()).isEqualTo("read, names AAPL MSFT");
        });
        assertThat(r.exact()).isEqualTo(12);

        assertThat(FormQuality.changesReading("mood: some actions were only asked about or asked on a condition"))
                .isFalse();
        assertThat(FormQuality.changesReading("negation: a limit, not a no")).isFalse();
        assertThat(FormQuality.changesReading("amount: too large")).isFalse();
        assertThat(FormQuality.changesReading("send: no send word in the message")).isTrue();
        assertThat(FormQuality.changesReading("target: quote not in the words")).isTrue();
    }

    @Test
    @DisplayName("A read that gives way to a person's request is tried again; it isn't a result")
    void yields() {
        IntentCaptureService[] svc = new IntentCaptureService[1];
        int[] calls = {0};
        svc[0] = capture(a -> ++calls[0] % 3 == 2 ? new IntentCaptureService.Sample(IntentCaptureService.YIELDED, null,
                0, 0) : perfect(svc).apply(a));
        FormQuality.Result r = new FormQuality(svc[0]).measure(svc[0].formFor(FORMS), FORMS, KINDS, 10);
        assertThat(r.status()).isEqualTo(FormQuality.Status.MEASURED);
        assertThat(r.exact()).isEqualTo(12);
        assertThat(asked.size()).isGreaterThan(13);
    }

    @Test
    @DisplayName("A reader that can't be used stops the measurement, saying why")
    void failures() {
        for (Map.Entry<String, String> c : Map.of(
                ReaderCauses.FILE_MISMATCH_CAUSE, "The reader's model file isn't the approved one, or couldn't be "
                        + "checked.",
                ReaderCauses.FILE_UNCHECKED_CAUSE, "The reader's model file isn't the approved one, or couldn't be "
                        + "checked.",
                "model-down", "The request reader isn't answering.",
                "not-configured", "The request reader isn't answering.").entrySet()) {
            IntentCaptureService svc = capture(a -> new IntentCaptureService.Sample(c.getKey(), null, 0, 0));
            FormQuality.Result r = new FormQuality(svc).measure(svc.formFor(FORMS), FORMS, KINDS, 10);
            assertThat(r.status()).as(c.getKey()).isEqualTo(FormQuality.Status.FAILED);
            assertThat(r.why()).isEqualTo(c.getValue());
        }
        IntentCaptureService svc = capture(a -> new IntentCaptureService.Sample("MODEL", null, 0, 0));
        List<PackStore.FormItem> none = ITEMS.stream().filter(i -> i.section() != PackSection.EXAMPLE).toList();
        PackStore.DoorForms bare = new PackStore.DoorForms(FORMS.parts(), FORMS.pack(), FORMS.actions(), null,
                FORMS.cues(), none);
        assertThat(new FormQuality(svc).measure(svc.formFor(bare), bare, KINDS, 10).why())
                .isEqualTo("The form shows no example requests to measure it with.");
    }

    @Test
    @DisplayName("One measurement at a time, in the background; its result is kept by form version")
    void background() throws Exception {
        CountDownLatch hold = new CountDownLatch(1);
        IntentCaptureService[] svc = new IntentCaptureService[1];
        svc[0] = capture(a -> {
            try {
                hold.await(10, TimeUnit.SECONDS);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            return perfect(svc).apply(a);
        });
        FormQuality q = new FormQuality(svc[0]);
        String version = svc[0].formFor(FORMS).version();
        assertThat(q.result(version).status()).isEqualTo(FormQuality.Status.NOT_MEASURED);
        assertThat(q.start(FORMS, KINDS, 10)).isTrue();
        assertThat(q.running()).isTrue();
        assertThat(q.result(version).status()).isEqualTo(FormQuality.Status.MEASURING);
        assertThat(q.result(version).of()).isEqualTo(12);
        assertThat(q.start(FORMS, KINDS, 10)).as("one at a time").isFalse();
        hold.countDown();
        long until = System.nanoTime() + TimeUnit.SECONDS.toNanos(20);
        while (q.running() && System.nanoTime() < until) {
            Thread.sleep(20);
        }
        assertThat(q.result(version).status()).isEqualTo(FormQuality.Status.MEASURED);
        assertThat(q.result(version).exact()).isEqualTo(12);
        assertThat(q.result("form-v2/other").status()).isEqualTo(FormQuality.Status.NOT_MEASURED);

        PackStore.DoorForms bare = new PackStore.DoorForms(FORMS.parts(), FORMS.pack(), FORMS.actions(), null,
                FORMS.cues(), ITEMS.stream().filter(i -> i.section() != PackSection.EXAMPLE).toList());
        assertThat(q.start(bare, KINDS, 10)).as("no examples").isFalse();
        assertThat(q.start(new PackStore.DoorForms(FORMS.parts(), FORMS.pack()), KINDS, 10))
                .as("the legacy form isn't measured").isFalse();
    }

    @Test
    @DisplayName("An example's reading is read as the reader's answer would give it")
    void reading() throws Exception {
        CaptureOutput o = FormQuality.reading(JSON.readTree("{\"mode\":\"change\",\"values\":[{\"role\":\"target\","
                + "\"quote\":\"Intel\",\"value\":\"INTC\"},{\"role\":\"direction\",\"quote\":\"sell\",\"value\":"
                + "\"SELL\"},{\"role\":\"quantity\",\"quote\":\"3\"},{\"role\":\"audience\",\"quote\":\"x\"}]}"));
        assertThat(o).isEqualTo(new CaptureOutput(CaptureOutput.CHANGE, List.of(new CaptureOutput.Target("INTC",
                "Intel")), false, new CaptureOutput.Pick("SELL", "sell"), new CaptureOutput.Quote("3"), false, null));
        CaptureOutput t = FormQuality.reading(JSON.readTree("{\"mode\":\"read\",\"values\":[{\"role\":\"target\","
                + "\"quote\":\"T-1001\"},{\"role\":\"recipient\",\"quote\":\"me\"}],\"unnamed\":true,\"send\":true}"));
        assertThat(t).isEqualTo(new CaptureOutput(CaptureOutput.READ, List.of(new CaptureOutput.Target("T-1001",
                "T-1001")), true, null, null, true, new CaptureOutput.Quote("me")));
        assertThat(FormQuality.reading(JSON.readTree("{\"mode\":\"unclear\"}")).mode())
                .isEqualTo(CaptureOutput.UNCLEAR);
        assertThat(FormQuality.summary(null)).isEqualTo("not kept");
    }

    @Test
    @DisplayName("A limit on how many reads apart from an exact number, so one read as the other is a miss")
    void limitReadsApart() {
        assertThat(FormQuality.summary(com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.order("INTC", "SELL",
                "3").build())).isEqualTo("change, names INTC, goes SELL, how many 3");
        assertThat(FormQuality.summary(com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.order("INTC", "SELL",
                null).upTo("3").build())).isEqualTo("change, names INTC, goes SELL, how many up to 3");
    }
}
