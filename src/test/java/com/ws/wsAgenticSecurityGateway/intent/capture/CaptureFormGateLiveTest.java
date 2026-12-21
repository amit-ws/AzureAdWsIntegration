package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackFiles;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Build order step 77's live gate, against the REAL local reader: the form generated from the finance config pack reads
 * the labelled finance requests ({@code intent/capture/finance-labelled.jsonl}) as the legacy form does. Off unless
 * {@code WS_CAPTURE_LIVE=true}; it needs the reader running (default {@code http://127.0.0.1:9931}, or
 * {@code WS_CAPTURE_URL}).
 *
 * <p>Every request is read with each form through the gateway's checks: all with the legacy form, then all with the
 * generated one, so the reader keeps each form's instructions loaded as it would serving one door. The gate: at least
 * 90% of the requests give the same request with both forms, the finance demo's requests read as labelled with the
 * generated form, and "Is AMD catching up with its biggest competitor?" still names AMD. A request the generated form
 * reads as labelled and the legacy form doesn't counts as the same: the gate stops the new form changing what today's
 * form gets right, it doesn't ask it to repeat today's mistakes. The strict agreement is printed beside it, with each
 * form's agreement with the labels, every request that differs (marked when the generated form fixes or breaks it) and
 * the read times.
 *
 * <p>Run: {@code WS_CAPTURE_LIVE=true ./mvnw -o test -Dtest=CaptureFormGateLiveTest}
 */
@EnabledIfEnvironmentVariable(named = "WS_CAPTURE_LIVE", matches = "true")
class CaptureFormGateLiveTest {

    /** The share of requests both forms must read the same, a fix of the legacy form's reading counting as the same. */
    static final double GATE = 0.90;
    static final String AMD = "Is AMD catching up with its biggest competitor?";
    private static final ObjectMapper JSON = new ObjectMapper();

    /** One labelled request: what it should read as. A null field isn't checked. */
    record Labelled(String words, String mode, Set<String> targets, Boolean open, boolean send, String direction,
                    String quantity, String recipient, boolean demo) {
    }

    /** One request read with one form. */
    record Read(String outcome, TaskSpec spec, long ms, String summary) {
    }

    static List<Labelled> labelled() throws IOException {
        List<Labelled> out = new ArrayList<>();
        try (InputStream in = CaptureFormGateLiveTest.class.getClassLoader()
                .getResourceAsStream("intent/capture/finance-labelled.jsonl")) {
            assertThat(in).as("the labelled set").isNotNull();
            BufferedReader r = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
            for (String line = r.readLine(); line != null; line = r.readLine()) {
                if (line.isBlank()) {
                    continue;
                }
                JsonNode n = JSON.readTree(line);
                Set<String> targets = new TreeSet<>();
                n.path("targets").forEach(t -> targets.add(t.asText()));
                out.add(new Labelled(n.path("words").asText(), n.path("mode").asText(), targets,
                        n.path("open").isNull() ? null : n.path("open").asBoolean(), n.path("send").asBoolean(),
                        text(n, "direction"), text(n, "quantity"), text(n, "recipient"), n.path("demo").asBoolean()));
            }
        }
        return out;
    }

    private static String text(JsonNode n, String field) {
        return n.path(field).isNull() || n.path(field).isMissingNode() ? null : n.path(field).asText();
    }

    /** How a read differs from its labels; null when it reads as labelled. */
    static String wrong(Labelled l, Read read) {
        if (l.mode().equals("unclear")) {
            return "MODEL".equals(read.outcome()) ? "read as " + read.summary() + ", expected the safe defaults" : null;
        }
        if (!"MODEL".equals(read.outcome())) {
            return "fell back (" + read.outcome() + ")";
        }
        TaskSpec s = read.spec();
        TaskMode mode = l.mode().equals("change") ? TaskMode.WRITE : TaskMode.READ;
        Set<String> got = new TreeSet<>();
        s.targets().stream().map(TaskTarget::value).forEach(got::add);
        if (s.mode() != mode) {
            return "mode " + s.mode() + ", expected " + mode;
        }
        if (!got.equals(l.targets())) {
            return "values " + got + ", expected " + l.targets();
        }
        if (l.open() != null && s.mayOffer() != l.open()) {
            return "may reach others " + s.mayOffer() + ", expected " + l.open();
        }
        if (s.sendAsked() != l.send()) {
            return "sends " + s.sendAsked() + ", expected " + l.send();
        }
        if (l.direction() != null && (s.direction() == null || !l.direction().equals(s.direction().value()))) {
            return "goes " + (s.direction() == null ? null : s.direction().value()) + ", expected " + l.direction();
        }
        if (l.quantity() != null && (s.quantity() == null || !l.quantity().equals(s.quantity().value()))) {
            return "how many " + (s.quantity() == null ? null : s.quantity().value()) + ", expected " + l.quantity();
        }
        if (l.recipient() != null && (s.recipient() == null || !l.recipient().equals(s.recipient().value()))) {
            return "to " + (s.recipient() == null ? null : s.recipient().value()) + ", expected " + l.recipient();
        }
        return null;
    }

    private static Map<String, Read> readAll(IntentCaptureService svc, PackStore.DoorForms forms, DoorKinds kinds,
                                             List<Labelled> cases) {
        // The first read loads the form's instructions into the reader; it isn't counted.
        IntentCaptureService.CaptureResult first = svc.capture("warm up: what is the latest price of one share?",
                forms, kinds);
        System.out.printf("%nCOLD first read with %s: %s in %d ms%n", svc.formFor(forms).source(), first.outcome(),
                first.latencyMs());
        assertThat(first.outcome()).as("is the reader running?").isEqualTo("MODEL");
        Map<String, Read> out = new LinkedHashMap<>();
        for (Labelled l : cases) {
            IntentCaptureService.CaptureResult r = svc.capture(l.words(), forms, kinds);
            String summary = "MODEL".equals(r.outcome()) ? FormQuality.summary(r.spec())
                    : "not kept (" + r.outcome() + ")";
            out.put(l.words(), new Read(r.outcome(), r.spec(), r.latencyMs(), summary));
        }
        return out;
    }

    private static String times(Map<String, Read> reads, Duration budget) {
        List<Long> ms = new ArrayList<>();
        reads.values().forEach(r -> ms.add(r.ms()));
        Collections.sort(ms);
        long over = ms.stream().filter(t -> t > budget.toMillis()).count();
        return String.format("p50 %d ms, p95 %d ms, max %d ms, %d over the budget of %d ms", ms.get(ms.size() / 2),
                ms.get((int) Math.ceil(ms.size() * 0.95) - 1), ms.get(ms.size() - 1), over, budget.toMillis());
    }

    @Test
    @DisplayName("real reader: the generated finance form reads the labelled requests as the legacy form does")
    void generatedFormPassesTheGate() throws IOException {
        IntentProperties p = new IntentProperties();
        String url = System.getenv("WS_CAPTURE_URL");
        if (url != null && !url.isBlank()) {
            p.getCapture().setUrl(url);
        }
        // Generous on purpose: the gate compares how the forms read, and the times are printed against the budget.
        p.getCapture().setTimeout(Duration.ofSeconds(30));
        p.getCapture().setWarmUp(false);
        IntentCaptureService svc = new IntentCaptureService(p);
        DoorKinds kinds = TestKinds.finance();
        List<PackStore.ActionCue> cues = TestCues.finance().stream()
                .map(w -> new PackStore.ActionCue(w.phrase(), w.effect(), w.direction(), w.action())).toList();
        Set<String> parts = Set.of("read", "change", "send");
        Map<String, String> actions = Map.of("read", "look-up", "change", "order", "send", "send");
        PackStore.DoorForms legacy = new PackStore.DoorForms(parts, "finance", actions, null, cues);
        PackStore.DoorForms generated = new PackStore.DoorForms(parts, "finance", actions, null, cues,
                PackStore.formItemsOf(new PackFiles().find("finance").orElseThrow()));
        CaptureForm form = svc.formFor(generated);
        assertThat(form.source()).isEqualTo(CaptureForm.Source.GENERATED);
        assertThat(form.usable()).isTrue();
        assertThat(svc.formFor(legacy).source()).isEqualTo(CaptureForm.Source.LEGACY);
        // The time a person's read gets at the finance door, as the pack sets it.
        Duration budget = new CaptureFormGenerator(Duration.ofSeconds(4), 256, p.getCapture().getMaxTargets())
                .form(generated.items()).budget().timeout();

        List<Labelled> cases = labelled();
        Map<String, Read> before = readAll(svc, legacy, kinds, cases);
        Map<String, Read> after = readAll(svc, generated, kinds, cases);

        int same = 0;
        int fixes = 0;
        int breaks = 0;
        int legacyRight = 0;
        int generatedRight = 0;
        List<String> differ = new ArrayList<>();
        List<String> demoWrong = new ArrayList<>();
        System.out.printf("%n%-5s %-6s %-6s  %s%n", "same", "ms", "ms", "words");
        for (Labelled l : cases) {
            Read a = before.get(l.words());
            Read b = after.get(l.words());
            boolean agree = a.summary().equals(b.summary());
            same += agree ? 1 : 0;
            String wa = wrong(l, a);
            String wb = wrong(l, b);
            legacyRight += wa == null ? 1 : 0;
            generatedRight += wb == null ? 1 : 0;
            System.out.printf("%-5s %-6d %-6d  %s%n", agree ? "yes" : "NO", a.ms(), b.ms(), l.words());
            if (!agree) {
                boolean fixed = wa != null && wb == null;
                boolean broken = wa == null && wb != null;
                fixes += fixed ? 1 : 0;
                breaks += broken ? 1 : 0;
                differ.add((fixed ? "(fixed) " : broken ? "(BROKEN) " : "") + "\"" + l.words() + "\"\n      legacy:    "
                        + a.summary() + (wa == null ? "" : "  [" + wa + "]") + "\n      generated: " + b.summary()
                        + (wb == null ? "" : "  [" + wb + "]"));
            }
            if (l.demo() && wb != null) {
                demoWrong.add("\"" + l.words() + "\": " + wb);
            }
        }
        double strict = (double) same / cases.size();
        double agreement = (double) (same + fixes) / cases.size();
        System.out.printf("%nThe forms agree on %d of %d requests (%.1f%%), and on %d (%.1f%%) counting the %d the "
                        + "generated form fixes; the gate is %.0f%%. It breaks %d.%n", same, cases.size(), strict * 100,
                same + fixes, agreement * 100, fixes, GATE * 100, breaks);
        System.out.printf("Read as labelled: legacy %d of %d, generated %d of %d%n", legacyRight, cases.size(),
                generatedRight, cases.size());
        System.out.printf("Legacy form times:    %s%n", times(before, budget));
        System.out.printf("Generated form times: %s%n", times(after, budget));
        differ.forEach(d -> System.out.println("DIFFERS " + d));
        demoWrong.forEach(d -> System.out.println("DEMO " + d));

        Read amd = after.get(AMD);
        assertThat(amd).as("the AMD request is in the labelled set").isNotNull();
        assertThat(amd.spec().targets()).as(AMD).extracting(TaskTarget::value).contains("AMD");
        assertThat(demoWrong).as("the finance demo's requests read with the generated form").isEmpty();
        assertThat(agreement).as("requests both forms read the same, or the generated form reads as labelled")
                .isGreaterThanOrEqualTo(GATE);
    }
}
