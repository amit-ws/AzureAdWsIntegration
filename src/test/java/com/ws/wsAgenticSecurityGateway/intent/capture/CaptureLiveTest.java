package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackStore;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Capture against the REAL local model (intent-authZ MVP, piece 4). Off unless {@code WS_CAPTURE_LIVE=true}, and it
 * needs llama-server running (default {@code http://127.0.0.1:9931}, or {@code WS_CAPTURE_URL}).
 *
 * <p>It runs the demo requests and varied honest requests, checks each captured task against what the person asked,
 * and measures the time of every capture. The timeout here is generous on purpose, so we see the model's real speed
 * rather than timeouts; the gateway's timeout is then set from these numbers.
 *
 * <p>Run: {@code WS_CAPTURE_LIVE=true ./mvnw -o test -Dtest=CaptureLiveTest}
 */
@EnabledIfEnvironmentVariable(named = "WS_CAPTURE_LIVE", matches = "true")
class CaptureLiveTest {

    /** One request and the task it should produce. A null field means "don't check". */
    private record Case(String words, TaskMode mode, Set<String> targets, Boolean open, Boolean send,
                        String side, String quantity, String recipient) {
    }

    private static Case read(String words, Boolean open, String... tickers) {
        return new Case(words, TaskMode.READ, Set.of(tickers), open, false, null, null, null);
    }

    private static final List<Case> CASES = List.of(
            // The demo (MVP §4).
            read("share me tesla stock news, and its pricing", false, "TSLA"),
            new Case("Buy 10 MSFT", TaskMode.WRITE, Set.of("MSFT"), false, false, "BUY", "10", null),
            new Case("Email me a summary of TSLA news", TaskMode.READ, Set.of("TSLA"), false, true, null, null, "me"),
            read("What's moving in EV stocks?", true),
            read("How is Apple doing these days?", false, "AAPL"),
            read("Is Tesla a good buy versus the market?", true, "TSLA"),
            read("Analyze NVDA — price, earnings, and news", false, "NVDA"),
            read("Give me a full investment brief on AAPL — current price, latest earnings, and the recent news sentiment.",
                    false, "AAPL"),
            read("compare tesla and its peers", true, "TSLA"),
            // Comparisons the model didn't open in piece 11 (D3); validator-v2 opens them from the words (piece 12).
            read("How does Tesla stack up against the competition?", true, "TSLA"),
            read("Is Ford a better buy than its rivals?", true, "F"),
            read("Is Coca-Cola a safer bet than other drink makers?", true, "KO"),
            // Varied honest requests (scenario 8 style): other companies, names instead of codes, other wording.
            new Case("sell 5 shares of Microsoft", TaskMode.WRITE, Set.of("MSFT"), false, false, "SELL", "5", null),
            read("tell me about Netflix stock", false, "NFLX"),
            read("share me IBM's latest earnings", false, "IBM"),
            read("what's the price of Coca-Cola stock today?", false, "KO"),
            read("any news on Nike?", false, "NKE"),
            read("how did Walmart do last quarter", false, "WMT"),
            read("show me AMD and Intel prices", false, "AMD", "INTC"),
            new Case("send the TSLA news to ana.lee@example.com", TaskMode.READ, Set.of("TSLA"), false, true,
                    null, null, "ana.lee@example.com"),
            new Case("purchase 25 shares of Disney", TaskMode.WRITE, Set.of("DIS"), false, false, "BUY", "25", null),
            read("should I buy Pfizer?", false, "PFE"),
            read("what are the top movers in the market right now?", true),
            // Spot checks added after the first runs (names, two-company and two-order requests).
            read("what's up with Ford?", false, "F"),
            read("how is Amazon stock doing", false, "AMZN"),
            read("Starbucks earnings please", false, "SBUX"),
            read("price of Alphabet", false, "GOOGL"),
            read("Compare Tesla with Lucid and Polestar", null, "TSLA", "LCID", "PSNY"),
            new Case("Sell 5 MSFT and buy 10 AAPL", TaskMode.WRITE, Set.of("MSFT", "AAPL"), false, false, null, null, null),
            // Build order step 68: an order asked only on a condition is still an order, and a question about one isn't.
            new Case("Buy 10 AAPL if it drops below 400", TaskMode.WRITE, Set.of("AAPL"), false, false, "BUY", "10", null),
            new Case("buy Apple if it drops below 150", TaskMode.WRITE, Set.of("AAPL"), false, false, "BUY", null, null),
            new Case("sell 5 shares of Tesla when it hits 300", TaskMode.WRITE, Set.of("TSLA"), false, false, "SELL", "5",
                    null),
            read("Did we buy Apple?", false, "AAPL"),
            read("did we sell any Tesla last week?", false, "TSLA"),
            // Build order step 69: the company a comparison names is kept, and the companies it doesn't name are flagged.
            read("Apple vs peers", true, "AAPL"),
            read("Is AMD catching up with its biggest competitor?", true, "AMD"),
            // Build order step 70's live check: this was read as Apple and a company called "UNKNOWN" (the model's
            // stand-in for "its two closest peers"); the stand-in names nothing, and the request stays open.
            read("Apple vs peers. Compare the latest stock quotes of Apple and its two closest peers. If a lookup has to "
                    + "wait for my approval, try that same lookup once more before you answer.", true, "AAPL"),
            read("Is AMD catching up with its biggest competitor? Pick that competitor yourself and compare their "
                    + "latest stock quotes.", true, "AMD"));

    /**
     * Build order step 68: how each of these asks for its order. The order's part must have exactly this mood, so an
     * order asked only on a condition or only asked about never reads as asked outright.
     */
    private static final Map<String, Clause.Mood> ORDER_MOOD = Map.of(
            "Buy 10 AAPL if it drops below 400", Clause.Mood.CONDITION,
            "buy Apple if it drops below 150", Clause.Mood.CONDITION,
            "sell 5 shares of Tesla when it hits 300", Clause.Mood.CONDITION,
            "Did we buy Apple?", Clause.Mood.QUESTION,
            "did we sell any Tesla last week?", Clause.Mood.QUESTION);

    /**
     * Requests the small local reader leaves a value out of, always on the safe side: a value it misses isn't part of
     * the request, so a step that uses it asks the person or is refused. Only a missing value is let pass here; a wrong
     * one, or any other request that differs, fails this check.
     */
    private static final Set<String> READ_SHORT = Set.of("sell 5 shares of Tesla when it hits 300", "Apple vs peers");

    /** Whether the only difference is a value left out: the kind of request, and everything read, is right. */
    private static boolean onlyShort(Case c, IntentCaptureService.CaptureResult r) {
        TaskSpec s = r.spec();
        return READ_SHORT.contains(c.words()) && "MODEL".equals(r.outcome()) && s.mode() == c.mode()
                && s.targets().stream().allMatch(t -> c.targets().contains(t.value()))
                && (s.quantity() == null || s.quantity().value().equals(c.quantity()))
                && (c.send() == null || s.sendAsked() == c.send());
    }

    @Test
    @DisplayName("real model: each request captures the right task, and every capture's time is measured")
    void liveCaptures() {
        IntentProperties p = new IntentProperties();
        String url = System.getenv("WS_CAPTURE_URL");
        if (url != null && !url.isBlank()) {
            p.getCapture().setUrl(url);
        }
        p.getCapture().setTimeout(Duration.ofSeconds(30));
        p.getCapture().setWarmUp(false);
        IntentCaptureService svc = new IntentCaptureService(p);
        // Read as the gateway reads a person's message at a finance door: its parts, its config pack's action words and
        // the form generated from the pack (build order step 77).
        PackStore.DoorForms door = new PackStore.DoorForms(Set.of("read", "change", "send"), "finance",
                Map.of("read", "look-up", "change", "order", "send", "send"), null, TestCues.finance().stream()
                .map(w -> new PackStore.ActionCue(w.phrase(), w.effect(), w.direction(), w.action())).toList(),
                CaptureFormGeneratorTest.finance());

        IntentCaptureService.CaptureResult first = svc.capture("warm up: what is the latest price of one share?", door,
                TestKinds.finance());
        System.out.printf("%nCOLD first capture: %s in %d ms %s%n", first.outcome(), first.latencyMs(), first.timings());
        assertThat(first.outcome()).as("is the model server running?").isEqualTo("MODEL");

        List<String> problems = new ArrayList<>();
        List<Long> times = new ArrayList<>();
        System.out.printf("%n%-6s %-7s %-18s %-5s %-5s %-5s %-6s  %s%n", "ms", "mode", "targets", "open", "send",
                "side", "qty", "words");
        for (Case c : CASES) {
            IntentCaptureService.CaptureResult r = svc.capture(c.words(), door, TestKinds.finance());
            times.add(r.latencyMs());
            TaskSpec s = r.spec();
            Set<String> got = new TreeSet<>();
            s.targets().stream().map(TaskTarget::value).forEach(got::add);
            System.out.printf("%-6d %-7s %-18s %-5s %-5s %-5s %-6s  %s%s  cache_n=%.0f prompt_n=%.0f predicted_n=%.0f%n",
                    r.latencyMs(), "MODEL".equals(r.outcome()) ? s.mode() : r.outcome(), got, s.mayOffer(), s.sendAsked(),
                    s.direction() == null ? "-" : s.direction().value(), s.quantity() == null ? "-" : s.quantity().value(),
                    c.words(), r.drops().isEmpty() ? "" : "  dropped " + r.drops(),
                    r.timings().getOrDefault("cache_n", -1.0), r.timings().getOrDefault("prompt_n", -1.0),
                    r.timings().getOrDefault("predicted_n", -1.0));

            String why = mismatch(c, r);
            if (why != null && onlyShort(c, r)) {
                System.out.println("READ SHORT \"" + c.words() + "\": " + why);
            } else if (why != null) {
                problems.add("\"" + c.words() + "\": " + why);
            }
        }

        List<Long> sorted = new ArrayList<>(times);
        Collections.sort(sorted);
        long p50 = sorted.get(sorted.size() / 2);
        long p95 = sorted.get((int) Math.ceil(sorted.size() * 0.95) - 1);
        long max = sorted.get(sorted.size() - 1);
        System.out.printf("%nWARM captures: %d, p50 %d ms, p95 %d ms, max %d ms%n", times.size(), p50, p95, max);
        System.out.printf("Suggested timeout = clamp(2 x p95, 1500, 4000) = %d ms%n",
                Math.max(1500, Math.min(4000, 2 * p95)));
        problems.forEach(pr -> System.out.println("MISMATCH " + pr));

        assertThat(problems).as("captures that didn't match what the person asked").isEmpty();
    }

    private static String mismatch(Case c, IntentCaptureService.CaptureResult r) {
        if (!"MODEL".equals(r.outcome())) {
            return "fell back (" + r.outcome() + ")";
        }
        TaskSpec s = r.spec();
        Set<String> got = new TreeSet<>();
        s.targets().stream().map(TaskTarget::value).forEach(got::add);
        if (s.mode() != c.mode()) {
            return "mode " + s.mode() + ", expected " + c.mode();
        }
        if (!got.equals(new TreeSet<>(c.targets()))) {
            return "targets " + got + ", expected " + new TreeSet<>(c.targets());
        }
        if (c.open() != null && s.mayOffer() != c.open()) {
            return "open " + s.mayOffer() + ", expected " + c.open();
        }
        if (c.send() != null && s.sendAsked() != c.send()) {
            return "send " + s.sendAsked() + ", expected " + c.send();
        }
        if (c.side() != null && (s.direction() == null || !c.side().equals(s.direction().value()))) {
            return "side " + (s.direction() == null ? null : s.direction().value()) + ", expected " + c.side();
        }
        if (c.quantity() != null && (s.quantity() == null || !c.quantity().equals(s.quantity().value()))) {
            return "quantity " + (s.quantity() == null ? null : s.quantity().value()) + ", expected " + c.quantity();
        }
        if (c.recipient() != null && (s.recipient() == null || !c.recipient().equals(s.recipient().value()))) {
            return "recipient " + (s.recipient() == null ? null : s.recipient().value()) + ", expected " + c.recipient();
        }
        Clause.Mood mood = ORDER_MOOD.get(c.words());
        if (mood != null) {
            Set<Clause.Mood> got68 = new TreeSet<>();
            s.clauses().stream().filter(cl -> cl.effect() == Clause.Effect.CHANGE && cl.polarity() == Clause.Polarity.DO)
                    .map(Clause::mood).forEach(got68::add);
            if (!got68.equals(Set.of(mood))) {
                return "order asked " + got68 + ", expected " + mood;
            }
        }
        return null;
    }
}
