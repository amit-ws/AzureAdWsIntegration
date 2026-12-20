package com.ws.wsAgenticSecurityGateway.intent.capture;

import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;

import java.time.Duration;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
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
            new Case("Sell 5 MSFT and buy 10 AAPL", TaskMode.WRITE, Set.of("MSFT", "AAPL"), false, false, null, null, null));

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

        IntentCaptureService.CaptureResult first = svc.capture("warm up: what is the latest price of one share?",
                TestKinds.finance());
        System.out.printf("%nCOLD first capture: %s in %d ms %s%n", first.outcome(), first.latencyMs(), first.timings());
        assertThat(first.outcome()).as("is the model server running?").isEqualTo("MODEL");

        List<String> problems = new ArrayList<>();
        List<Long> times = new ArrayList<>();
        System.out.printf("%n%-6s %-7s %-18s %-5s %-5s %-5s %-6s  %s%n", "ms", "mode", "targets", "open", "send",
                "side", "qty", "words");
        for (Case c : CASES) {
            IntentCaptureService.CaptureResult r = svc.capture(c.words(), TestKinds.finance());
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
            if (why != null) {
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
        return null;
    }
}
