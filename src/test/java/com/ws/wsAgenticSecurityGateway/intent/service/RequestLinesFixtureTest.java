package com.ws.wsAgenticSecurityGateway.intent.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.capture.IntentCaptureDefaults;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.function.Predicate;
import java.util.regex.Pattern;

import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.order;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.research;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * The request line's shared examples (engine plan, build order step 8). The dashboard's Runs page and Audit Log card
 * and the console's request box word a request from the summary the gateway keeps of it, each checked against the
 * fixture {@code intent/report/request-lines-v1.json}. Here: every example marked {@code built} is exactly the summary
 * the gateway makes for its request, so the screens are checked against real summaries, and the screens' copies of
 * the file are the same file.
 */
class RequestLinesFixtureTest {

    static final String FIXTURE = "/intent/report/request-lines-v1.json";

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final Predicate<String> CODE =
            Pattern.compile(IntentCaptureDefaults.TARGET_PATTERN).asMatchPredicate();
    private static final long IAT = Instant.parse("2026-12-14T10:00:00Z").getEpochSecond();
    private static final long EXP = IAT + 900;
    private static final int OPEN_LIMIT = new IntentProperties().getOpenTargetLimit();

    static byte[] fixtureBytes() throws IOException {
        try (InputStream in = RequestLinesFixtureTest.class.getResourceAsStream(FIXTURE)) {
            assertThat(in).as("the fixture is on the test class path").isNotNull();
            return in.readAllBytes();
        }
    }

    private static JsonNode cases() throws IOException {
        return JSON.readTree(fixtureBytes()).get("cases");
    }

    /** The request behind each built example. */
    private static Map<String, TaskSpec> requests() {
        Map<String, TaskSpec> m = new LinkedHashMap<>();
        m.put("research-one", research("AAPL").build());
        m.put("research-two", research("AAPL", "MSFT").build());
        m.put("research-three", research("AAPL", "MSFT", "NVDA").build());
        m.put("research-many", research("AAPL", "MSFT", "NVDA", "TSLA", "AMZN", "GOOGL", "META", "NFLX", "INTC",
                "AMD", "IBM", "ORCL").build());
        m.put("research-not-a-code", research("AAPL", "tesla motors inc").build());
        m.put("research-only-uncoded", research("tesla motors inc").build());
        m.put("research-none", research().build());
        m.put("open-named", research("AAPL").open().build());
        m.put("open-none", research().open().build());
        m.put("fallback", TaskFixtures.fallback("model-down"));
        m.put("order-buy", order("AAPL", "BUY", "10").build());
        m.put("order-sell-no-quantity", order("AAPL", "SELL", null).build());
        m.put("order-no-side", order("AAPL", null, null).build());
        m.put("send-you", research("AAPL").send("me").build());
        m.put("send-named", research("AAPL").send("someone@example.org").build());
        m.put("send-unnamed", research("AAPL").send(null).build());
        m.put("order-and-send", order("AAPL", "BUY", "5").send("me").build());
        return m;
    }

    @Test
    @DisplayName("every built example is exactly the summary the gateway keeps for its request (times aside)")
    void builtAreReal() throws IOException {
        Map<String, TaskSpec> requests = requests();
        Set<String> built = new HashSet<>();
        for (JsonNode c : cases()) {
            if (!c.path("built").asBoolean(false)) {
                continue;
            }
            String name = c.get("name").asText();
            built.add(name);
            TaskSpec spec = requests.get(name);
            assertThat(spec).as("a request for the built example '%s'", name).isNotNull();
            Map<String, Object> made = new LinkedHashMap<>(TaskSummary.of(spec, TaskFixtures.EMAIL, IAT, EXP, CODE,
                    TaskSummary.LISTED_MOST, OPEN_LIMIT));
            made.remove("createdAt");
            made.remove("expiresAt");
            JsonNode madeTree = JSON.valueToTree(made);
            assertThat(madeTree).as("the summary for '%s'", name).isEqualTo(c.get("summary"));
        }
        assertThat(built).as("every request here has its example").containsExactlyInAnyOrderElementsOf(
                requests.keySet());
    }

    @Test
    @DisplayName("every example has a unique name and a line; only the unbuilt ones may have odd shapes")
    void wellFormed() throws IOException {
        Set<String> names = new HashSet<>();
        for (JsonNode c : cases()) {
            assertThat(names.add(c.get("name").asText())).as("unique name %s", c.get("name")).isTrue();
            assertThat(c.get("line").isTextual()).isTrue();
            assertThat(c.has("summary")).isTrue();
        }
        assertThat(names).hasSizeGreaterThanOrEqualTo(20);
    }

    // ── The screens' copies, when the console and the dashboard are checked out beside the gateway (tag
    //    sibling-repos: left out of CI, which can't fetch those repos) ──────────────────────────────────────────

    @Nested
    @Tag("sibling-repos")
    @DisplayName("the screens' copies (local only)")
    class Copies {

        @ParameterizedTest
        @ValueSource(strings = {"ws-agentic-console/test/fixtures/request-lines-v1.json",
                "ws-gateway-dashboard/test/request-lines-v1.json"})
        @DisplayName("are byte-identical to the gateway's")
        void identical(String path) throws IOException {
            Path copy = Path.of("..").resolve(path);
            assumeTrue(Files.isRegularFile(copy), path + " isn't checked out beside the gateway");
            assertThat(Files.readAllBytes(copy)).isEqualTo(fixtureBytes());
        }
    }
}
