package com.ws.wsAgenticSecurityGateway.intent.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures;
import com.ws.wsAgenticSecurityGateway.intent.wording.FinanceWording;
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

import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.order;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.research;
import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * The request line's shared examples (engine plan, build order step 8). Up to step 53 the dashboard's Runs page and
 * Audit Log card and the console's request box worded a request from the summary the gateway kept of it, each checked
 * against the fixture {@code intent/report/request-lines-v1.json}; the screens still word a summary kept then that
 * way. Since step 54 the gateway words every request itself, in the words of the door it came through. Here: every
 * example marked {@code built} is exactly what the gateway's summary of its request was up to step 53, and the same
 * request, summarized today and worded with the finance config pack, reads exactly the example's line, so the finance
 * demo reads as before; the screens' copies of the file are the same file.
 */
class RequestLinesFixtureTest {

    static final String FIXTURE = "/intent/report/request-lines-v1.json";

    private static final ObjectMapper JSON = new ObjectMapper();
    /** The finance demo's kinds of value, from the config pack the gateway ships (build order step 61). */
    private static final DoorKinds FINANCE = TestKinds.finance();
    private static final long IAT = Instant.parse("2026-12-14T10:00:00Z").getEpochSecond();
    private static final long EXP = IAT + 900;
    /** The room for added values the example lines are written with; each door's own limit is its config pack's. */
    private static final int OPEN_LIMIT = 3;

    static byte[] fixtureBytes() throws IOException {
        try (InputStream in = RequestLinesFixtureTest.class.getResourceAsStream(FIXTURE)) {
            assertThat(in).as("the fixture is on the test class path").isNotNull();
            return in.readAllBytes();
        }
    }

    private static JsonNode cases() throws IOException {
        return JSON.readTree(fixtureBytes()).get("cases");
    }

    /**
     * The built examples the gateway words differently on purpose today (build order step 69): an open request, or one
     * that couldn't be read, no longer looks up values it doesn't name on its own; the person adds them, so its line
     * says so. A summary kept up to step 53 still reads as its example on the screens, as such a request did then.
     */
    private static final Map<String, String> WORDED_SINCE = Map.of(
            "open-named", "Open research on AAPL, plus up to 3 other companies you add",
            "open-none", "Open research on up to 3 companies you add",
            "fallback", "Research on up to 3 companies you add (the request couldn't be read exactly)");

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
    @DisplayName("every built example's request, summarized today and worded with the finance pack, reads as before, "
            + "except where it now says the person adds the values (step 69)")
    void builtReadAsBefore() throws IOException {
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
            Map<String, Object> made = TaskSummary.of(spec, TaskFixtures.EMAIL, IAT, EXP, FINANCE,
                    TaskSummary.LISTED_MOST, OPEN_LIMIT);
            String line = c.get("line").asText();
            String today = WORDED_SINCE.get(name);
            if (today != null) {
                assertThat(today.replace(" you add", "")).as("'%s' only adds who adds the values", name).isEqualTo(line);
            }
            assertThat(RequestLines.of(made, FinanceWording.get())).as("the line for '%s'", name)
                    .isEqualTo(today != null ? today : line);
            assertThat(formatOne(made)).as("the summary for '%s', as kept up to step 53", name)
                    .isEqualTo(c.get("summary"));
        }
        assertThat(built).as("every request here has its example").containsExactlyInAnyOrderElementsOf(
                requests.keySet());
    }

    /** A format 2 summary in the names a summary had up to build order step 53, to compare with the examples. */
    private static JsonNode formatOne(Map<String, Object> made) {
        Map<String, Object> m = new LinkedHashMap<>();
        boolean change = TaskSummary.CHANGE.equals(made.get(TaskSummary.KIND));
        m.put("kind", change ? "order" : "research");
        m.put("companies", made.get(TaskSummary.NAMED));
        m.put("moreCompanies", made.get(TaskSummary.MORE_NAMED));
        m.put("open", made.get(TaskSummary.OPEN));
        m.put("openLimit", made.get(TaskSummary.OPEN_LIMIT));
        m.put("fallback", made.get(TaskSummary.FALLBACK));
        m.put("side", made.get(TaskSummary.DIRECTION));
        m.put("quantity", made.get(TaskSummary.QUANTITY));
        m.put("send", made.get(TaskSummary.SEND));
        return JSON.valueToTree(m);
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
