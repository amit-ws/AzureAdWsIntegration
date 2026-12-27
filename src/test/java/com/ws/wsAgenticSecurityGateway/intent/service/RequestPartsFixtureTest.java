package com.ws.wsAgenticSecurityGateway.intent.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.ExcludedValue;
import com.ws.wsAgenticSecurityGateway.intent.model.Money;
import com.ws.wsAgenticSecurityGateway.intent.model.OfferCause;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;
import com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

/**
 * What the person's request box shows of each part of a request (build order step 66), from one shared file: each
 * example's request, the part of its summary the box reads (its parts, its amounts and what the gateway checks of
 * each piece) and the lines the box shows for it. Here: every example's request, summarized today, gives exactly the
 * example's summary. The console reads its copy of the same file and shows exactly the example's lines, so the gateway
 * and the box can't drift apart.
 */
class RequestPartsFixtureTest {

    static final String FIXTURE = "/intent/report/request-parts-v1.json";

    private static final ObjectMapper JSON = new ObjectMapper();
    private static final DoorKinds FINANCE = TestKinds.finance();
    private static final long IAT = Instant.parse("2026-12-21T10:00:00Z").getEpochSecond();
    private static final long EXP = IAT + 900;
    /** The room for added values the example lines are written with; each door's own limit is its config pack's. */
    private static final int OPEN_LIMIT = 3;

    static byte[] fixtureBytes() throws IOException {
        try (InputStream in = RequestPartsFixtureTest.class.getResourceAsStream(FIXTURE)) {
            assertThat(in).as("the fixture is on the test class path").isNotNull();
            return in.readAllBytes();
        }
    }

    private static Money most(String currency, long minor) {
        return new Money(currency, minor, Money.Op.LE, 0, 1);
    }

    private static Clause part(String action, Clause.Effect effect, List<TaskTarget> targets, String direction,
                               String quantity, List<String> to) {
        return part(action, effect, targets, direction, null, quantity, to);
    }

    private static Clause part(String action, Clause.Effect effect, List<TaskTarget> targets, String direction,
                               Money amount, String quantity, List<String> to) {
        return new Clause(action, effect, Clause.Polarity.DO, Clause.Mood.PLAIN, targets,
                direction == null ? null : TaskFixtures.slot(direction), amount,
                quantity == null ? null : TaskFixtures.slot(quantity), null, List.of(),
                to.stream().map(TaskFixtures::slot).toList(), null, null);
    }

    /** The request behind each example. */
    private static Map<String, TaskSpec> requests() {
        TaskTarget tsla = TaskFixtures.target("TSLA");
        TaskTarget msft = TaskFixtures.target("MSFT");
        Map<String, TaskSpec> m = new LinkedHashMap<>();
        m.put("change-with-a-ceiling", new TaskSpec(List.of(
                part("order", Clause.Effect.CHANGE, List.of(tsla), "BUY", most("USD", 90_000), "2", List.of())),
                List.of(),
                List.of(most("USD", 90_000)), List.of(), TaskFixtures.modelCapture()));
        m.put("change-up-to-a-number", TaskFixtures.upTo(new TaskSpec(List.of(
                part("order", Clause.Effect.CHANGE, List.of(tsla), "BUY", null, List.of())), List.of(), List.of(),
                List.of(), TaskFixtures.modelCapture()), TaskFixtures.slot("10")));
        m.put("read-and-send-with-an-amount", new TaskSpec(List.of(
                part("look-up", Clause.Effect.READ, List.of(msft), null, null, List.of()),
                part("send", Clause.Effect.SEND, List.of(msft), null, null, List.of("me"))), List.of(),
                List.of(new Money("EUR", 5_000L, Money.Op.EQ, 0, 1)), List.of(), TaskFixtures.modelCapture()));
        m.put("a-large-ceiling", new TaskSpec(List.of(
                part("order", Clause.Effect.CHANGE, List.of(tsla), "SELL", null, List.of())), List.of(),
                List.of(most("USD", 150_000_000L)), List.of(), TaskFixtures.modelCapture()));
        Clause asked = new Clause("order", Clause.Effect.CHANGE, Clause.Polarity.DO_NOT, Clause.Mood.QUESTION,
                List.of(tsla), null, null, null, TaskFixtures.slot("friday"),
                List.of(new Clause.NewValue("TSLA", "secret value", 0, 3)), List.of(), null, null);
        Clause told = new Clause("notify", Clause.Effect.SEND, Clause.Polarity.DO, Clause.Mood.CONDITION,
                List.of(tsla), null, null, null, null, List.of(), List.of(TaskFixtures.slot("me"),
                TaskFixtures.slot("a@example.com")), TaskFixtures.slot("the whole desk"), null);
        Clause scoped = new Clause("look-up", Clause.Effect.READ, Clause.Polarity.DO, Clause.Mood.PLAIN, List.of(),
                null, null, null, null, List.of(), List.of(), null, TaskFixtures.slot("all open orders"));
        m.put("flags", new TaskSpec(List.of(asked, told, scoped), List.of(),
                List.of(new Money("EUR", 1250L, Money.Op.EQ, 0, 3), new Money(null, null, Money.Op.FULL, 0, 3)),
                List.of(OfferCause.NOTHING_NAMED), TaskFixtures.modelCapture()));
        m.put("nothing-named", TaskFixtures.research().open().build());
        m.put("not-read", TaskFixtures.fallback("model-down"));
        // Build order step 67: "buy AAPL, not MSFT; don't sell TSLA; skip Ford" (Ford, as written, is no code).
        Clause dontSell = new Clause("order", Clause.Effect.CHANGE, Clause.Polarity.DO_NOT, Clause.Mood.PLAIN,
                List.of(tsla), TaskFixtures.slot("SELL"), null, null, null, List.of(), List.of(), null, null);
        m.put("ruled-out", new TaskSpec(List.of(
                part("order", Clause.Effect.CHANGE, List.of(TaskFixtures.target("AAPL")), "BUY", null, List.of()),
                dontSell), List.of(new ExcludedValue("target", "MSFT", 0, 1),
                new ExcludedValue("target", "Ford", 0, 1)), List.of(), List.of(), TaskFixtures.modelCapture()));
        // Build order step 68: "Did we buy TSLA? Buy AAPL if it drops below 150."
        Clause onCondition = new Clause("order", Clause.Effect.CHANGE, Clause.Polarity.DO, Clause.Mood.CONDITION,
                List.of(TaskFixtures.target("AAPL")), TaskFixtures.slot("BUY"), null, null, null, List.of(), List.of(),
                null, null, List.of(TaskFixtures.slot("if it drops below 150")));
        Clause onlyAsked = new Clause("order", Clause.Effect.CHANGE, Clause.Polarity.DO, Clause.Mood.QUESTION,
                List.of(tsla), TaskFixtures.slot("BUY"), null, null, null, List.of(), List.of(), null, null);
        m.put("question-and-condition", new TaskSpec(List.of(onCondition,
                part("look-up", Clause.Effect.READ, List.of(tsla), null, null, List.of()), onlyAsked), List.of(),
                List.of(), List.of(), TaskFixtures.modelCapture()));
        return m;
    }

    /** The part of a summary the box reads. */
    private static JsonNode boxPart(TaskSpec spec) {
        Map<String, Object> made = TaskSummary.of(spec, TaskFixtures.EMAIL, IAT, EXP, FINANCE,
                TaskSummary.LISTED_MOST, OPEN_LIMIT);
        Map<String, Object> m = new LinkedHashMap<>();
        for (String key : List.of(TaskSummary.PARTS, TaskSummary.CEILINGS, TaskSummary.EXCLUDED, TaskSummary.CHECKS)) {
            m.put(key, made.get(key));
        }
        return JSON.valueToTree(m);
    }

    @Test
    @DisplayName("every example's request, summarized today, gives exactly the example's summary")
    void summariesAsShared() throws IOException {
        Map<String, TaskSpec> requests = requests();
        Set<String> seen = new HashSet<>();
        for (JsonNode c : JSON.readTree(fixtureBytes()).get("cases")) {
            String name = c.get("name").asText();
            assertThat(seen.add(name)).as("unique name %s", name).isTrue();
            TaskSpec spec = requests.get(name);
            assertThat(spec).as("a request for the example '%s'", name).isNotNull();
            JsonNode made = boxPart(spec);
            assertThat(made).as("the summary for '%s': %s", name, JSON.writeValueAsString(made))
                    .isEqualTo(c.get("summary"));
            assertThat(c.get("shown").isObject()).as("what the box shows for '%s'", name).isTrue();
        }
        assertThat(seen).as("every request here has its example").containsExactlyInAnyOrderElementsOf(
                requests.keySet());
    }

    // ── The console's copy, when it is checked out beside the gateway (tag sibling-repos: left out of CI) ─────────

    @Nested
    @Tag("sibling-repos")
    @DisplayName("the console's copy (local only)")
    class Copies {

        @Test
        @DisplayName("is byte-identical to the gateway's")
        void identical() throws IOException {
            Path copy = Path.of("..").resolve("ws-agentic-console/test/fixtures/request-parts-v1.json");
            assumeTrue(Files.isRegularFile(copy), copy + " isn't checked out beside the gateway");
            assertThat(Files.readAllBytes(copy)).isEqualTo(fixtureBytes());
        }
    }
}
