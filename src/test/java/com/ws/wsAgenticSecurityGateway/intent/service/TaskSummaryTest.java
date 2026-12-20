package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskTarget;
import com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.order;
import static com.ws.wsAgenticSecurityGateway.intent.support.TaskFixtures.research;
import static org.assertj.core.api.Assertions.assertThat;

/**
 * The plain summary of a request the person sees on their chip and in the request record (format 2 since build order
 * step 54). It must say what was asked (a read or a change, which values, which direction and how many, whether to
 * send) in the engine's own terms, and never leak an address, a span or how the request was captured.
 */
class TaskSummaryTest {

    /** The finance demo's kinds of value, from the config pack the gateway ships (build order step 61). */
    private static final DoorKinds FINANCE = TestKinds.finance();
    private static final long IAT = Instant.parse("2026-11-28T10:00:00Z").getEpochSecond();
    private static final long EXP = IAT + 900;

    private static Map<String, Object> summary(TaskSpec spec) {
        return summary(spec, TaskFixtures.EMAIL);
    }

    private static Map<String, Object> summary(TaskSpec spec, String ownerEmail) {
        return TaskSummary.of(spec, ownerEmail, IAT, EXP, FINANCE, 3, 10);
    }

    @Test
    @DisplayName("always the same 11 keys, in the same order, and nothing else")
    void keys() {
        assertThat(summary(research("TSLA").build()).keySet()).containsExactly("kind", "named", "moreNamed",
                "open", "openLimit", "fallback", "direction", "quantity", "send", "createdAt", "expiresAt");
        assertThat(summary(order("TSLA", "BUY", "10").send("me").build()).keySet()).hasSize(11);
    }

    @Test
    @DisplayName("research names its companies, isn't open, and has no side, quantity or send")
    void research_() {
        Map<String, Object> s = summary(research("TSLA", "F").build());
        assertThat(s.get("kind")).isEqualTo("read");
        assertThat(s.get("named")).isEqualTo(List.of("TSLA", "F"));
        assertThat(s.get("moreNamed")).isEqualTo(0);
        assertThat(s.get("open")).isEqualTo(false);
        assertThat(s.get("openLimit")).isNull();
        assertThat(s.get("fallback")).isEqualTo(false);
        assertThat(s.get("direction")).isNull();
        assertThat(s.get("quantity")).isNull();
        assertThat(s.get("send")).isNull();
        assertThat(s.get("createdAt")).isEqualTo("2026-11-28T10:00:00Z");
        assertThat(s.get("expiresAt")).isEqualTo("2026-11-28T10:15:00Z");
    }

    @Test
    @DisplayName("a missing mode reads as research")
    void nullMode() {
        TaskSpec spec = new TaskSpec(null, false, List.of(), null, null, false, null, TaskFixtures.modelCapture());
        assertThat(summary(spec).get("kind")).isEqualTo("read");
    }

    @Test
    @DisplayName("side and quantity are read only for an order, never for research")
    void sideAndQuantityOnlyForOrders() {
        TaskSpec spec = new TaskSpec(TaskMode.READ, false, List.of(TaskFixtures.target("TSLA")),
                TaskFixtures.slot("BUY"), TaskFixtures.slot("10"), false, null, TaskFixtures.modelCapture());
        assertThat(summary(spec).get("direction")).isNull();
        assertThat(summary(spec).get("quantity")).isNull();
        Map<String, Object> o = summary(order("TSLA", "BUY", "10").build());
        assertThat(o.get("kind")).isEqualTo("change");
        assertThat(o.get("direction")).isEqualTo("BUY");
        assertThat(o.get("quantity")).isEqualTo("10");
    }

    @Nested
    @DisplayName("open and fallback requests")
    class OpenAndFallback {

        @Test
        @DisplayName("an open request shows its limit")
        void open() {
            Map<String, Object> s = summary(research().open().build());
            assertThat(s.get("open")).isEqualTo(true);
            assertThat(s.get("openLimit")).isEqualTo(10);
            assertThat(s.get("fallback")).isEqualTo(false);
        }

        @Test
        @DisplayName("a fallback request is open even when the spec says it isn't, and says so")
        void fallback() {
            TaskSpec closedFallback = research("TSLA").capture(TaskFixtures.fallbackCapture("timeout")).build();
            Map<String, Object> s = summary(closedFallback);
            assertThat(s.get("open")).isEqualTo(true);
            assertThat(s.get("openLimit")).isEqualTo(10);
            assertThat(s.get("fallback")).isEqualTo(true);
            assertThat(summary(TaskFixtures.fallback("model-down")).get("fallback")).isEqualTo(true);
        }

        @Test
        @DisplayName("a missing capture record is not a fallback")
        void noCapture() {
            TaskSpec spec = new TaskSpec(TaskMode.READ, false, List.of(), null, null, false, null, null);
            assertThat(summary(spec).get("fallback")).isEqualTo(false);
            assertThat(summary(spec).get("open")).isEqualTo(false);
        }
    }

    @Nested
    @DisplayName("companies")
    class Companies {

        @Test
        @DisplayName("cleaned (trimmed, upper case), de-duplicated after cleaning, first-seen order kept")
        void cleaned() {
            Map<String, Object> s = summary(research(" tsla ", "TSLA", "f", "Tsla").build());
            assertThat(s.get("named")).isEqualTo(List.of("TSLA", "F"));
            assertThat(s.get("moreNamed")).isEqualTo(0);
        }

        @Test
        @DisplayName("null and blank values are skipped; a null list is none")
        void skipped() {
            List<TaskTarget> withGaps = Arrays.asList(null, new TaskTarget(null, 0, 1, TaskTarget.Provenance.LITERAL),
                    new TaskTarget("  ", 0, 1, TaskTarget.Provenance.LITERAL), TaskFixtures.target("GM"));
            TaskSpec spec = new TaskSpec(TaskMode.READ, false, withGaps, null, null, false, null,
                    TaskFixtures.modelCapture());
            assertThat(summary(spec).get("named")).isEqualTo(List.of("GM"));
            TaskSpec none = new TaskSpec(TaskMode.READ, false, null, null, null, false, null,
                    TaskFixtures.modelCapture());
            assertThat(summary(none).get("named")).isEqualTo(List.of());
            assertThat(summary(none).get("moreNamed")).isEqualTo(0);
        }

        @Test
        @DisplayName("at most 3 shown; the rest, and anything that isn't a company code, are counted")
        void shownAndCounted() {
            Map<String, Object> s = summary(research("TSLA", "F", "GM", "NVDA", "tesla motors inc").build());
            assertThat(s.get("named")).isEqualTo(List.of("TSLA", "F", "GM"));
            assertThat(s.get("moreNamed")).isEqualTo(2);
        }

        @Test
        @DisplayName("a value that isn't a company code is counted even when there is room")
        void notShapedCounted() {
            Map<String, Object> s = summary(research("tesla motors inc", "TSLA").build());
            assertThat(s.get("named")).isEqualTo(List.of("TSLA"));
            assertThat(s.get("moreNamed")).isEqualTo(1);
        }

        @Test
        @DisplayName("with no room nothing is listed, and every value named is counted")
        void noRoom() {
            Map<String, Object> s = TaskSummary.of(research("TSLA", "F").build(), null, IAT, EXP, FINANCE, 0, 10);
            assertThat(s.get("named")).isEqualTo(List.of());
            assertThat(s.get("moreNamed")).isEqualTo(2);
        }
    }

    @Nested
    @DisplayName("an order's side and quantity")
    class SideAndQuantity {

        @ParameterizedTest
        @ValueSource(strings = {"BUY", "buy", " sell ", "Sell", "pay_out"})
        @DisplayName("a direction as the pack names it, any case or spacing, shown as its code")
        void sides(String side) {
            Object shown = summary(order("TSLA", side, "10").build()).get("direction");
            assertThat(shown).isEqualTo(side.trim().toUpperCase());
        }

        @ParameterizedTest
        @ValueSource(strings = {"", "BUY 10", "buy!", "<b>BUY</b>", "1BUY", "ABCDEFGHIJKLMNOPQRSTU"})
        @DisplayName("anything that isn't one code isn't shown")
        void otherSides(String side) {
            assertThat(summary(order("TSLA", side, "10").build()).get("direction")).isNull();
        }

        @Test
        @DisplayName("no side at all isn't shown")
        void noSide() {
            TaskSpec spec = new TaskSpec(TaskMode.WRITE, false, List.of(TaskFixtures.target("TSLA")), null,
                    new TaskSlot(null, 0, 1), false, null, TaskFixtures.modelCapture());
            assertThat(summary(spec).get("direction")).isNull();
            assertThat(summary(spec).get("quantity")).isNull();
        }

        @ParameterizedTest
        @CsvSource({"1,1", "10,10", "' 7 ',7", "123456789,123456789", "10.5,10.5", "10.50,10.5", "010,10"})
        @DisplayName("a value of the door's quantity kind (the finance demo's: a number of shares, up to 9 digits "
                + "before the point) is shown as that kind shows it (build order step 61)")
        void quantities(String quantity, String shown) {
            assertThat(summary(order("TSLA", "BUY", quantity).build()).get("quantity")).isEqualTo(shown);
        }

        @ParameterizedTest
        @ValueSource(strings = {"1e3", "-1", "+1", "1234567890", "10,5", "ten", ""})
        @DisplayName("anything else isn't shown")
        void otherQuantities(String quantity) {
            assertThat(summary(order("TSLA", "BUY", quantity).build()).get("quantity")).isNull();
        }

        @Test
        @DisplayName("a door with no kind for a quantity shows none (build order step 61)")
        void noQuantityKind() {
            assertThat(TaskSummary.of(order("TSLA", "BUY", "10").build(), TaskFixtures.EMAIL, IAT, EXP,
                    DoorKinds.NONE, 3, 10).get("quantity")).isNull();
        }
    }

    @Nested
    @DisplayName("sending")
    class Sending {

        @Test
        @DisplayName("no send asked: nothing shown, even with a recipient in the spec")
        void notAsked() {
            TaskSpec spec = new TaskSpec(TaskMode.READ, false, List.of(), null, null, false,
                    TaskFixtures.slot("someone@example.com"), TaskFixtures.modelCapture());
            assertThat(summary(spec).get("send")).isNull();
        }

        @ParameterizedTest
        @ValueSource(strings = {"me", "ME", "myself", " Myself "})
        @DisplayName("'me' or 'myself' is you")
        void me(String to) {
            assertThat(summary(research().send(to).build()).get("send")).isEqualTo(Map.of("to", "you"));
        }

        @Test
        @DisplayName("your own address, any case, is you")
        void ownAddress() {
            assertThat(summary(research().send("Person@Example.com").build()).get("send"))
                    .isEqualTo(Map.of("to", "you"));
        }

        @Test
        @DisplayName("the 'is it you' rule on its own (also an approval card's, engine plan step 16): 'me', 'myself' "
                + "or the owner's own address, ignoring case and spaces on both; nothing else, nor nothing")
        void isOwnerRule() {
            assertThat(TaskSummary.isOwner("  ME ", null, FINANCE)).isTrue();
            assertThat(TaskSummary.isOwner(" myself", "", FINANCE)).isTrue();
            assertThat(TaskSummary.isOwner(" person@example.com ", " Person@Example.COM ", FINANCE)).isTrue();
            assertThat(TaskSummary.isOwner("person@example.com", null, FINANCE)).isFalse();
            assertThat(TaskSummary.isOwner("boss@corp.example", "person@example.com", FINANCE)).isFalse();
            assertThat(TaskSummary.isOwner("   ", "person@example.com", FINANCE)).isFalse();
            assertThat(TaskSummary.isOwner(null, "person@example.com", FINANCE)).isFalse();
            // A door with no kind for whom a request sends to (build order step 61): no words for the person, and
            // an address is the owner's only when written exactly the same.
            assertThat(TaskSummary.isOwner("me", "person@example.com", DoorKinds.NONE)).isFalse();
            assertThat(TaskSummary.isOwner(" person@example.com ", "person@example.com", DoorKinds.NONE)).isTrue();
            assertThat(TaskSummary.isOwner("Person@example.com", "person@example.com", DoorKinds.NONE)).isFalse();
        }

        @Test
        @DisplayName("any other address is 'named' and the address itself is never shown")
        void named() {
            Map<String, Object> s = summary(research().send("attacker@evil.example").build());
            assertThat(s.get("send")).isEqualTo(Map.of("to", "named"));
            assertThat(s.toString()).doesNotContain("attacker").doesNotContain("evil");
        }

        @Test
        @DisplayName("with no owner email, only 'me' is you; an address is named")
        void noOwnerEmail() {
            assertThat(summary(research().send(TaskFixtures.EMAIL).build(), null).get("send"))
                    .isEqualTo(Map.of("to", "named"));
            assertThat(summary(research().send(TaskFixtures.EMAIL).build(), "  ").get("send"))
                    .isEqualTo(Map.of("to", "named"));
            assertThat(summary(research().send("me").build(), null).get("send")).isEqualTo(Map.of("to", "you"));
        }

        @Test
        @DisplayName("a send with no one named, or a blank name, is 'unnamed'")
        void unnamed() {
            assertThat(summary(research().send(null).build()).get("send")).isEqualTo(Map.of("to", "unnamed"));
            assertThat(summary(research().send("   ").build()).get("send")).isEqualTo(Map.of("to", "unnamed"));
            TaskSpec nullValue = new TaskSpec(TaskMode.READ, false, List.of(), null, null, true,
                    new TaskSlot(null, 0, 1), TaskFixtures.modelCapture());
            assertThat(summary(nullValue).get("send")).isEqualTo(Map.of("to", "unnamed"));
        }
    }

    @Test
    @DisplayName("nothing private in the summary: no spans, model, fallback cause or address")
    void nothingPrivate() {
        TaskSpec spec = research("TSLA").send("someone@example.com")
                .capture(TaskFixtures.fallbackCapture("model-down")).build();
        String text = summary(spec).toString();
        assertThat(text).doesNotContain("someone").doesNotContain("model-down").doesNotContain("start")
                .doesNotContain("LITERAL").doesNotContain("validator");
    }
}
