package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskMode;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSlot;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.Clause;
import com.ws.wsAgenticSecurityGateway.intent.model.ExcludedValue;
import com.ws.wsAgenticSecurityGateway.intent.model.Money;
import com.ws.wsAgenticSecurityGateway.intent.model.OfferCause;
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
    @DisplayName("always the same 16 keys, in the same order, and nothing else")
    void keys() {
        assertThat(summary(research("TSLA").build()).keySet()).containsExactly("kind", "named", "moreNamed",
                "open", "openLimit", "fallback", "direction", "quantity", "send", "parts", "ceilings", "offer",
                "excluded", "checks", "createdAt", "expiresAt");
        assertThat(summary(order("TSLA", "BUY", "10").send("me").build()).keySet()).hasSize(16);
        assertThat(summary(leftOut(research("TSLA").build(), "MSFT")).keySet()).hasSize(16);
    }

    @Test
    @DisplayName("a limit on how many is listed apart from an exact number, on the request and its part, and checked "
            + "on every step; a request without one has no such key")
    void limitOnHowMany() {
        Map<String, Object> s = summary(order("TSLA", "BUY", null).upTo("10").send("me").build());
        assertThat(s.get("quantity")).as("never shown as the number asked for").isNull();
        assertThat(s.get("quantityMost")).isEqualTo("10");
        assertThat(s.keySet()).hasSize(17);
        Map<?, ?> part = (Map<?, ?>) ((List<?>) s.get("parts")).get(0);
        assertThat(part.containsKey("quantity")).isFalse();
        assertThat(part.get("quantityMost")).isEqualTo("10");
        assertThat(((Map<?, ?>) part.get("checks")).get("quantityMost")).isEqualTo("checked");
        assertThat(((Map<?, ?>) ((List<?>) s.get("parts")).get(1)).containsKey("quantityMost")).isFalse();
        assertThat(String.valueOf(summary(order("TSLA", "BUY", "10").build()))).doesNotContain("quantityMost");
        assertThat(summary(order("TSLA", "BUY", null).upTo("a few").build()).get("quantityMost"))
                .as("only a value of the door's quantity kind is shown").isNull();
    }

    /** The same request, leaving these values out. */
    private static TaskSpec leftOut(TaskSpec spec, String... values) {
        return new TaskSpec(spec.clauses(), Arrays.stream(values)
                .map(v -> new ExcludedValue("target", v, 0, Math.max(1, v.length()))).toList(), spec.ceilings(),
                spec.offer(), spec.capture());
    }

    @Nested
    @DisplayName("values left out (build order step 67)")
    class LeftOut {

        @Test
        @DisplayName("none: null, and nothing to check")
        void none() {
            Map<String, Object> s = summary(research("TSLA").build());
            assertThat(s).containsEntry("excluded", null);
            assertThat(((Map<?, ?>) s.get("checks")).containsKey("excluded")).isFalse();
        }

        @Test
        @DisplayName("values of the kind by name, each once, in its own form; the rest (words as written) only "
                + "counted; checked on every step")
        void listed() {
            Map<String, Object> s = summary(leftOut(research("TSLA").build(), "MSFT", "MSFT", "Ford", "GM"));
            assertThat(s.get("excluded")).isEqualTo(Map.of("named", List.of("MSFT", "GM"), "moreNamed", 1));
            assertThat(((Map<?, ?>) s.get("checks")).get("excluded")).isEqualTo("checked");
        }

        @Test
        @DisplayName("at most the listing's limit by name")
        void capped() {
            Map<String, Object> s = summary(leftOut(research("TSLA").build(), "MSFT", "GM", "F", "AAPL", "NVDA"));
            assertThat(s.get("excluded")).isEqualTo(Map.of("named", List.of("MSFT", "GM", "F"), "moreNamed", 2));
        }

        @Test
        @DisplayName("an open request that leaves out a value the kind can't read isn't open: any value it doesn't "
                + "name might be that one")
        void closesTheOpenRoom() {
            TaskSpec open = research().open().build();
            assertThat(summary(open).get("open")).isEqualTo(true);
            assertThat(summary(leftOut(open, "F")).get("open")).isEqualTo(true);
            Map<String, Object> s = summary(leftOut(open, "Ford"));
            assertThat(s.get("open")).isEqualTo(false);
            assertThat(s.get("openLimit")).isNull();
        }

        @Test
        @DisplayName("a part asked not to be done is listed as not asked")
        void notAsked() {
            Clause dont = new Clause("order", Clause.Effect.CHANGE, Clause.Polarity.DO_NOT, Clause.Mood.PLAIN,
                    List.of(TaskFixtures.target("TSLA")), TaskFixtures.slot("SELL"), null, null, null, List.of(),
                    List.of(), null, null);
            TaskSpec base = research("TSLA").build();
            List<Clause> clauses = new java.util.ArrayList<>(base.clauses());
            clauses.add(dont);
            Map<String, Object> s = summary(new TaskSpec(clauses, List.of(), List.of(), List.of(),
                    base.capture()));
            Map<?, ?> part = (Map<?, ?>) ((List<?>) s.get("parts")).get(1);
            assertThat(part.get("asked")).isEqualTo(false);
            assertThat(part.get("direction")).isEqualTo("SELL");
            assertThat(s.get("named")).as("a value only named in a part not to be done isn't one the request asks "
                    + "about").isEqualTo(List.of("TSLA"));
        }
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
        TaskSpec spec = TaskFixtures.spec(null, false, List.of(), null, null, false, null, TaskFixtures.modelCapture());
        assertThat(summary(spec).get("kind")).isEqualTo("read");
    }

    @Test
    @DisplayName("side and quantity are read only for an order, never for research")
    void sideAndQuantityOnlyForOrders() {
        TaskSpec spec = TaskFixtures.spec(TaskMode.READ, false, List.of(TaskFixtures.target("TSLA")),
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
            TaskSpec spec = TaskFixtures.spec(TaskMode.READ, false, List.of(), null, null, false, null, null);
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
            TaskSpec spec = TaskFixtures.spec(TaskMode.READ, false, withGaps, null, null, false, null,
                    TaskFixtures.modelCapture());
            assertThat(summary(spec).get("named")).isEqualTo(List.of("GM"));
            TaskSpec none = TaskFixtures.spec(TaskMode.READ, false, null, null, null, false, null,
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
            TaskSpec spec = TaskFixtures.spec(TaskMode.WRITE, false, List.of(TaskFixtures.target("TSLA")), null,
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
            TaskSpec spec = TaskFixtures.spec(TaskMode.READ, false, List.of(), null, null, false,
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
            TaskSpec nullValue = TaskFixtures.spec(TaskMode.READ, false, List.of(), null, null, true,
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

    // ── Build order step 64: each part of the request, its amounts and why it may offer ─────────────────

    @Test
    @DisplayName("each part is listed with its action, effect, how it was asked, its values, which way, how many, and "
            + "who a send goes to, never an address")
    void parts() {
        Map<String, Object> s = summary(order("TSLA", "BUY", "10").send("someone@example.com").build());
        List<?> parts = (List<?>) s.get("parts");
        assertThat(parts).hasSize(2);
        Map<?, ?> change = (Map<?, ?>) parts.get(0);
        assertThat(List.copyOf(change.keySet())).isEqualTo(List.of("action", "effect", "asked", "mood", "named",
                "moreNamed", "direction", "quantity", "checks"));
        assertThat(change.get("action")).isNull();
        assertThat(change.get("effect")).isEqualTo("change");
        assertThat(change.get("asked")).isEqualTo(true);
        assertThat(change.get("mood")).isEqualTo("plain");
        assertThat(change.get("named")).isEqualTo(List.of("TSLA"));
        assertThat(change.get("direction")).isEqualTo("BUY");
        assertThat(change.get("quantity")).isEqualTo("10");
        Map<?, ?> send = (Map<?, ?>) parts.get(1);
        assertThat(send.get("effect")).isEqualTo("send");
        assertThat(send.get("to")).isEqualTo("named");
        assertThat(send.get("moreTo")).isEqualTo(0);
        assertThat(send.containsKey("direction")).isFalse();
        assertThat(String.valueOf(s)).doesNotContain("someone@example.com");
        Map<?, ?> me = (Map<?, ?>) ((List<?>) summary(research("TSLA").send("me").build()).get("parts")).get(1);
        assertThat(me.get("to")).isEqualTo("you");
    }

    @Test
    @DisplayName("a part asked not to be done, asked about, with an amount, new values, a date, a group or a scope "
            + "shows them only as codes and flags, never their words")
    void flags() {
        CaptureInfo model = TaskFixtures.modelCapture();
        TaskTarget tsla = TaskFixtures.target("TSLA");
        Clause change = new Clause("order", Clause.Effect.CHANGE, Clause.Polarity.DO_NOT, Clause.Mood.QUESTION,
                List.of(tsla), null, new Money("USD", 50000L, Money.Op.LE, 0, 4), null, TaskFixtures.slot("friday"),
                List.of(new Clause.NewValue("TSLA", "secret value", 0, 3)), List.of(), null, null);
        Clause send = new Clause("send", Clause.Effect.SEND, Clause.Polarity.DO, Clause.Mood.CONDITION,
                List.of(tsla), null, null, null, null, List.of(), List.of(TaskFixtures.slot("me"),
                TaskFixtures.slot("a@example.com")), TaskFixtures.slot("the whole desk"), null);
        Clause read = new Clause("look-up", Clause.Effect.READ, Clause.Polarity.DO, Clause.Mood.PLAIN, List.of(),
                null, null, null, null, List.of(), List.of(), null, TaskFixtures.slot("all open orders"));
        TaskSpec spec = new TaskSpec(List.of(change, send, read), List.of(),
                List.of(new Money("EUR", 1250L, Money.Op.EQ, 0, 3), new Money(null, null, Money.Op.FULL, 0, 3)),
                List.of(OfferCause.NOTHING_NAMED, OfferCause.COMPARISON), model);
        Map<String, Object> s = summary(spec);
        List<?> parts = (List<?>) s.get("parts");
        Map<?, ?> c = (Map<?, ?>) parts.get(0);
        assertThat(c.get("action")).isEqualTo("order");
        assertThat(c.get("asked")).isEqualTo(false);
        assertThat(c.get("mood")).isEqualTo("question");
        assertThat(c.get("amount")).isEqualTo(Map.of("op", "le", "currency", "USD", "value", "500.00"));
        assertThat(c.get("newValues")).isEqualTo(1);
        assertThat(c.get("dated")).isEqualTo(true);
        Map<?, ?> d = (Map<?, ?>) parts.get(1);
        assertThat(d.get("mood")).isEqualTo("condition");
        assertThat(d.get("to")).isEqualTo("you");
        assertThat(d.get("moreTo")).isEqualTo(1);
        assertThat(d.get("toGroup")).isEqualTo(true);
        assertThat(((Map<?, ?>) parts.get(2)).get("scoped")).isEqualTo(true);
        assertThat(s.get("ceilings")).isEqualTo(List.of(Map.of("op", "eq", "currency", "EUR", "value", "12.50"),
                Map.of("op", "full")));
        assertThat(s.get("offer")).isEqualTo(List.of("nothing-named", "comparison"));
        // The views: one part asked not to be done changes nothing.
        assertThat(s.get("kind")).isEqualTo("read");
        assertThat(String.valueOf(s)).doesNotContain("secret value").doesNotContain("friday")
                .doesNotContain("the whole desk").doesNotContain("all open orders").doesNotContain("a@example.com");
    }

    // ── Build order step 66: what the gateway checks of each piece, and what it only keeps ──────────────

    @Test
    @DisplayName("step 66: each part says what is checked on every step (what it does, its values, which way, how "
            + "many, who a send goes to) and nothing else; a request with no amount has no amount mark")
    void checksPerPart() {
        Map<String, Object> s = summary(order("TSLA", "BUY", "10").send("me").build());
        List<?> parts = (List<?>) s.get("parts");
        assertThat(((Map<?, ?>) parts.get(0)).get("checks")).isEqualTo(Map.of("effect", "checked", "named", "checked",
                "direction", "checked", "quantity", "checked"));
        assertThat(List.<Object>copyOf(((Map<?, ?>) ((Map<?, ?>) parts.get(0)).get("checks")).keySet()))
                .as("in the part's own order").isEqualTo(List.of("effect", "named", "direction", "quantity"));
        assertThat(((Map<?, ?>) parts.get(1)).get("checks")).isEqualTo(Map.of("effect", "checked", "named", "checked",
                "to", "checked"));
        assertThat(s.get("checks")).isEqualTo(Map.of());

        Map<?, ?> open = (Map<?, ?>) ((List<?>) summary(research().build()).get("parts")).get(0);
        assertThat(open.get("checks")).as("a part that names nothing has no values to check")
                .isEqualTo(Map.of("effect", "checked"));
    }

    @Test
    @DisplayName("steps 66, 84, 86 and 101: amounts are checked on every step in a request that changes something, "
            + "kept in one that only reads; new values, groups and what a read covers are checked; a date is only kept")
    void checksForAmountsAndKeptPieces() {
        CaptureInfo model = TaskFixtures.modelCapture();
        TaskTarget ai = TaskFixtures.target("TSLA");
        Money most = new Money("USD", 90000L, Money.Op.LE, 0, 4);
        Clause change = new Clause("rebook", Clause.Effect.CHANGE, Clause.Polarity.DO, Clause.Mood.PLAIN,
                List.of(ai), null, most, null, TaskFixtures.slot("friday"),
                List.of(new Clause.NewValue("TSLA", "18:30", 0, 3)), List.of(), null, null);
        Clause send = new Clause("notify", Clause.Effect.SEND, Clause.Polarity.DO, Clause.Mood.PLAIN, List.of(ai),
                null, null, null, null, List.of(), List.of(), TaskFixtures.slot("the crew"), null);
        Clause read = new Clause("look-up", Clause.Effect.READ, Clause.Polarity.DO, Clause.Mood.PLAIN, List.of(),
                null, null, null, null, List.of(), List.of(), null, TaskFixtures.slot("all open tickets"));
        Map<String, Object> s = summary(new TaskSpec(List.of(change, send, read), List.of(), List.of(most),
                List.of(), model));
        List<?> parts = (List<?>) s.get("parts");
        assertThat(((Map<?, ?>) parts.get(0)).get("checks")).isEqualTo(Map.of("effect", "checked", "named",
                "checked", "amount", "checked", "newValues", "checked", "dated", "recorded"));
        assertThat(((Map<?, ?>) parts.get(1)).get("checks")).isEqualTo(Map.of("effect", "checked", "named",
                "checked", "to", "checked", "toGroup", "checked"));
        assertThat(((Map<?, ?>) parts.get(2)).get("checks")).isEqualTo(Map.of("effect", "checked", "scoped",
                "checked"));
        assertThat(s.get("checks")).isEqualTo(Map.of("ceilings", "checked"));
        Map<String, Object> full = summary(new TaskSpec(List.of(change), List.of(),
                List.of(new Money(null, null, Money.Op.FULL, 0, 3)), List.of(), model));
        assertThat(full.get("checks")).as("an amount with no number of its own has nothing to count against")
                .isEqualTo(Map.of("ceilings", "recorded"));

        Map<String, Object> reads = summary(research("TSLA").ceilings(List.of(most)).build());
        assertThat(reads.get("checks")).as("a request that only reads can move no money: its amounts are kept")
                .isEqualTo(Map.of("ceilings", "recorded"));
    }

    @Test
    @DisplayName("at most 20 parts are listed, as the store keeps at most 20")
    void partsCapped() {
        Clause read = new Clause("look-up", Clause.Effect.READ, Clause.Polarity.DO, Clause.Mood.PLAIN,
                List.of(TaskFixtures.target("TSLA")), null, null, null, null, List.of(), List.of(), null, null);
        TaskSpec many = new TaskSpec(java.util.Collections.nCopies(TaskSummary.PARTS_MOST + 1, read), List.of(),
                List.of(), List.of(), TaskFixtures.modelCapture());
        assertThat((List<?>) summary(many).get("parts")).hasSize(TaskSummary.PARTS_MOST);
    }

    @Test
    @DisplayName("a request that wasn't read lists no parts and says why it is open")
    void notRead() {
        Map<String, Object> s = summary(TaskFixtures.fallback("model-down"));
        assertThat(s.get("parts")).isEqualTo(List.of());
        assertThat(s.get("offer")).isEqualTo(List.of("not-read"));
        assertThat(s.get("open")).isEqualTo(true);
        assertThat(s.get("fallback")).isEqualTo(true);
    }
}
