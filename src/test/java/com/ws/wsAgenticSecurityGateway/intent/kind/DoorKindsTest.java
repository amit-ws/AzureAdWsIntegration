package com.ws.wsAgenticSecurityGateway.intent.kind;

import ch.qos.logback.classic.Logger;
import ch.qos.logback.classic.spi.ILoggingEvent;
import ch.qos.logback.core.read.ListAppender;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.pack.PackKinds;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.slf4j.LoggerFactory;
import org.springframework.mock.env.MockEnvironment;

import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Build order step 61, a door's kinds of value: each part of a request is read as the kind its door's request forms in
 * force name, the first form deciding; a part with no kind compares values only when written exactly the same, reads
 * nothing as a value of a kind and has no words for the person; the door's time zone reads its dates and times; and a
 * door whose kinds can't be read has none. The old one-shape setting is no longer read, and the gateway says so.
 */
class DoorKindsTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    private static JsonNode json(String s) {
        try {
            return JSON.readTree(s);
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
    }

    @Test
    @DisplayName("A part with no kind: only values written exactly the same match, nothing is valid, no self words")
    void noKind() {
        DoorKinds none = DoorKinds.NONE;
        assertThat(none.any()).isFalse();
        assertThat(none.same(DoorKinds.TARGET, " MSFT ", "MSFT")).isTrue();
        assertThat(none.same(DoorKinds.TARGET, "msft", "MSFT")).as("no capitals without a kind").isFalse();
        assertThat(none.same(DoorKinds.TARGET, "AI 202", "AI-202")).isFalse();
        assertThat(none.same(DoorKinds.TARGET, "", "")).isFalse();
        assertThat(none.same(DoorKinds.TARGET, null, null)).isFalse();
        assertThat(none.valid(DoorKinds.TARGET, "MSFT")).isFalse();
        assertThat(none.read(DoorKinds.QUANTITY, "10")).isEmpty();
        assertThat(none.isSelf(DoorKinds.RECIPIENT, "me")).isFalse();
        assertThat(none.shown(DoorKinds.TARGET, "  msft ")).isEqualTo("msft");
        assertThat(none.key(DoorKinds.TARGET, "MSFT")).as("never equal to a kind's key").isNotEqualTo("MSFT");
    }

    @Test
    @DisplayName("With the finance kinds: companies in capitals, numbers by value, the person's own words")
    void finance() {
        DoorKinds f = TestKinds.finance();
        assertThat(f.any()).isTrue();
        assertThat(f.pack()).isEqualTo("finance");
        assertThat(f.of(DoorKinds.TARGET)).map(ValueKind::key).contains("company");
        assertThat(f.of(DoorKinds.QUANTITY)).map(ValueKind::key).contains("shares");
        assertThat(f.of(DoorKinds.RECIPIENT)).map(ValueKind::key).contains("email-address");
        assertThat(f.of(DoorKinds.AMOUNT)).isEmpty();
        assertThat(f.same(DoorKinds.TARGET, "msft", "MSFT")).isTrue();
        assertThat(f.same(DoorKinds.QUANTITY, "10", "10.00")).isTrue();
        assertThat(f.same(DoorKinds.QUANTITY, "1e1", "1e1")).as("not a number: matches nothing").isFalse();
        assertThat(f.isSelf(DoorKinds.RECIPIENT, "Myself")).isTrue();
        assertThat(f.isSelf(DoorKinds.TARGET, "me")).isFalse();
        assertThat(f.shown(DoorKinds.QUANTITY, "010.50")).isEqualTo("10.5");
        assertThat(f.shown(DoorKinds.QUANTITY, "ten")).as("not a number: shown as written").isEqualTo("ten");
        assertThat(f.key(DoorKinds.TARGET, "Microsoft Corp")).isNull();
        assertThat(f.key(DoorKinds.TARGET, "Microsoft")).as("compared in capitals; the reader takes codes as written")
                .isEqualTo("MICROSOFT");
    }

    @Test
    @DisplayName("The first request form to name a part with a kind decides it; a kind not in force reads nothing")
    void rolesFromForms() {
        Map<String, ValueKind> byKey = new LinkedHashMap<>();
        byKey.put("flight", TestKinds.kind(TestKinds.TRAVEL_DESK, "flight"));
        byKey.put("seats", TestKinds.kind(TestKinds.TRAVEL_DESK, "seats"));
        DoorKinds k = PackKinds.doorKinds(byKey, List.of(
                json("{\"slots\": [{\"role\": \"target\", \"kind\": \"flight\"}]}"),
                json("{\"slots\": [{\"role\": \"target\", \"kind\": \"seats\"}, {\"role\": \"quantity\", \"kind\": "
                        + "\"seats\"}, {\"role\": \"recipient\", \"kind\": \"traveller-email\"}]}")), "travel-desk");
        assertThat(k.of(DoorKinds.TARGET)).map(ValueKind::key).contains("flight");
        assertThat(k.of(DoorKinds.QUANTITY)).map(ValueKind::key).contains("seats");
        assertThat(k.of(DoorKinds.RECIPIENT)).as("its kind isn't in force").isEmpty();
        assertThat(k.kind("seats")).isPresent();
        assertThat(PackKinds.doorKinds(byKey, List.of(), "travel-desk").any()).as("no forms in force").isFalse();
    }

    @Test
    @DisplayName("The door's time zone reads its dates and times")
    void zone() {
        Map<String, ValueKind> byKey = Map.of("at", TestKinds.kind(TestKinds.TRAVEL_DESK, "departs-at"));
        DoorKinds utc = PackKinds.doorKinds(byKey, List.of(json("{\"slots\": [{\"role\": \"target\", \"kind\": "
                + "\"at\"}]}")), "p");
        DoorKinds india = utc.inZone(ZoneId.of("Asia/Kolkata"));
        assertThat(utc.zone()).isEqualTo(ZoneOffset.UTC);
        assertThat(utc.inZone(null)).isSameAs(utc);
        assertThat(india.same(DoorKinds.TARGET, "2026-12-24 18:30", "2026-12-24T13:00Z")).isTrue();
        assertThat(utc.same(DoorKinds.TARGET, "2026-12-24 18:30", "2026-12-24T13:00Z")).isFalse();
        assertThat(new DoorKinds(null, null, null, null)).isEqualTo(DoorKinds.NONE);
        assertThat(india.withDirections(java.util.Set.of("UP")).inZone(ZoneOffset.UTC).directions())
                .as("another zone keeps the directions").containsExactly("UP");
    }

    @Test
    @DisplayName("Build order step 79: the ways a change goes come from the pack's change actions that give them "
            + "words, in the pack's order; a way written in any case reads as the pack writes it, any other text as "
            + "none")
    void directions() {
        assertThat(TestKinds.finance().directions()).containsExactly("BUY", "SELL");
        assertThat(TestKinds.finance().direction("  sell ")).contains("SELL");
        assertThat(TestKinds.finance().direction("Buy")).contains("BUY");
        assertThat(TestKinds.finance().direction("short")).isEmpty();
        assertThat(TestKinds.finance().direction("BUY SELL")).isEmpty();
        assertThat(TestKinds.finance().direction(null)).isEmpty();
        assertThat(TestKinds.supportDesk().directions()).as("a pack with no change directions").isEmpty();
        assertThat(DoorKinds.NONE.directions()).isEmpty();
        assertThat(DoorKinds.NONE.direction("BUY")).as("no door, no directions").isEmpty();

        List<JsonNode> actions = List.of(
                json("{\"effect\": \"CHANGE\", \"directions\": {\"UP\": [\"raise\"], \"DOWN\": [], "
                        + "\"FLAT\": [\"  \"], \"ODD\": \"lower\", \"SIDE\": [7, \"move\"]}}"),
                json("{\"effect\": \"SEND\", \"directions\": {\"OUT\": [\"mail\"]}}"),
                json("{\"directions\": {\"NONE\": [\"x\"]}}"),
                json("{\"effect\": \"CHANGE\", \"directions\": {\"UP\": [\"lift\"], \"BACK\": [\"undo\"]}}"));
        assertThat(PackKinds.directions(actions)).containsExactly("UP", "SIDE", "BACK");
        assertThat(PackKinds.directions(java.util.Arrays.asList(null, json("{}")))).isEmpty();

        DoorKinds d = DoorKinds.NONE.withDirections(new java.util.LinkedHashSet<>(java.util.Arrays.asList(" UP ",
                null, "", "DOWN")));
        assertThat(d.directions()).containsExactly("UP", "DOWN");
        assertThat(d.withAliases(ValueAliases.NONE).directions()).as("aliases keep the directions")
                .containsExactly("UP", "DOWN");
        assertThat(DoorKinds.NONE.withDirections(null).directions()).isEmpty();
    }

    @Test
    @DisplayName("The change a tool makes is the one the door names for it, kept whatever else about the door is set; "
            + "any other tool, and a door that names none, has none")
    void changeTools() {
        DoorKinds d = DoorKinds.NONE.withChangeTools(Map.of("billing_create_refund", "refund"));
        assertThat(d.changeThrough("billing_create_refund")).contains("refund");
        assertThat(d.changeThrough("billing_get_payment")).isEmpty();
        assertThat(d.changeThrough(null)).isEmpty();
        assertThat(d.withAliases(ValueAliases.NONE).withDirections(java.util.Set.of("UP"))
                .withMoneyTools(java.util.Set.of("x")).inZone(ZoneId.of("Asia/Kolkata")).changeTools())
                .isEqualTo(Map.of("billing_create_refund", "refund"));
        assertThat(DoorKinds.NONE.changeTools()).isEmpty();
        assertThat(DoorKinds.NONE.withChangeTools(null).changeTools()).isEmpty();
    }

    @Test
    @DisplayName("Build order step 113: two values are of one type when the part's kind says so, when it can't tell, or "
            + "when it has no types; what one of them is called is its type, else the kind's own word")
    void types() {
        DoorKinds support = TestKinds.support();
        assertThat(support.sameType(DoorKinds.TARGET, "ORD-55120", "ORD-55121")).isTrue();
        assertThat(support.sameType(DoorKinds.TARGET, "ORD-55120", "PAY-90311")).isFalse();
        assertThat(support.sameType(DoorKinds.TARGET, "ORD-55120", "?")).as("one it can't tell").isTrue();
        assertThat(support.sameType(DoorKinds.TARGET, "ORD-55120", null)).isTrue();
        assertThat(support.typeWord(DoorKinds.TARGET, "ORD-55120")).isEqualTo("order");
        assertThat(support.typeWord(DoorKinds.TARGET, "?")).isEqualTo("support record");
        assertThat(TestKinds.finance().sameType(DoorKinds.TARGET, "AAPL", "MSFT")).isTrue();
        assertThat(TestKinds.finance().typeWord(DoorKinds.TARGET, "AAPL")).isEqualTo("company");
        assertThat(DoorKinds.NONE.sameType(DoorKinds.TARGET, "a", "b")).isTrue();
        assertThat(DoorKinds.NONE.typeWord(DoorKinds.TARGET, "a")).isEqualTo("value");
    }

    @Test
    @DisplayName("Build order step 113: the door's own words for its values are every kind's; a door with none has none")
    void nouns() {
        assertThat(TestKinds.support().nouns()).contains("ticket", "orders", "payment", "money", "amount");
        assertThat(TestKinds.finance().nouns()).contains("company", "stock", "shares", "email", "address");
        assertThat(DoorKinds.NONE.nouns()).isEmpty();
    }

    @Test
    @DisplayName("A door whose kinds can't be read has none; a sign-in naming no app reads the default door's")
    void lookUp() {
        ValueKinds failing = new ValueKinds((tenant, door) -> {
            throw new IllegalStateException("store down");
        });
        assertThat(failing.forDoor("acme", "console")).isSameAs(DoorKinds.NONE);
        ValueKinds nulls = new ValueKinds((tenant, door) -> null);
        assertThat(nulls.forApp("acme", "console")).isSameAs(DoorKinds.NONE);
        ValueKinds byDoor = new ValueKinds((tenant, door) -> "console".equals(door) ? TestKinds.finance()
                : DoorKinds.NONE);
        assertThat(byDoor.forApp("acme", "console")).isSameAs(TestKinds.finance());
        assertThat(byDoor.forApp("acme", "other")).isSameAs(DoorKinds.NONE);
        assertThat(ValueKinds.always(TestKinds.finance()).forApp("acme", null)).isSameAs(TestKinds.finance());
    }

    @Test
    @DisplayName("The old one-shape setting is no longer read: the gateway says so once, at start")
    void retiredSetting() {
        ListAppender<ILoggingEvent> logs = new ListAppender<>();
        logs.start();
        Logger logger = (Logger) LoggerFactory.getLogger(ValueKinds.class);
        logger.addAppender(logs);
        try {
            ValueKinds kinds = ValueKinds.always(DoorKinds.NONE);
            kinds.noteRetiredSettings(new MockEnvironment());
            assertThat(logs.list).isEmpty();
            kinds.noteRetiredSettings(new MockEnvironment().withProperty(ValueKinds.RETIRED_TARGET_SHAPE,
                    "^[A-Z]{1,5}$"));
            assertThat(logs.list).singleElement().satisfies(e -> assertThat(e.getFormattedMessage()).isEqualTo(
                    "The setting ws.gateway.intent.capture.target-pattern is no longer read: each door reads what a "
                            + "request is about as the kind of value its config pack names"));
            kinds.noteRetiredSettings(null);
            assertThat(logs.list).hasSize(1);
        } finally {
            logger.detachAppender(logs);
        }
    }
}
