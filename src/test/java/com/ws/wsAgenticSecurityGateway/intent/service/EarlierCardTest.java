package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.kind.DoorKinds;
import com.ws.wsAgenticSecurityGateway.intent.kind.TestKinds;
import com.ws.wsAgenticSecurityGateway.intent.model.CaptureInfo;
import com.ws.wsAgenticSecurityGateway.intent.model.EarlierUse;
import com.ws.wsAgenticSecurityGateway.intent.model.EarlierValue;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCard;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldKind;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldStatus;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskEnvelope;
import com.ws.wsAgenticSecurityGateway.intent.model.TaskSpec;
import com.ws.wsAgenticSecurityGateway.intent.wording.FinanceWording;
import com.ws.wsAgenticSecurityGateway.intent.wording.Wording;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Build order step 113: what a card says about values that came from the person's earlier messages (each with how it got
 * there), and the question it asks when their words could mean more than one.
 */
class EarlierCardTest {

    private static final DoorKinds SUPPORT = TestKinds.support();
    private static final String REQUEST = "6f1c2a8e-3b7d-4c55-9a10-2e4b6d8f0a11";
    private static final long AT = 1_766_300_000L;

    private static EarlierValue typed(String value) {
        return new EarlierValue(value, REQUEST, AT);
    }

    private static EarlierValue back(String value, String through) {
        return new EarlierValue(value, REQUEST, AT, null, through);
    }

    private static EarlierValue sent(String to) {
        return new EarlierValue(to, REQUEST, AT, EarlierValue.RECIPIENT, null);
    }

    private static EarlierUse.Used at(int place) {
        return new EarlierUse.Used(place, null);
    }

    private static TaskEnvelope task(EarlierValue... earlier) {
        return new TaskEnvelope(1, REQUEST, "acme.example", new TaskEnvelope.Owner("sub", "idp", "app", null), "turn-1",
                "w", new TaskSpec(List.of(), List.of(), List.of(), List.of(), (CaptureInfo) null)
                .withEarlier(List.of(earlier)), AT, AT + 900);
    }

    @Test
    @DisplayName("each value is said the way it got there: who an earlier message asked to send to, what the person "
            + "named, what an answer brought back then, and what one brought back now for something they named then")
    void eachItsOwnWay() {
        List<EarlierValue> earlier = List.of(typed("ORD-55120"), typed("ORD-55121"), back("PAY-90311", "ORD-55120"),
                back("PAY-90312", "ORD-55120"), back("PAY-90314", "ORD-55121"), sent("ann@example.com"));
        assertThat(EarlierCard.lines(earlier, List.of(at(3), at(0), at(5), at(2), at(4), at(1),
                new EarlierUse.Used(1, "SUB-3001"), at(0)), Wording.NEUTRAL)).containsExactly(
                "Your message doesn't say who to send this to. An earlier message of yours asked to send to "
                        + "ann@example.com. Check this is who you mean.",
                "You named ORD-55120 and ORD-55121 in an earlier message, not in this one. Check this is what you mean.",
                "PAY-90312 and PAY-90311 came back when you asked about ORD-55120 in an earlier message. Check this is "
                        + "what you mean.",
                "PAY-90314 came back when you asked about ORD-55121 in an earlier message. Check this is what you mean.",
                "SUB-3001 came back for ORD-55121, which you named in an earlier message, not in this one. Check this is "
                        + "what you mean.");
        assertThat(EarlierCard.lines(earlier, List.of(), Wording.NEUTRAL)).isEmpty();
        assertThat(EarlierCard.lines(List.of(typed("TSLA")), List.of(at(0)), FinanceWording.get()))
                .as("the app's own words for what the person named").containsExactly("You named TSLA in an earlier "
                        + "message, not in this one. Check this is the company you mean.");
    }

    @Test
    @DisplayName("a card whose hold doesn't say what it uses goes by its own values: those the request has only from "
            + "earlier messages, in the card's order, each once, and never one that was only sent to")
    void byTheCardsValues() {
        TaskEnvelope t = task(typed("ORD-55120"), back("PAY-90311", "ORD-55120"), typed("T-10482"),
                sent("ann@example.com"));
        assertThat(EarlierCard.lines(t, Arrays.asList("t-10482", null, "PAY-90311", "ORD-55199", "ORD-55120",
                "T-10482"), SUPPORT, Wording.NEUTRAL)).containsExactly("You named T-10482 and ORD-55120 in an earlier "
                + "message, not in this one. Check this is what you mean.", "PAY-90311 came back when you asked about "
                + "ORD-55120 in an earlier message. Check this is what you mean.");
        assertThat(EarlierCard.lines(t, List.of("ann@example.com", "C-2001"), SUPPORT, Wording.NEUTRAL)).isEmpty();
        assertThat(EarlierCard.lines(t, null, SUPPORT, Wording.NEUTRAL)).isEmpty();
        assertThat(EarlierCard.lines(null, List.of("ORD-55120"), SUPPORT, Wording.NEUTRAL)).isEmpty();
        assertThat(EarlierCard.lines(task(), List.of("ORD-55120"), SUPPORT, Wording.NEUTRAL)).isEmpty();
        assertThat(EarlierCard.lines(t, List.of("ORD-55120"), null, Wording.NEUTRAL)).as("no kinds: written the same")
                .hasSize(1);
    }

    @Test
    @DisplayName("the question lists everything the person may mean, with how each got there and when; which one the step "
            + "uses, and what shows it, come apart")
    @SuppressWarnings("unchecked")
    void question() {
        List<EarlierValue> earlier = List.of(typed("ORD-55120"), back("PAY-90311", "ORD-55120"),
                back("PAY-90312", "ORD-55120"), sent("ann@example.com"), sent("bob@example.com"));
        Map<String, Object> then = Map.of("values", Map.of("payment_id", "PAY-90312"));
        Map<String, Object> q = EarlierCard.question(new EarlierUse.Pick(null, "payment", 2, List.of(1, 2)), earlier,
                then);
        String when = Instant.ofEpochSecond(AT).toString();
        assertThat(q).containsOnlyKeys("question", "why", "options", "held", "then")
                .containsEntry("question", "Which payment do you mean?")
                .containsEntry("why", "Your message doesn't say which, and more than one fits.")
                .containsEntry("held", "PAY-90312").containsEntry("then", then)
                .containsEntry("options", List.of(
                        Map.of("value", "PAY-90311", "note", "It came back when you asked about ORD-55120", "at", when),
                        Map.of("value", "PAY-90312", "note", "It came back when you asked about ORD-55120", "at",
                                when)));
        Map<String, Object> who = EarlierCard.question(new EarlierUse.Pick(EarlierValue.RECIPIENT, null, 4,
                List.of(3, 4)), earlier, then);
        assertThat(who).containsEntry("question", "Who do you mean?")
                .containsEntry("why", "Your message doesn't say who, and more than one fits.")
                .containsEntry("held", "bob@example.com");
        assertThat((List<Map<String, Object>>) who.get("options")).extracting(o -> o.get("note"))
                .containsOnly("An earlier message of yours asked to send to them");
        assertThat((List<Map<String, Object>>) EarlierCard.question(new EarlierUse.Pick(null, "order", 0,
                List.of(0, 2)), earlier, then).get("options")).extracting(o -> o.get("note"))
                .containsExactly("You named it in an earlier message", "It came back when you asked about ORD-55120");
        assertThat(EarlierCard.needed(new EarlierUse.Pick(null, "payment", 2, List.of(1, 2))))
                .isEqualTo("Pick which payment you mean first. Nothing was run.");
        assertThat(EarlierCard.needed(new EarlierUse.Pick(EarlierValue.RECIPIENT, null, 4, List.of(3, 4))))
                .isEqualTo("Pick who you mean first. Nothing was run.");
    }

    @Test
    @DisplayName("a pick is one of the choices, written the same or the same value of its kind; anything else is none")
    void placeOf() {
        List<EarlierValue> earlier = List.of(typed("ORD-55120"), typed("ORD-55121"), typed("ORD-55122"),
                sent("ann@example.com"), sent("bob@example.com"));
        EarlierUse.Pick orders = new EarlierUse.Pick(null, "order", 1, List.of(0, 1));
        assertThat(EarlierCard.placeOf(orders, earlier, "ORD-55121", SUPPORT)).isEqualTo(1);
        assertThat(EarlierCard.placeOf(orders, earlier, " ord-55120 ", SUPPORT)).isZero();
        for (String none : new String[]{null, "", "  ", "ORD-55122", "ORD-5512", "ORD-55120, ORD-55121", "1",
                "ORD-55120" + " ".repeat(ApprovalService.MAX_RETYPED) + "x"}) {
            assertThat(EarlierCard.placeOf(orders, earlier, none, SUPPORT)).as(String.valueOf(none)).isEqualTo(-1);
        }
        EarlierUse.Pick who = new EarlierUse.Pick(EarlierValue.RECIPIENT, null, 4, List.of(3, 4));
        assertThat(EarlierCard.placeOf(who, earlier, "ann@example.com", TestKinds.finance())).isEqualTo(3);
        assertThat(EarlierCard.placeOf(who, earlier, "ORD-55120", TestKinds.finance())).isEqualTo(-1);
        assertThat(EarlierCard.placeOf(orders, earlier, "ORD-55120", DoorKinds.NONE)).as("no kinds in force: written "
                + "the same").isZero();
    }

    @Test
    @DisplayName("a card relies on the request's own list only when every place its hold names is in it")
    void valuesOf() {
        TaskEnvelope t = task(typed("ORD-55120"), typed("ORD-55121"));
        EarlierUse asks = new EarlierUse(List.of(at(0)), new EarlierUse.Pick(null, "order", 0, List.of(0, 1)));
        assertThat(EarlierCard.valuesOf(asks, t)).containsExactly(typed("ORD-55120"), typed("ORD-55121"));
        assertThat(EarlierCard.valuesOf(asks, null)).isNull();
        assertThat(EarlierCard.valuesOf(null, t)).isNull();
        assertThat(EarlierCard.valuesOf(asks, task(typed("ORD-55120")))).as("an option past its end").isNull();
        assertThat(EarlierCard.valuesOf(new EarlierUse(List.of(at(0), at(2)), null), t)).as("a value past its end")
                .isNull();
    }

    private static StoredHold closed(HoldStatus status, String reason) {
        return new StoredHold(UUID.randomUUID(), HoldKind.CALL, HoldCard.CHANGE_NOT_CONFIRMED, status,
                UUID.randomUUID(), "mac", "tool", "acme.example", Instant.now(), null, reason);
    }

    @Test
    @DisplayName("a card closed for another value keeps only its place in the request's list; the value is read from "
            + "there, and a place that isn't in it gives none")
    void meant() {
        TaskEnvelope t = task(typed("ORD-55120"), typed("ORD-55121"));
        StoredHold other = closed(HoldStatus.REJECTED, StoredHold.pickedOther(1));
        assertThat(other.statusReason()).doesNotContain("ORD-");
        assertThat(other.pickedOther()).isEqualTo(1);
        assertThat(EarlierCard.meant(other, t)).isEqualTo("ORD-55121");
        assertThat(EarlierCard.meant(other, task(typed("ORD-55120")))).isNull();
        assertThat(EarlierCard.meant(other, null)).isNull();
        assertThat(EarlierCard.meant(null, t)).isNull();
        for (StoredHold not : List.of(closed(HoldStatus.REJECTED, "declined by the person"),
                closed(HoldStatus.REJECTED, null), closed(HoldStatus.REJECTED, "picked-other:"),
                closed(HoldStatus.REJECTED, "picked-other:-1"), closed(HoldStatus.REJECTED, "picked-other:ORD-55121"),
                closed(HoldStatus.REJECTED, "picked-other:99999999999"),
                closed(HoldStatus.CANCELLED, StoredHold.pickedOther(1)))) {
            assertThat(not.pickedOther()).as(String.valueOf(not.statusReason())).isEqualTo(-1);
            assertThat(EarlierCard.meant(not, t)).isNull();
        }
        assertThat(EarlierCard.another("ORD-55120", "ORD-55121")).isEqualTo("This was for ORD-55120, so it won't run. "
                + "Send your request again and name ORD-55121.");
    }
}
