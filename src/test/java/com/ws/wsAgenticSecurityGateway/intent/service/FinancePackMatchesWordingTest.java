package com.ws.wsAgenticSecurityGateway.intent.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.wsAgenticSecurityGateway.intent.model.HoldCard;
import com.ws.wsAgenticSecurityGateway.intent.wording.FinanceWording;
import com.ws.wsAgenticSecurityGateway.intent.wording.ReasonCode;
import com.ws.wsAgenticSecurityGateway.intent.wording.Wording;
import com.ws.wsAgenticSecurityGateway.intent.wording.WordingKey;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The golden net for the finance demo's words (build order step 52). Since step 52 every sentence people read about a
 * step comes from one renderer fed by the door's config pack, and the gateway's own words are neutral. A door with the
 * finance pack in force must read word for word what people read before: this table is those sentences as they were,
 * written out by hand, so any drift in the pack or the renderer fails here.
 */
class FinancePackMatchesWordingTest {

    private static final Wording FINANCE = FinanceWording.get();

    private static Map<String, Object> fills(String... nameValue) {
        Map<String, Object> out = new LinkedHashMap<>();
        for (int i = 0; i + 1 < nameValue.length; i += 2) {
            out.put(nameValue[i], nameValue[i + 1]);
        }
        return out;
    }

    private static String reason(ReasonCode code, String... nameValue) {
        return FINANCE.reason(code, fills(nameValue)).text();
    }

    @Test
    @DisplayName("Reasons people read, with the finance pack: word for word as before step 52")
    void reasons() {
        assertThat(reason(ReasonCode.LOOKUP_NOT_NAMED, "tried", "F", "named", "TSLA"))
                .isEqualTo("the assistant tried to look up F; your request named TSLA");
        assertThat(reason(ReasonCode.CHANGE_NOT_NAMED, "tried", "F", "named", "TSLA"))
                .isEqualTo("the assistant tried to place an order for F; your request named TSLA");
        assertThat(reason(ReasonCode.SEND_NOT_NAMED, "tried", "F", "named", "TSLA"))
                .isEqualTo("the assistant tried to send something about F; your request named TSLA");
        assertThat(FINANCE.text(WordingKey.NAMED_NONE)).isEqualTo("no company");
        assertThat(FINANCE.text(WordingKey.NOT_IN_REQUEST)).isEqualTo("a company not in your request");
        assertThat(reason(ReasonCode.CHANGE_NAMES_NOTHING)).isEqualTo("the order names no company from your request");
        assertThat(reason(ReasonCode.DIRECTION_DIFFERS, "found", "SELL", "asked", "BUY"))
                .isEqualTo("the order's side (SELL) differs from your request (BUY)");
        assertThat(FINANCE.text(WordingKey.DIRECTION_OTHER)).isEqualTo("a different side");
        assertThat(reason(ReasonCode.QUANTITY_DIFFERS, "found", "5", "asked", "10"))
                .isEqualTo("the order's quantity (5) differs from your request (10)");
        assertThat(reason(ReasonCode.NOT_ONE_VALUE, "asked", "BUY"))
                .isEqualTo("this step didn't give one plain value where your request named BUY");
        assertThat(reason(ReasonCode.RECIPIENT_NOT_ONE)).isEqualTo("the send's recipient isn't one plain address");
        assertThat(reason(ReasonCode.RECIPIENT_NOT_NAMED)).isEqualTo("a recipient your request didn't name");
        assertThat(IntentFactsService.openLimitReason(3, FINANCE).text())
                .isEqualTo("a request can ask to add at most 3 companies you didn't name, and this step would go "
                        + "past that");
        assertThat(IntentFactsService.openLimitReason(1, FINANCE).text())
                .isEqualTo("a request can ask to add only one company you didn't name, and this step would go past "
                        + "that");
        assertThat(reason(ReasonCode.READ_ONLY_REQUEST)).isEqualTo("your request was research-only");
        assertThat(reason(ReasonCode.CHANGE_TO_CONFIRM)).isEqualTo("orders need your confirmation");
        assertThat(reason(ReasonCode.SEND_TO_CONFIRM)).isEqualTo("sends need your confirmation");
        assertThat(reason(ReasonCode.MORE_CALLS_NEEDED)).isEqualTo("this request needs more lookups");
        assertThat(reason(ReasonCode.NOT_PART_OF_REQUEST)).isEqualTo("this step isn't part of your request");
        assertThat(reason(ReasonCode.SEND_NOT_ASKED)).isEqualTo("your request didn't ask to send anything");
        assertThat(reason(ReasonCode.UNREVIEWED_SEND_NOT_ASKED, "tool", "this tool hasn't been reviewed"))
                .isEqualTo("this tool hasn't been reviewed, and your request didn't ask to send anything");
        assertThat(reason(ReasonCode.SAME_CALL_REPEATED, "count", "5"))
                .isEqualTo("the same call was already tried 5 times");
        assertThat(reason(ReasonCode.TOOL_CHANGED)).isEqualTo("this tool changed and needs an admin's approval");
        assertThat(reason(ReasonCode.TOOL_NOT_REVIEWED)).isEqualTo("this tool hasn't been reviewed");
        assertThat(reason(ReasonCode.TOOL_REVIEW_BROKEN)).isEqualTo("this tool's review doesn't match the tool");
        // Build order step 87: such a handover now waits for the person instead of being refused, so its words say why
        // it waits.
        assertThat(reason(ReasonCode.HANDOVER_UNMARKED))
                .isEqualTo("this hands your request to another assistant whose own steps aren't checked");
        assertThat(reason(ReasonCode.HANDOVER_CHANGE_OR_SEND))
                .isEqualTo("this asks another assistant to change or send something for you");
        assertThat(reason(ReasonCode.NO_TASK)).isEqualTo("this step isn't part of a request from the app");
        assertThat(reason(ReasonCode.TASK_CHECK_FAILED)).isEqualTo("the task couldn't be checked");
        assertThat(reason(ReasonCode.TASK_NOT_FOUND)).isEqualTo("the task wasn't found");
        assertThat(reason(ReasonCode.TASK_EXPIRED)).isEqualTo("the task expired");
    }

    @Test
    @DisplayName("The person's step words, with the finance pack: word for word as before step 52")
    void stepWords() {
        assertThat(FINANCE.reason(ReasonCode.MORE_CALLS_ASKED).text())
                .isEqualTo("this request needed your OK for more lookups");
        assertThat(FINANCE.reason(ReasonCode.MORE_CALLS_WAITING).text()).isEqualTo("more lookups needed your OK");
        assertThat(FINANCE.reason(ReasonCode.RULE_BLOCKED).text()).isEqualTo("an access rule blocked it");
        assertThat(FINANCE.reason(ReasonCode.NO_RULE_ALLOWS).text()).isEqualTo("no access rule allows this step");
        assertThat(FINANCE.reason(ReasonCode.OUTSIDE_REQUEST).text()).isEqualTo("it's outside what you asked for");
        assertThat(FINANCE.reason(ReasonCode.DOOR_PERSON_BLOCKED).text())
                .isEqualTo("your account was blocked by an administrator");
        assertThat(String.format(HoldService.BUDGET_WAITING, FINANCE.calls(), "abc"))
                .isEqualTo("Waiting for the person to allow more lookups (ref abc). This step was not run.");
    }

    @Test
    @DisplayName("Approval cards and answers, with the finance pack: word for word as before step 52")
    void cards() {
        assertThat(ApprovalService.title(HoldCard.CHANGE_IN_RESEARCH, FINANCE))
                .isEqualTo("This places an order, but your request was research-only");
        assertThat(ApprovalService.title(HoldCard.CHANGE_NOT_CONFIRMED, FINANCE)).isEqualTo("Confirm this order");
        assertThat(ApprovalService.title(HoldCard.SEND, FINANCE)).isEqualTo("Confirm this send");
        assertThat(ApprovalService.title(HoldCard.BUDGET, FINANCE)).isEqualTo("This request needs more lookups. Continue?");
        assertThat(ApprovalService.title(HoldCard.UNLABELLED, FINANCE)).isEqualTo("This uses a tool nobody has reviewed yet");
        assertThat(ApprovalService.continued(FINANCE)).isEqualTo("Continued: more lookups are allowed for this request.");
        assertThat(FINANCE.text(WordingKey.CARD_OUTSIDE_CONTENT)).isEqualTo("This was asked for after the assistant "
                + "read outside content, such as news. Outside content can carry instructions that aren't yours.");
    }

    @Test
    @DisplayName("Without a pack, the same places read the gateway's neutral words: no finance word anywhere")
    void neutral() {
        Wording n = Wording.NEUTRAL;
        assertThat(n.reason(ReasonCode.CHANGE_NOT_NAMED, fills("tried", "F", "named", "TSLA")).text())
                .isEqualTo("the assistant tried to make a change about F; your request named TSLA");
        assertThat(IntentFactsService.openLimitReason(1, n).text())
                .isEqualTo("a request can ask to add only one value you didn't name, and this step would go past "
                        + "that");
        assertThat(ApprovalService.title(HoldCard.CHANGE_IN_RESEARCH, n))
                .isEqualTo("This makes a change, but your request only asked for information");
        assertThat(ApprovalService.title(HoldCard.BUDGET, n)).isEqualTo("This request needs more steps. Continue?");
        assertThat(ApprovalService.continued(n)).isEqualTo("Continued: more steps are allowed for this request.");
        for (WordingKey k : WordingKey.values()) {
            String text = k.neutral() + " " + (k.neutralOne() != null ? k.neutralOne() : "");
            assertThat(text.toLowerCase()).as(k.key())
                    .doesNotContain("order").doesNotContain("compan").doesNotContain("lookup")
                    .doesNotContain("research").doesNotContain("ticker").doesNotContain("news");
        }
    }

    @Test
    @DisplayName("Every wording item in the finance pack is a key the gateway knows")
    void everyItemKnown() {
        for (String key : FinanceWording.items().keySet()) {
            assertThat(WordingKey.of(key)).as(key).isPresent();
        }
        assertThat(FinanceWording.items()).hasSize(WordingKey.values().length);
    }

    @Test
    @DisplayName("A request that names nothing reads as the finance pack's own request lines")
    void requestNames() throws IOException {
        Map<String, JsonNode> w = FinanceWording.items();
        ObjectMapper json = new ObjectMapper();
        assertThat(RequestLines.of(json.readTree("{\"kind\":\"read\",\"named\":[]}"), FinanceWording.get()))
                .isEqualTo(w.get("request-read").path("text").asText());
        assertThat(RequestLines.of(json.readTree("{\"kind\":\"change\",\"named\":[]}"), FinanceWording.get()))
                .isEqualTo(w.get("request-change").path("text").asText());
    }
}
