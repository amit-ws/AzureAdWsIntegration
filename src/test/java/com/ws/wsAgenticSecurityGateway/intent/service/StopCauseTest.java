package com.ws.wsAgenticSecurityGateway.intent.service;

import com.ws.wsAgenticSecurityGateway.intent.IntentProperties;
import com.ws.wsAgenticSecurityGateway.intent.capture.ReaderCauses;
import com.ws.wsAgenticSecurityGateway.intent.model.StoredHold;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Build order step 23: why a request was stopped, by one plain name, and the same words for it everywhere: a limit is
 * named with its number, a card keeps the limit in force when it was withdrawn, older cards still read, and no internal
 * code reaches a person's or an admin's words.
 */
class StopCauseTest {

    private static final StopCause.Withdrawn REPEAT_5 = new StopCause.Withdrawn(StopCause.REPEAT_LIMIT, 5);
    private static final StopCause.Withdrawn REFUSAL_50 = new StopCause.Withdrawn(StopCause.REFUSAL_LIMIT, 50);
    private static final StopCause.Withdrawn PERSON = new StopCause.Withdrawn(StopCause.PERSON, null);

    @Test
    @DisplayName("each stored stop code is one cause; anything else is none")
    void ofTask() {
        assertThat(StopCause.ofTask(TaskStore.STOP_LOOP)).isEqualTo(StopCause.REPEAT_LIMIT);
        assertThat(StopCause.ofTask(TaskStore.STOP_REFUSALS)).isEqualTo(StopCause.REFUSAL_LIMIT);
        assertThat(StopCause.ofTask(TaskStore.STOP_PERSON)).isEqualTo(StopCause.PERSON);
        assertThat(StopCause.ofTask(TaskStore.STOP_INTENT_OFF)).isEqualTo(StopCause.CHECKS_OFF);
        for (String other : new String[]{null, "", "repeat-limit", "LOOP", "loop ", "stopped", "REVOKED"}) {
            assertThat(StopCause.ofTask(other)).as(String.valueOf(other)).isNull();
        }
    }

    @Test
    @DisplayName("the plain names the screens get; checks off keeps the name step 19 gave it")
    void codes() {
        assertThat(Arrays.stream(StopCause.values()).map(StopCause::code))
                .containsExactly("repeat-limit", "refusal-limit", "person", "checks-off", "admin", "newer-message",
                        "replaced");
        assertThat(StopCause.CHECKS_OFF.code()).isEqualTo(ReaderCauses.CHECKS_OFF);
    }

    @Test
    @DisplayName("a limit is the one the gateway runs with; other causes have none")
    void limits() {
        IntentProperties p = new IntentProperties();
        p.setLoopCap(7);
        p.setRefusalCap(40);
        assertThat(StopCause.REPEAT_LIMIT.limit(p)).isEqualTo(7);
        assertThat(StopCause.REFUSAL_LIMIT.limit(p)).isEqualTo(40);
        assertThat(StopCause.PERSON.limit(p)).isNull();
        assertThat(StopCause.CHECKS_OFF.limit(p)).isNull();
        assertThat(StopCause.ADMIN.limit(p)).isNull();
        assertThat(StopCause.REPEAT_LIMIT.limit(null)).isNull();
    }

    @Test
    @DisplayName("a withdrawn card keeps the cause and the limit in force, and reads back the same; checks off keeps "
            + "the reason the card screens already read")
    void cardRoundTrip() {
        assertThat(StopCause.REPEAT_LIMIT.cardReason(5)).isEqualTo("repeat-limit:5");
        assertThat(StopCause.REFUSAL_LIMIT.cardReason(50)).isEqualTo("refusal-limit:50");
        assertThat(StopCause.REPEAT_LIMIT.cardReason(null)).isEqualTo("repeat-limit");
        assertThat(StopCause.PERSON.cardReason(3)).as("the person's Stop has no limit").isEqualTo("person");
        assertThat(StopCause.CHECKS_OFF.cardReason(null)).isEqualTo(StoredHold.WITHDRAWN_INTENT_OFF);
        assertThat(StopCause.ADMIN.cardReason(4)).as("an admin's End has no limit").isEqualTo("admin");
        assertThat(StopCause.ofCard("admin")).as("a card withdrawn because an admin ended its request")
                .isEqualTo(new StopCause.Withdrawn(StopCause.ADMIN, null, false));
        assertThat(StopCause.ofCard(StoredHold.WITHDRAWN_BY_ADMIN)).as("a card an admin withdrew on its own")
                .isEqualTo(new StopCause.Withdrawn(StopCause.ADMIN, null, true));
        assertThat(StopCause.ofTask(TaskStore.STOP_ADMIN)).isEqualTo(StopCause.ADMIN);
        for (StopCause c : StopCause.values()) {
            for (Integer limit : new Integer[]{null, 1, 5, 50, 1000}) {
                String kept = c.cardReason(limit);
                assertThat(kept.length()).as(kept).isLessThanOrEqualTo(256); // the card's reason column
                StopCause.Withdrawn back = StopCause.ofCard(kept);
                assertThat(back).as(kept).isNotNull();
                assertThat(back.cause()).as(kept).isEqualTo(c);
                boolean limited = c == StopCause.REPEAT_LIMIT || c == StopCause.REFUSAL_LIMIT;
                assertThat(back.limit()).as(kept).isEqualTo(limited ? limit : null);
            }
        }
    }

    @Test
    @DisplayName("cards withdrawn before step 23 kept sentences, which still read; anything malformed reads as no "
            + "cause, never a wrong number")
    void olderAndMalformedCards() {
        assertThat(StopCause.ofCard("the request was stopped: a step repeated too often"))
                .isEqualTo(new StopCause.Withdrawn(StopCause.REPEAT_LIMIT, null));
        assertThat(StopCause.ofCard("the request was stopped: too many steps were refused"))
                .isEqualTo(new StopCause.Withdrawn(StopCause.REFUSAL_LIMIT, null));
        assertThat(StopCause.ofCard("the person stopped this request"))
                .isEqualTo(new StopCause.Withdrawn(StopCause.PERSON, null));
        assertThat(StopCause.ofCard(StoredHold.WITHDRAWN_INTENT_OFF))
                .isEqualTo(new StopCause.Withdrawn(StopCause.CHECKS_OFF, null));
        for (String bad : new String[]{null, "", " ", "loop", "stopped", "the request was stopped", "checks-off",
                "repeat-limit:", "repeat-limit:x", "repeat-limit:0", "repeat-limit:-5", "repeat-limit:5:6",
                "repeat-limit:99999999999", "person:3", "checks-off:2", "REPEAT-LIMIT:5", "repeat-limit :5",
                "admin:3", "admin-withdrawn:2", "ADMIN", "administrator"}) {
            assertThat(StopCause.ofCard(bad)).as(String.valueOf(bad)).isNull();
        }
    }

    @Test
    @DisplayName("why, after \"because\": a limit with its number, or without one for an older record")
    void because() {
        assertThat(StopCause.REPEAT_LIMIT.because(5)).isEqualTo("the same call was tried more than 5 times");
        assertThat(StopCause.REPEAT_LIMIT.because(null)).isEqualTo("the same call was tried too many times");
        assertThat(StopCause.REFUSAL_LIMIT.because(50)).isEqualTo("50 of its steps were refused");
        assertThat(StopCause.REFUSAL_LIMIT.because(null)).isEqualTo("too many of its steps were refused");
        assertThat(StopCause.PERSON.because(null)).isEqualTo("the person stopped it");
        assertThat(StopCause.CHECKS_OFF.because(null)).isEqualTo("one of its steps ran while task checks were off");
        assertThat(StopCause.ADMIN.because(null)).isEqualTo("an administrator ended it");
    }

    @Test
    @DisplayName("step 13: an administrator's words in each place: the request ended, or one approval withdrawn")
    void adminWords() {
        StopCause.Withdrawn ended = new StopCause.Withdrawn(StopCause.ADMIN, null);
        StopCause.Withdrawn one = new StopCause.Withdrawn(StopCause.ADMIN, null, true);
        assertThat(StopCause.personCard(ended)).isEqualTo("An administrator ended this request. It won't run.");
        assertThat(StopCause.personCard(one)).isEqualTo("An administrator withdrew this approval. It won't run.");
        assertThat(StopCause.personAnswerRefused(ended))
                .isEqualTo("An administrator ended this request, so this won't run.");
        assertThat(StopCause.personAnswerRefused(one))
                .isEqualTo("An administrator withdrew this approval, so this won't run.");
        assertThat(StopCause.adminCard(ended))
                .isEqualTo("Withdrawn: an administrator ended the request while it waited.");
        assertThat(StopCause.adminCard(one)).isEqualTo("Withdrawn by an administrator.");
        assertThat(String.format(StopCause.agentReply(ended), "abc")).isEqualTo(
                "An administrator ended this request (ref abc). This action was not run and won't be.");
        assertThat(String.format(StopCause.agentReply(one), "abc"))
                .isEqualTo("An administrator withdrew this action (ref abc). It was not run and won't be.");
        assertThat(StopCause.ADMIN.stepReason(null)).isEqualTo("an administrator ended this request");
        assertThat(StopCause.recordLine(StopCause.ADMIN, null)).isEqualTo("The request was ended by an administrator");
        assertThat(StopCause.runLine(StopCause.ADMIN, null)).isEqualTo("Ended by an administrator");
    }

    @Test
    @DisplayName("each place's words: the person's card and answer, the admins' card, the agent's reply, the step, the "
            + "record and the run list")
    void words() {
        assertThat(StopCause.personCard(REPEAT_5))
                .isEqualTo("The request was stopped because the same call was tried more than 5 times. It won't run.");
        assertThat(StopCause.personCard(REFUSAL_50))
                .isEqualTo("The request was stopped because 50 of its steps were refused. It won't run.");
        assertThat(StopCause.personCard(PERSON)).isEqualTo("You stopped this request. It won't run.");
        assertThat(StopCause.personCard(null)).isEqualTo("The request was stopped. It won't run.");

        assertThat(StopCause.personAnswerRefused(REPEAT_5)).isEqualTo(
                "This request was stopped because the same call was tried more than 5 times, so this won't run.");
        assertThat(StopCause.personAnswerRefused(PERSON)).isEqualTo("You stopped this request, so this won't run.");
        assertThat(StopCause.personAnswerRefused(null)).isEqualTo(ApprovalService.STOPPED);

        assertThat(StopCause.adminCard(REFUSAL_50))
                .isEqualTo("Withdrawn: the request was stopped because 50 of its steps were refused.");
        assertThat(StopCause.adminCard(PERSON)).isEqualTo("Withdrawn: the person stopped the request while it waited.");
        assertThat(StopCause.adminCard(null)).isEqualTo("Withdrawn: the request was stopped while it waited.");

        assertThat(String.format(StopCause.agentReply(REPEAT_5), "abc")).isEqualTo("This request was stopped (ref abc) "
                + "because the same call was tried more than 5 times. This action was not run and won't be.");
        assertThat(StopCause.agentReply(null)).isEqualTo(HoldService.CANCELLED);

        assertThat(StopCause.REPEAT_LIMIT.stepReason(5))
                .isEqualTo("this request was stopped because the same call was tried more than 5 times");
        assertThat(StopCause.PERSON.stepReason(null)).isEqualTo("you stopped this request");

        assertThat(StopCause.recordLine(StopCause.REPEAT_LIMIT, 5))
                .isEqualTo("The request was stopped: the same call was tried more than 5 times");
        assertThat(StopCause.recordLine(StopCause.PERSON, null)).isEqualTo("The request was stopped by the person");
        assertThat(StopCause.recordLine(StopCause.CHECKS_OFF, null))
                .isEqualTo("The request was stopped: one of its steps ran while task checks were off");
        assertThat(StopCause.recordLine(null, 5)).isEqualTo("The request was stopped");

        assertThat(StopCause.runLine(StopCause.REFUSAL_LIMIT, 50)).isEqualTo("Stopped: 50 of its steps were refused");
        assertThat(StopCause.runLine(StopCause.PERSON, null)).isEqualTo("Stopped by the person");
        assertThat(StopCause.runLine(null, null)).isEqualTo("Stopped");
    }

    @Test
    @DisplayName("no internal code or stored reason reaches anyone's words")
    void noInternalCodes() {
        List<String> words = new ArrayList<>();
        List<StopCause.Withdrawn> all = new ArrayList<>(List.of(REPEAT_5, REFUSAL_50, PERSON));
        all.add(new StopCause.Withdrawn(StopCause.REPEAT_LIMIT, null));
        all.add(new StopCause.Withdrawn(StopCause.CHECKS_OFF, null));
        all.add(new StopCause.Withdrawn(StopCause.ADMIN, null));
        all.add(new StopCause.Withdrawn(StopCause.ADMIN, null, true));
        all.add(null);
        for (StopCause.Withdrawn w : all) {
            words.add(StopCause.personCard(w));
            words.add(StopCause.personAnswerRefused(w));
            words.add(StopCause.adminCard(w));
            words.add(StopCause.agentReply(w));
        }
        for (StopCause c : StopCause.values()) {
            for (Integer limit : new Integer[]{null, 5}) {
                words.add(c.because(limit));
                words.add(StopCause.recordLine(c, limit));
                words.add(StopCause.runLine(c, limit));
                if (c != StopCause.CHECKS_OFF) {
                    words.add(c.stepReason(limit));
                }
            }
        }
        for (String w : words) {
            // The stored codes that are plain English ("stopped by the person") may read as English; the names may not.
            for (String code : new String[]{"repeat-limit", "refusal-limit", "checks-off", "intent-off", "loop", "cap",
                    "null", "admin-withdrawn"}) {
                assertThat(w).as(w).doesNotContain(code);
            }
            assertThat(w).as(w).doesNotContain("—"); // no em dash in new words
        }
    }
}
