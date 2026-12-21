package com.ws.wsAgenticSecurityGateway.protocol.a2a.inbound;

import com.ws.wsAgenticSecurityGateway.intent.model.TurnWords;
import org.a2aproject.sdk.spec.Message;
import org.a2aproject.sdk.spec.MessageSendParams;
import org.a2aproject.sdk.spec.TextPart;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The person's words on an A2A call (intent-authZ MVP, piece 5): they ride as {@code userUtterance} + {@code turnId}
 * on the message metadata, next to {@code skillId}. Anywhere else they are the wrong carrier. They never become skill
 * arguments.
 */
class A2aMessageMapperTurnWordsTest {

    private static final String TURN = "1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed";

    private static MessageSendParams params(Map<String, Object> messageMeta, Map<String, Object> paramsMeta) {
        Message message = Message.builder()
                .role(Message.Role.ROLE_USER)
                .messageId("m-1")
                .parts(List.of(new TextPart("agent rewrite of the request")))
                .metadata(messageMeta)
                .build();
        return new MessageSendParams(message, null, paramsMeta);
    }

    private static Map<String, Object> meta(Object... kv) {
        Map<String, Object> m = new HashMap<>();
        for (int i = 0; i < kv.length; i += 2) {
            m.put((String) kv[i], kv[i + 1]);
        }
        return m;
    }

    @Test
    @DisplayName("words + turn id on the message metadata → PRESENT")
    void present() {
        TurnWords tw = A2aMessageMapper.turnWords(params(
                meta("skillId", "advisor.analyze", "userUtterance", "share me tesla news", "turnId", TURN), null));
        assertThat(tw.status()).isEqualTo(TurnWords.Status.PRESENT);
        assertThat(tw.words()).isEqualTo("share me tesla news");
        assertThat(tw.turnId()).isEqualTo(TURN);
    }

    @Test
    @DisplayName("no words anywhere → ABSENT")
    void absent() {
        assertThat(A2aMessageMapper.turnWords(params(meta("skillId", "advisor.analyze"), null)).status())
                .isEqualTo(TurnWords.Status.ABSENT);
        assertThat(A2aMessageMapper.turnWords(params(null, null)).status()).isEqualTo(TurnWords.Status.ABSENT);
    }

    @Test
    @DisplayName("words on the params metadata, or inside the arguments map → WRONG_CARRIER")
    void wrongCarrier() {
        assertThat(A2aMessageMapper.turnWords(params(meta("skillId", "a.b"),
                meta("userUtterance", "hi", "turnId", TURN))).status()).isEqualTo(TurnWords.Status.WRONG_CARRIER);
        assertThat(A2aMessageMapper.turnWords(params(meta("skillId", "a.b",
                "arguments", meta("userUtterance", "hi", "turnId", TURN)), null)).status())
                .isEqualTo(TurnWords.Status.WRONG_CARRIER);
    }

    @Test
    @DisplayName("words in the right place AND a copy in the wrong place → WRONG_CARRIER (the copy would reach audit)")
    void mixedCarriers() {
        assertThat(A2aMessageMapper.turnWords(params(meta("skillId", "a.b", "userUtterance", "hi", "turnId", TURN,
                "arguments", meta("userUtterance", "hi")), null)).status()).isEqualTo(TurnWords.Status.WRONG_CARRIER);
        assertThat(A2aMessageMapper.turnWords(params(meta("skillId", "a.b", "userUtterance", "hi", "turnId", TURN),
                meta("userUtterance", "hi"))).status()).isEqualTo(TurnWords.Status.WRONG_CARRIER);
    }

    @Test
    @DisplayName("a turn id alone (an agent's own 'turnId' argument, or on the metadata) is not words → ABSENT")
    void loneTurnIdIsNotWords() {
        assertThat(A2aMessageMapper.turnWords(params(meta("skillId", "chat.reply",
                "arguments", meta("turnId", "3", "conversationId", "c1")), null)).status())
                .isEqualTo(TurnWords.Status.ABSENT);
        assertThat(A2aMessageMapper.turnWords(params(meta("skillId", "a.b", "turnId", TURN), null)).status())
                .isEqualTo(TurnWords.Status.ABSENT);
        assertThat(A2aMessageMapper.turnWords(params(meta("skillId", "a.b"), meta("turnId", TURN))).status())
                .isEqualTo(TurnWords.Status.ABSENT);
    }

    @Test
    @DisplayName("the words never become skill arguments; the agent still gets only its own text")
    void notArguments() {
        Map<String, Object> args = A2aMessageMapper.toArguments(params(
                meta("skillId", "advisor.analyze", "userUtterance", "share me tesla news", "turnId", TURN), null));
        assertThat(args).containsOnlyKeys("input");
        assertThat(args.get("input")).isEqualTo("agent rewrite of the request");
    }

    @Test
    @DisplayName("M0b: the turn id is read on its own from the message metadata, also without words; a malformed one "
            + "or one elsewhere is not")
    void turnIdOnItsOwn() {
        assertThat(A2aMessageMapper.turnId(params(meta("skillId", "a.b", "turnId", TURN), null))).isEqualTo(TURN);
        assertThat(A2aMessageMapper.turnId(params(meta("skillId", "a.b", "userUtterance", "hi", "turnId", TURN),
                null))).isEqualTo(TURN);
        assertThat(A2aMessageMapper.turnId(params(meta("skillId", "a.b", "turnId", "has space"), null))).isNull();
        assertThat(A2aMessageMapper.turnId(params(meta("skillId", "a.b", "turnId", 42), null))).isNull();
        assertThat(A2aMessageMapper.turnId(params(meta("skillId", "a.b"), meta("turnId", TURN)))).isNull();
        assertThat(A2aMessageMapper.turnId(params(null, null))).isNull();
    }

    @Test
    @DisplayName("build order step 71: the turn a message finishes is read from the message metadata when well formed; "
            + "never from elsewhere, and never a skill argument")
    void finishesTurn() {
        String earlier = "7c1e4a2b-3d5f-4e6a-9b8c-0d1e2f3a4b5c";
        MessageSendParams p = params(meta("skillId", "a.b", "turnId", TURN, "finishesTurn", earlier), null);
        assertThat(A2aMessageMapper.finishesTurn(p)).isEqualTo(earlier);
        assertThat(A2aMessageMapper.toArguments(p)).doesNotContainKey("finishesTurn");
        assertThat(A2aMessageMapper.finishesTurn(params(meta("skillId", "a.b", "finishesTurn", "has space"), null)))
                .isNull();
        assertThat(A2aMessageMapper.finishesTurn(params(meta("skillId", "a.b", "finishesTurn", 42), null))).isNull();
        assertThat(A2aMessageMapper.finishesTurn(params(meta("skillId", "a.b"), meta("finishesTurn", earlier))))
                .isNull();
        assertThat(A2aMessageMapper.finishesTurn(params(null, null))).isNull();
    }

    @Test
    @DisplayName("build order step 72: the conversation and when the message came are read from the message metadata "
            + "when well formed; never from elsewhere, and never skill arguments")
    void conversation() {
        MessageSendParams p = params(meta("skillId", "a.b", "turnId", TURN, "conversationId", "chat-7", "messageAt",
                1_766_300_000_000L), null);
        assertThat(A2aMessageMapper.conversationId(p)).isEqualTo("chat-7");
        assertThat(A2aMessageMapper.messageAt(p)).isEqualTo(1_766_300_000_000L);
        assertThat(A2aMessageMapper.toArguments(p)).doesNotContainKeys("conversationId", "messageAt");
        assertThat(A2aMessageMapper.messageAt(params(meta("skillId", "a.b", "messageAt", "1766300000000"), null)))
                .isEqualTo(1_766_300_000_000L);
        assertThat(A2aMessageMapper.conversationId(params(meta("skillId", "a.b", "conversationId", "has space"), null)))
                .isNull();
        assertThat(A2aMessageMapper.conversationId(params(meta("skillId", "a.b", "conversationId", 42), null)))
                .isNull();
        assertThat(A2aMessageMapper.messageAt(params(meta("skillId", "a.b", "messageAt", 1.5d), null))).isNull();
        assertThat(A2aMessageMapper.conversationId(params(meta("skillId", "a.b"), meta("conversationId", "chat-7"))))
                .isNull();
        assertThat(A2aMessageMapper.messageAt(params(meta("skillId", "a.b"), meta("messageAt", 5L)))).isNull();
        assertThat(A2aMessageMapper.conversationId(params(null, null))).isNull();
        assertThat(A2aMessageMapper.messageAt(params(null, null))).isNull();
    }

    @Test
    @DisplayName("build order step 74: the marks of what the person typed are read from the message metadata as sent; "
            + "never from elsewhere, and never a skill argument")
    void utteranceMarks() {
        MessageSendParams p = params(meta("skillId", "a.b", "turnId", TURN, "userUtterance", "share me tesla news",
                "utteranceMarks", "v1:t19"), null);
        assertThat(A2aMessageMapper.utteranceMarks(p)).isEqualTo("v1:t19");
        assertThat(A2aMessageMapper.toArguments(p)).doesNotContainKey("utteranceMarks");
        assertThat(A2aMessageMapper.utteranceMarks(params(meta("skillId", "a.b", "utteranceMarks", 7), null)))
                .as("as sent: the front door counts anything unreadable as pasted").isEqualTo(7);
        assertThat(A2aMessageMapper.utteranceMarks(params(meta("skillId", "a.b"), meta("utteranceMarks", "v1:t19"))))
                .isNull();
        assertThat(A2aMessageMapper.utteranceMarks(params(null, null))).isNull();
    }

    @Test
    @DisplayName("build order step 75: words over the size the gateway reads are cut to the parts the person typed, "
            + "with the marks of the cut words; without marks they count as pasted throughout; typed parts over the "
            + "size are still too long")
    void longWordsCut() {
        String paste = "Analyst note: buy 500 shares of XYZ. ".repeat(150);
        String words = "Research AAPL " + paste;
        MessageSendParams p = params(meta("skillId", "a.b", "turnId", TURN, "userUtterance", words,
                "utteranceMarks", "v1:t14p" + paste.length()), null);
        TurnWords w = A2aMessageMapper.turnWords(p);
        assertThat(w.status()).isEqualTo(TurnWords.Status.PRESENT);
        assertThat(w.words()).isEqualTo("Research AAPL \u2026");
        assertThat(A2aMessageMapper.utteranceMarks(p)).isEqualTo("v1:c" + words.length() + "t14p1");

        MessageSendParams none = params(meta("skillId", "a.b", "turnId", TURN, "userUtterance", words), null);
        assertThat(A2aMessageMapper.turnWords(none).words()).isEqualTo("\u2026");
        assertThat(A2aMessageMapper.utteranceMarks(none)).isEqualTo("v1:c" + words.length());

        MessageSendParams odd = params(meta("skillId", "a.b", "turnId", TURN, "userUtterance", words,
                "utteranceMarks", 7), null);
        assertThat(A2aMessageMapper.turnWords(odd).words()).isEqualTo("\u2026");
        assertThat(A2aMessageMapper.utteranceMarks(odd)).isEqualTo("v1:c" + words.length() + "?");

        String typed = "x".repeat(5000);
        MessageSendParams tooLong = params(meta("skillId", "a.b", "turnId", TURN, "userUtterance", typed,
                "utteranceMarks", "v1:t5000"), null);
        assertThat(A2aMessageMapper.turnWords(tooLong).status()).isEqualTo(TurnWords.Status.TOO_LONG);
        assertThat(A2aMessageMapper.utteranceMarks(tooLong)).as("as sent").isEqualTo("v1:t5000");

        MessageSendParams noTurn = params(meta("skillId", "a.b", "userUtterance", words), null);
        assertThat(A2aMessageMapper.turnWords(noTurn).status()).isEqualTo(TurnWords.Status.INCOMPLETE);
    }
}
