package com.ws.wsAgenticSecurityGateway.intent.model;

import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Reading the person's words and the turn id off a call (intent-authZ MVP, piece 5). The words must arrive exactly
 * as typed (so their fingerprint matches across calls), at most 4 KB, as valid text, with a plain turn id. Anything
 * else is a named status, never an exception and never a guess.
 */
class TurnWordsTest {

    private static String b64(String s) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    private static final String TURN = "1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed";

    // ── MCP: headers ─────────────────────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("headers: base64url words + turn id → PRESENT, words decoded exactly (non-Latin text and new lines too)")
    void headersPresent() {
        String words = "share me tesla news — и цену\nplease ✓";
        TurnWords tw = TurnWords.fromHeaders(b64(words), TURN);
        assertThat(tw.status()).isEqualTo(TurnWords.Status.PRESENT);
        assertThat(tw.words()).isEqualTo(words);
        assertThat(tw.turnId()).isEqualTo(TURN);
    }

    @Test
    @DisplayName("headers: padded base64url is accepted too")
    void headersPadded() {
        String words = "ab";
        String padded = Base64.getUrlEncoder().encodeToString(words.getBytes(StandardCharsets.UTF_8));
        assertThat(padded).endsWith("=");
        assertThat(TurnWords.fromHeaders(padded, TURN).words()).isEqualTo(words);
    }

    @Test
    @DisplayName("headers: no words → ABSENT (a turn id alone is not words); words without a turn id → INCOMPLETE")
    void headersAbsentOrIncomplete() {
        assertThat(TurnWords.fromHeaders(null, null).status()).isEqualTo(TurnWords.Status.ABSENT);
        assertThat(TurnWords.fromHeaders(" ", "").status()).isEqualTo(TurnWords.Status.ABSENT);
        assertThat(TurnWords.fromHeaders(null, TURN).status()).isEqualTo(TurnWords.Status.ABSENT);
        assertThat(TurnWords.fromHeaders(b64("hi"), null).status()).isEqualTo(TurnWords.Status.INCOMPLETE);
    }

    @Test
    @DisplayName("headers: not base64url, or not valid UTF-8 → BAD_ENCODING")
    void headersBadEncoding() {
        assertThat(TurnWords.fromHeaders("not base64!!", TURN).status()).isEqualTo(TurnWords.Status.BAD_ENCODING);
        String badUtf8 = Base64.getUrlEncoder().withoutPadding().encodeToString(new byte[]{(byte) 0xC3, (byte) 0x28});
        assertThat(TurnWords.fromHeaders(badUtf8, TURN).status()).isEqualTo(TurnWords.Status.BAD_ENCODING);
    }

    @Test
    @DisplayName("words: 4096 bytes is fine, 4097 is TOO_LONG; blank words → BLANK")
    void sizeAndBlank() {
        assertThat(TurnWords.fromHeaders(b64("x".repeat(4096)), TURN).status()).isEqualTo(TurnWords.Status.PRESENT);
        assertThat(TurnWords.fromHeaders(b64("x".repeat(4097)), TURN).status()).isEqualTo(TurnWords.Status.TOO_LONG);
        assertThat(TurnWords.fromHeaders(b64("   "), TURN).status()).isEqualTo(TurnWords.Status.BLANK);
        assertThat(TurnWords.fromHeaders("A".repeat(20_000), TURN).status())
                .as("an oversized header is refused before decoding").isEqualTo(TurnWords.Status.TOO_LONG);
    }

    @Test
    @DisplayName("turn id: 1 to 64 plain visible characters; anything else → BAD_TURN_ID")
    void turnId() {
        assertThat(TurnWords.fromHeaders(b64("hi"), "t".repeat(64)).status()).isEqualTo(TurnWords.Status.PRESENT);
        assertThat(TurnWords.fromHeaders(b64("hi"), "t".repeat(65)).status()).isEqualTo(TurnWords.Status.BAD_TURN_ID);
        assertThat(TurnWords.fromHeaders(b64("hi"), "turn 1").status()).isEqualTo(TurnWords.Status.BAD_TURN_ID);
        assertThat(TurnWords.fromHeaders(b64("hi"), "türn").status()).isEqualTo(TurnWords.Status.BAD_TURN_ID);
    }

    // ── A2A: message metadata values ─────────────────────────────────────────────────────────────────

    @Test
    @DisplayName("A2A values: strings → PRESENT, words kept exactly")
    void valuesPresent() {
        TurnWords tw = TurnWords.fromValues("  share me tesla news  ", TURN);
        assertThat(tw.status()).isEqualTo(TurnWords.Status.PRESENT);
        assertThat(tw.words()).isEqualTo("  share me tesla news  ");
    }

    @Test
    @DisplayName("A2A values: not strings (a number, a map) → BAD_ENCODING / BAD_TURN_ID; no words → ABSENT")
    void valuesWrongTypes() {
        assertThat(TurnWords.fromValues(null, null).status()).isEqualTo(TurnWords.Status.ABSENT);
        assertThat(TurnWords.fromValues(null, TURN).status()).as("a turn id alone is not words")
                .isEqualTo(TurnWords.Status.ABSENT);
        assertThat(TurnWords.fromValues(42.0, TURN).status()).isEqualTo(TurnWords.Status.BAD_ENCODING);
        assertThat(TurnWords.fromValues("hi", 7.0).status()).isEqualTo(TurnWords.Status.BAD_TURN_ID);
        assertThat(TurnWords.fromValues("hi", null).status()).isEqualTo(TurnWords.Status.INCOMPLETE);
    }

    @Test
    @DisplayName("A2A values: text with a broken surrogate pair isn't valid text → BAD_ENCODING")
    void valuesLoneSurrogate() {
        assertThat(TurnWords.fromValues("lone \uD800 half", TURN).status()).isEqualTo(TurnWords.Status.BAD_ENCODING);
    }

    @Test
    @DisplayName("words never appear in toString (so a stray log line can't leak them)")
    void toStringHidesWords() {
        TurnWords tw = TurnWords.fromValues("my secret plan", TURN);
        assertThat(tw.toString()).doesNotContain("secret").contains("PRESENT");
    }

    @Test
    @DisplayName("build order step 72: a conversation id is short plain text the door chose; anything else is none")
    void conversationId() {
        for (String ok : List.of("chat-1", "7c1e4a2b-3d5f-4e6a-9b8c-0d1e2f3a4b5c", "a", "A.b_c:d-e", "x".repeat(64))) {
            assertThat(TurnWords.validConversationId(ok)).as(ok).isTrue();
        }
        for (String bad : java.util.Arrays.asList(null, "", " chat", "-chat", ".chat", "has space", "x".repeat(65),
                "chat/1", "chat\n", "caf\u00e9", "chat;drop")) {
            assertThat(TurnWords.validConversationId(bad)).as(String.valueOf(bad)).isFalse();
        }
    }

    @Test
    @DisplayName("build order step 72: when the message came is a whole number of milliseconds after 1970, as text or "
            + "a whole number; a fraction, a sign, a huge number or anything else is none, never rounded or wrapped")
    void messageAt() {
        assertThat(TurnWords.messageAt("1766300000000")).isEqualTo(1_766_300_000_000L);
        assertThat(TurnWords.messageAt(" 1766300000000 ")).isEqualTo(1_766_300_000_000L);
        assertThat(TurnWords.messageAt(1_766_300_000_000L)).isEqualTo(1_766_300_000_000L);
        assertThat(TurnWords.messageAt(42)).isEqualTo(42L);
        assertThat(TurnWords.messageAt(java.math.BigInteger.valueOf(7))).isEqualTo(7L);
        assertThat(TurnWords.messageAt("999999999999999")).isEqualTo(999_999_999_999_999L);
        for (Object bad : java.util.Arrays.asList(null, "", "0", 0, 0L, "-5", -5L, "+5", "1.5", 1.5d, 1.5f,
                new java.math.BigDecimal("1766300000000.7"), "1e12", "1000000000000000", "abc", true,
                java.math.BigInteger.TWO.pow(64).add(java.math.BigInteger.valueOf(5)), List.of(1))) {
            assertThat(TurnWords.messageAt(bad)).as(String.valueOf(bad)).isNull();
        }
    }

    @Test
    @DisplayName("build order step 75: words over the size are given to be cut only when they are valid text, and a "
            + "header only up to what a request's headers can carry")
    void longWords() {
        String words = "y".repeat(5000);
        assertThat(TurnWords.longHeaderWords(b64(words))).isEqualTo(words);
        assertThat(TurnWords.longHeaderWords(b64("y".repeat(4096)))).as("within the size").isNull();
        assertThat(TurnWords.longHeaderWords("A".repeat(20_000))).as("more than headers carry").isNull();
        assertThat(TurnWords.longHeaderWords("%%%")).isNull();
        assertThat(TurnWords.longHeaderWords(null)).isNull();
        String badUtf8 = java.util.Base64.getUrlEncoder().withoutPadding()
                .encodeToString(java.util.Arrays.copyOf(new byte[]{(byte) 0xC3, (byte) 0x28}, 5000));
        assertThat(TurnWords.longHeaderWords(badUtf8)).isNull();

        assertThat(TurnWords.longValueWords(words)).isEqualTo(words);
        assertThat(TurnWords.longValueWords("y".repeat(4096))).isNull();
        assertThat(TurnWords.longValueWords(7)).isNull();
        assertThat(TurnWords.longValueWords("y".repeat(4999) + "\uD800")).isNull();
        assertThat(TurnWords.longValueWords("y".repeat(TypedWords.MOST_CUT_FROM + 1))).as("over the most").isNull();
    }
}
