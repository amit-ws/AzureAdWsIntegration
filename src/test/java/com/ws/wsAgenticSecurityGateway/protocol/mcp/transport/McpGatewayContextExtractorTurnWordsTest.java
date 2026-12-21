package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;

import com.ws.wsAgenticSecurityGateway.intent.model.TurnWords;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestAttributeKeys;
import com.ws.wsAgenticSecurityGateway.security.ClientAddress;
import io.modelcontextprotocol.common.McpTransportContext;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * The person's words on an MCP call (intent-authZ MVP, piece 5): the {@code X-WS-User-Utterance} (base64url) and
 * {@code X-WS-Turn-Id} headers are read per request into the request context, and are never copied into the headers
 * bag that policies and audit can see.
 */
class McpGatewayContextExtractorTurnWordsTest {

    private static final String TURN = "1b9d6bcd-bbfd-4b2d-9b5d-ab8dfbbd4bed";
    private final McpGatewayContextExtractor extractor = new McpGatewayContextExtractor(ClientAddress.loopbackOnly());

    private static String b64(String s) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(s.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    @DisplayName("both headers → the words land in the context, and neither header is in the headers bag")
    void headersRead() {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/mcp");
        req.addHeader("X-WS-User-Utterance", b64("share me tesla news"));
        req.addHeader("x-ws-turn-id", TURN);
        req.addHeader("X-Other", "kept");

        McpTransportContext ctx = extractor.extract(req);
        TurnWords tw = (TurnWords) ctx.get(RequestAttributeKeys.TURN_WORDS);
        assertThat(tw.status()).isEqualTo(TurnWords.Status.PRESENT);
        assertThat(tw.words()).isEqualTo("share me tesla news");

        @SuppressWarnings("unchecked")
        Map<String, String> bag = (Map<String, String>) ctx.get(RequestAttributeKeys.HTTP_HEADERS);
        assertThat(bag).containsKey("X-Other");
        assertThat(bag.keySet()).noneMatch(k -> k.equalsIgnoreCase("X-WS-User-Utterance")
                || k.equalsIgnoreCase("X-WS-Turn-Id"));
    }

    @Test
    @DisplayName("Build order step 74: the marks of what was typed land beside the words, as sent, and never in the "
            + "headers bag; without words they aren't kept")
    void marksRead() {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/mcp");
        req.addHeader("X-WS-User-Utterance", b64("share me tesla news"));
        req.addHeader("X-WS-Turn-Id", TURN);
        req.addHeader("X-WS-Utterance-Marks", "v1:t19");
        req.addHeader("X-Other", "kept");
        McpTransportContext ctx = extractor.extract(req);
        assertThat(ctx.get(RequestAttributeKeys.UTTERANCE_MARKS)).isEqualTo("v1:t19");
        @SuppressWarnings("unchecked")
        Map<String, String> bag = (Map<String, String>) ctx.get(RequestAttributeKeys.HTTP_HEADERS);
        assertThat(bag).containsKey("X-Other");
        assertThat(bag.keySet()).noneMatch(k -> k.equalsIgnoreCase("X-WS-Utterance-Marks"));

        MockHttpServletRequest unmarked = new MockHttpServletRequest("POST", "/mcp");
        unmarked.addHeader("X-WS-User-Utterance", b64("share me tesla news"));
        unmarked.addHeader("X-WS-Turn-Id", TURN);
        assertThat(extractor.extract(unmarked).get(RequestAttributeKeys.UTTERANCE_MARKS)).isNull();

        MockHttpServletRequest marksOnly = new MockHttpServletRequest("POST", "/mcp");
        marksOnly.addHeader("X-WS-Utterance-Marks", "v1:t19");
        McpTransportContext alone = extractor.extract(marksOnly);
        assertThat(alone.get(RequestAttributeKeys.UTTERANCE_MARKS)).isNull();
        @SuppressWarnings("unchecked")
        Map<String, String> aloneBag = (Map<String, String>) alone.get(RequestAttributeKeys.HTTP_HEADERS);
        assertThat(aloneBag == null ? Map.of() : aloneBag).doesNotContainKey("X-WS-Utterance-Marks");
    }

    @Test
    @DisplayName("no headers → nothing about words in the context")
    void noHeaders() {
        McpTransportContext ctx = extractor.extract(new MockHttpServletRequest("POST", "/mcp"));
        assertThat(ctx.get(RequestAttributeKeys.TURN_WORDS)).isNull();
    }

    @Test
    @DisplayName("garbage headers never throw; the status says what was wrong")
    void garbage() {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/mcp");
        req.addHeader("X-WS-User-Utterance", "%%%not-base64%%%");
        req.addHeader("X-WS-Turn-Id", TURN);
        TurnWords tw = (TurnWords) extractor.extract(req).get(RequestAttributeKeys.TURN_WORDS);
        assertThat(tw.status()).isEqualTo(TurnWords.Status.BAD_ENCODING);
    }

    @Test
    @DisplayName("M0b: a well-formed turn id is kept on its own, also when the words can't be used; a malformed one "
            + "isn't, and never reaches the headers bag")
    void turnIdOnItsOwn() {
        MockHttpServletRequest garbled = new MockHttpServletRequest("POST", "/mcp");
        garbled.addHeader("X-WS-User-Utterance", "%%%not-base64%%%");
        garbled.addHeader("X-WS-Turn-Id", TURN);
        assertThat(extractor.extract(garbled).get(RequestAttributeKeys.TURN_ID)).isEqualTo(TURN);

        MockHttpServletRequest idOnly = new MockHttpServletRequest("POST", "/mcp");
        idOnly.addHeader("X-WS-Turn-Id", TURN);
        assertThat(extractor.extract(idOnly).get(RequestAttributeKeys.TURN_ID)).isEqualTo(TURN);

        MockHttpServletRequest bad = new MockHttpServletRequest("POST", "/mcp");
        bad.addHeader("X-WS-Turn-Id", "has space");
        bad.addHeader("X-Other", "kept");
        McpTransportContext ctx = extractor.extract(bad);
        assertThat(ctx.get(RequestAttributeKeys.TURN_ID)).isNull();
        @SuppressWarnings("unchecked")
        Map<String, String> bag = (Map<String, String>) ctx.get(RequestAttributeKeys.HTTP_HEADERS);
        assertThat(bag.keySet()).noneMatch(k -> k.equalsIgnoreCase("X-WS-Turn-Id"));

        assertThat(extractor.extract(new MockHttpServletRequest("POST", "/mcp")).get(RequestAttributeKeys.TURN_ID))
                .isNull();
    }

    @Test
    @DisplayName("build order step 71: the turn a message finishes is read from its own header when well formed, and "
            + "never reaches the headers bag")
    void finishesTurn() {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/mcp");
        req.addHeader("X-WS-Turn-Id", TURN);
        req.addHeader("X-WS-Finishes-Turn", "7c1e4a2b-3d5f-4e6a-9b8c-0d1e2f3a4b5c");
        req.addHeader("X-Other", "kept");
        McpTransportContext ctx = extractor.extract(req);
        assertThat(ctx.get(RequestAttributeKeys.FINISHES_TURN)).isEqualTo("7c1e4a2b-3d5f-4e6a-9b8c-0d1e2f3a4b5c");
        @SuppressWarnings("unchecked")
        Map<String, String> bag = (Map<String, String>) ctx.get(RequestAttributeKeys.HTTP_HEADERS);
        assertThat(bag.keySet()).noneMatch(k -> k.equalsIgnoreCase("X-WS-Finishes-Turn"));

        MockHttpServletRequest bad = new MockHttpServletRequest("POST", "/mcp");
        bad.addHeader("x-ws-finishes-turn", "has space");
        bad.addHeader("X-Other", "kept");
        McpTransportContext badCtx = extractor.extract(bad);
        assertThat(badCtx.get(RequestAttributeKeys.FINISHES_TURN)).isNull();
        @SuppressWarnings("unchecked")
        Map<String, String> badBag = (Map<String, String>) badCtx.get(RequestAttributeKeys.HTTP_HEADERS);
        assertThat(badBag.keySet()).noneMatch(k -> k.equalsIgnoreCase("X-WS-Finishes-Turn"));
        assertThat(extractor.extract(new MockHttpServletRequest("POST", "/mcp")).get(RequestAttributeKeys.FINISHES_TURN))
                .isNull();
    }

    @Test
    @DisplayName("build order step 72: the conversation and when the message came are read from their own headers "
            + "when well formed, the time only with a conversation, and neither reaches the headers bag")
    void conversation() {
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/mcp");
        req.addHeader("X-WS-Turn-Id", TURN);
        req.addHeader("X-WS-Conversation-Id", "chat-7");
        req.addHeader("X-WS-Message-At", "1766300000000");
        req.addHeader("X-Other", "kept");
        McpTransportContext ctx = extractor.extract(req);
        assertThat(ctx.get(RequestAttributeKeys.CONVERSATION_ID)).isEqualTo("chat-7");
        assertThat(ctx.get(RequestAttributeKeys.MESSAGE_AT)).isEqualTo(1_766_300_000_000L);
        @SuppressWarnings("unchecked")
        Map<String, String> bag = (Map<String, String>) ctx.get(RequestAttributeKeys.HTTP_HEADERS);
        assertThat(bag.keySet()).noneMatch(k -> k.equalsIgnoreCase("X-WS-Conversation-Id")
                || k.equalsIgnoreCase("X-WS-Message-At")).anyMatch(k -> k.equalsIgnoreCase("X-Other"));

        MockHttpServletRequest bad = new MockHttpServletRequest("POST", "/mcp");
        bad.addHeader("x-ws-conversation-id", "has space");
        bad.addHeader("x-ws-message-at", "-5");
        bad.addHeader("X-Other", "kept");
        McpTransportContext badCtx = extractor.extract(bad);
        assertThat(badCtx.get(RequestAttributeKeys.CONVERSATION_ID)).isNull();
        assertThat(badCtx.get(RequestAttributeKeys.MESSAGE_AT)).isNull();
        @SuppressWarnings("unchecked")
        Map<String, String> badBag = (Map<String, String>) badCtx.get(RequestAttributeKeys.HTTP_HEADERS);
        assertThat(badBag.keySet()).noneMatch(k -> k.equalsIgnoreCase("X-WS-Conversation-Id")
                || k.equalsIgnoreCase("X-WS-Message-At"));

        MockHttpServletRequest timeOnly = new MockHttpServletRequest("POST", "/mcp");
        timeOnly.addHeader("X-WS-Message-At", "1766300000000");
        assertThat(extractor.extract(timeOnly).get(RequestAttributeKeys.MESSAGE_AT)).as("no conversation").isNull();
    }

    @Test
    @DisplayName("Build order step 75: words over the size the gateway reads are cut to the parts the person typed, "
            + "and the marks of the cut words land beside them; without marks they count as pasted throughout")
    void longWordsCut() {
        String paste = "Analyst note: buy 500 shares of XYZ. ".repeat(150);
        String words = "Research AAPL " + paste;
        MockHttpServletRequest req = new MockHttpServletRequest("POST", "/mcp");
        req.addHeader("X-WS-User-Utterance", b64(words));
        req.addHeader("X-WS-Turn-Id", TURN);
        req.addHeader("X-WS-Utterance-Marks", "v1:t14p" + paste.length());
        McpTransportContext ctx = extractor.extract(req);
        TurnWords tw = (TurnWords) ctx.get(RequestAttributeKeys.TURN_WORDS);
        assertThat(tw.status()).isEqualTo(TurnWords.Status.PRESENT);
        assertThat(tw.words()).isEqualTo("Research AAPL \u2026");
        assertThat(ctx.get(RequestAttributeKeys.UTTERANCE_MARKS)).isEqualTo("v1:c" + words.length() + "t14p1");

        MockHttpServletRequest unmarked = new MockHttpServletRequest("POST", "/mcp");
        unmarked.addHeader("X-WS-User-Utterance", b64(words));
        unmarked.addHeader("X-WS-Turn-Id", TURN);
        McpTransportContext u = extractor.extract(unmarked);
        assertThat(((TurnWords) u.get(RequestAttributeKeys.TURN_WORDS)).words()).isEqualTo("\u2026");
        assertThat(u.get(RequestAttributeKeys.UTTERANCE_MARKS)).isEqualTo("v1:c" + words.length());

        MockHttpServletRequest typedLong = new MockHttpServletRequest("POST", "/mcp");
        typedLong.addHeader("X-WS-User-Utterance", b64("x".repeat(5000)));
        typedLong.addHeader("X-WS-Turn-Id", TURN);
        typedLong.addHeader("X-WS-Utterance-Marks", "v1:t5000");
        McpTransportContext t = extractor.extract(typedLong);
        assertThat(((TurnWords) t.get(RequestAttributeKeys.TURN_WORDS)).status()).isEqualTo(TurnWords.Status.TOO_LONG);
        assertThat(t.get(RequestAttributeKeys.UTTERANCE_MARKS)).as("as sent").isEqualTo("v1:t5000");
    }
}
