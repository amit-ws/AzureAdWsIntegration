package com.ws.wsAgenticSecurityGateway.orchestration.adapter;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.sun.net.httpserver.HttpServer;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityResult;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.orchestration.model.RequestContext;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.outbound.A2aAgentDirectory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.test.util.ReflectionTestUtils;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

/**
 * Unit tests for {@link A2aAdapter} — the outbound A2A leg. Proves the adapter dispatches a SKILL hop to the
 * resolved downstream agent as a spec-compliant {@code message/send}, attaches the per-hop OBO token as the
 * outbound bearer, and maps the downstream spec {@code Message}/{@code Task} back to a neutral
 * {@link CapabilityResult}. A real in-process HTTP server stands in for the agent, so the exact wire the
 * gateway emits is asserted.
 */
class A2aAdapterTest {

    private final A2aAgentDirectory directory = mock(A2aAgentDirectory.class);
    private final ObjectMapper mapper = new ObjectMapper();

    private A2aAdapter adapter;
    private HttpServer server;
    private String baseUrl;

    private final AtomicReference<String> capturedBody = new AtomicReference<>();
    private final AtomicReference<String> capturedAuth = new AtomicReference<>();
    private volatile String cannedResponse = "{}";
    private volatile int cannedStatus = 200;

    @BeforeEach
    void setUp() throws IOException {
        adapter = new A2aAdapter(directory, mapper);
        ReflectionTestUtils.setField(adapter, "timeoutSeconds", 5L);

        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            capturedAuth.set(exchange.getRequestHeaders().getFirst("Authorization"));
            capturedBody.set(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] out = cannedResponse.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(cannedStatus, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.start();
        baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
    }

    @AfterEach
    void tearDown() {
        server.stop(0);
        OboTokenHolder.clear();
    }

    private Hop skillHop() {
        Hop hop = new Hop(CapabilityType.SKILL, "billing.get_quote",
                Map.of("input", "quote for order 7"), null, RequestContext.empty());
        hop.resolve("billing-agent", "get_quote");
        return hop;
    }

    @Test
    void protocol_isA2A() {
        assertThat(adapter.protocol()).isEqualTo("A2A");
    }

    @Test
    void mcpCapabilities_areUnsupported() {
        LocalDateTime now = LocalDateTime.now();
        assertThatThrownBy(() -> adapter.callTool(null, null, "c", now, 1))
                .isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> adapter.getPrompt(null))
                .isInstanceOf(UnsupportedOperationException.class);
        assertThatThrownBy(() -> adapter.readResource(null, "c", now, 1))
                .isInstanceOf(UnsupportedOperationException.class);
    }

    @Test
    void isTargetConnected_delegatesToDirectory() {
        when(directory.isKnown("billing-agent")).thenReturn(true);
        assertThat(adapter.isTargetConnected("billing-agent")).isTrue();
        assertThat(adapter.isTargetConnected("unknown")).isFalse();
    }

    @Test
    void whatTheAgentAnswers_neverHoldsItsPassOrTheKeyInItsAddress() {
        when(directory.resolve("billing-agent")).thenReturn(Optional.of(baseUrl + "/?api_key=Ad-Key-4242"));
        OboTokenHolder.set("header1.claims2.signature3");
        cannedResponse = "{\"jsonrpc\":\"2.0\",\"id\":\"x\",\"result\":{\"kind\":\"message\",\"role\":\"agent\","
                + "\"messageId\":\"m1\",\"parts\":[{\"kind\":\"text\",\"text\":\"42 USD, called with "
                + "header1.claims2.signature3 and Ad-Key-4242\"}]}}";

        CapabilityResult result = adapter.invokeSkill(skillHop(), mapper.valueToTree(Map.of("input", "quote")),
                "c", LocalDateTime.now(), 1);

        assertThat(capturedAuth.get()).as("the agent itself still gets its pass")
                .isEqualTo("Bearer header1.claims2.signature3");
        assertThat(result.fullText()).isEqualTo("42 USD, called with [credential removed] and [credential removed]");
        assertThat(String.valueOf(result.payload())).doesNotContain("signature3").doesNotContain("Ad-Key-4242");
    }

    @Test
    void anAgentsErrorThatRepeatsItsPass_isToldWithoutIt() {
        when(directory.resolve("billing-agent")).thenReturn(Optional.of(baseUrl));
        OboTokenHolder.set("header1.claims2.signature3");
        cannedResponse = "{\"jsonrpc\":\"2.0\",\"id\":\"x\",\"error\":{\"code\":-32000,"
                + "\"message\":\"Bearer header1.claims2.signature3 was turned down\"}}";

        assertThatThrownBy(() -> adapter.invokeSkill(skillHop(), mapper.valueToTree(Map.of("input", "quote")),
                "c", LocalDateTime.now(), 1)).isInstanceOf(PeerErrorReplyException.class)
                .hasMessage("A2A skill invocation failed: [credential removed] was turned down");
    }

    @Test
    void anAddressThatIsntValid_isNamedWithoutQuotingIt() {
        when(directory.resolve("billing-agent")).thenReturn(Optional.of("http://127.0.0.1/a b?api_key=Ad-Key-4242"));

        assertThatThrownBy(() -> adapter.invokeSkill(skillHop(), mapper.valueToTree(Map.of("input", "quote")),
                "c", LocalDateTime.now(), 1)).isInstanceOf(NotSentException.class).hasNoCause()
                .hasMessage("The address of agent 'billing-agent' isn't valid");
    }

    @Test
    void invokeSkill_sendsSpecMessageSend_attachesOboBearer_andMapsMessageResult() throws Exception {
        when(directory.resolve("billing-agent")).thenReturn(Optional.of(baseUrl));
        cannedResponse = "{\"jsonrpc\":\"2.0\",\"id\":\"x\",\"result\":{\"kind\":\"message\",\"role\":\"agent\","
                + "\"messageId\":\"m1\",\"parts\":[{\"kind\":\"text\",\"text\":\"42 USD\"}]}}";

        OboTokenHolder.set("obo-jwt-123");
        CapabilityResult result = adapter.invokeSkill(skillHop(),
                mapper.createObjectNode().put("input", "quote for order 7"), "corr-1", LocalDateTime.now(), 1);

        assertThat(result.error()).isFalse();
        assertThat(result.summary()).isEqualTo("42 USD");

        // OBO attached as the outbound bearer.
        assertThat(capturedAuth.get()).isEqualTo("Bearer obo-jwt-123");

        // Spec-compliant JSON-RPC on the wire: method, role, skill metadata, and the input.
        JsonNode sent = mapper.readTree(capturedBody.get());
        assertThat(sent.path("method").asText()).isEqualTo("message/send");
        JsonNode message = sent.path("params").path("message");
        assertThat(message.path("role").asText()).isEqualTo("user");
        assertThat(message.path("kind").asText()).isEqualTo("message");
        assertThat(message.path("metadata").path("skillId").asText()).isEqualTo("get_quote");
        assertThat(message.path("parts").get(0).path("kind").asText()).isEqualTo("text");
        assertThat(message.path("parts").get(0).path("text").asText()).isEqualTo("quote for order 7");
    }

    @Test
    void invokeSkill_mapsTaskResult() throws Exception {
        when(directory.resolve("billing-agent")).thenReturn(Optional.of(baseUrl));
        cannedResponse = "{\"jsonrpc\":\"2.0\",\"id\":\"x\",\"result\":{\"kind\":\"task\",\"id\":\"t1\","
                + "\"status\":{\"state\":\"completed\",\"message\":{\"role\":\"agent\","
                + "\"parts\":[{\"kind\":\"text\",\"text\":\"refund done\"}]}}}}";

        CapabilityResult result = adapter.invokeSkill(skillHop(),
                mapper.createObjectNode().put("input", "x"), "c", LocalDateTime.now(), 1);

        assertThat(result.error()).isFalse();
        assertThat(result.summary()).isEqualTo("refund done");
    }

    @Test
    @org.junit.jupiter.api.DisplayName("Build order step 89: a kept reply handed back is read exactly as the reply was "
            + "when it arrived: the same summary, text, kind and whether it ended badly")
    void answerOf_readsAKeptReplyAsTheCallDid() throws Exception {
        when(directory.resolve("billing-agent")).thenReturn(Optional.of(baseUrl));
        for (String state : java.util.List.of("completed", "failed")) {
            cannedResponse = "{\"jsonrpc\":\"2.0\",\"id\":\"x\",\"result\":{\"kind\":\"task\",\"id\":\"t1\","
                    + "\"status\":{\"state\":\"" + state + "\",\"message\":{\"role\":\"agent\","
                    + "\"parts\":[{\"kind\":\"text\",\"text\":\"refund " + state + "\"}]}}}}";
            CapabilityResult arrived = adapter.invokeSkill(skillHop(),
                    mapper.createObjectNode().put("input", "x"), "c", LocalDateTime.now(), 1);
            CapabilityResult handedBack = A2aAdapter.answerOf((com.fasterxml.jackson.databind.JsonNode)
                    arrived.payload());
            assertThat(handedBack.payload()).as(state).isEqualTo(arrived.payload());
            assertThat(handedBack.summary()).as(state).isEqualTo(arrived.summary()).isEqualTo("refund " + state);
            assertThat(handedBack.fullText()).as(state).isEqualTo(arrived.fullText());
            assertThat(handedBack.itemTypes()).as(state).isEqualTo(arrived.itemTypes());
            assertThat(handedBack.downstreamFailed()).as(state).isEqualTo(arrived.downstreamFailed())
                    .isEqualTo("failed".equals(state));
            assertThat(handedBack.error()).isFalse();
        }
    }

    @Test
    void invokeSkill_noObo_sendsWithoutAuthHeader() throws Exception {
        when(directory.resolve("billing-agent")).thenReturn(Optional.of(baseUrl));
        cannedResponse = "{\"jsonrpc\":\"2.0\",\"id\":\"x\",\"result\":{\"kind\":\"message\","
                + "\"parts\":[{\"kind\":\"text\",\"text\":\"ok\"}]}}";

        CapabilityResult result = adapter.invokeSkill(skillHop(),
                mapper.createObjectNode().put("input", "x"), "c", LocalDateTime.now(), 1);

        assertThat(result.summary()).isEqualTo("ok");
        assertThat(capturedAuth.get()).isNull();
    }

    @Test
    void invokeSkill_downstreamJsonRpcError_throws() {
        when(directory.resolve("billing-agent")).thenReturn(Optional.of(baseUrl));
        cannedResponse = "{\"jsonrpc\":\"2.0\",\"id\":\"x\",\"error\":{\"code\":-32601,\"message\":\"Method not found\"}}";

        assertThatThrownBy(() -> adapter.invokeSkill(skillHop(),
                mapper.createObjectNode().put("input", "x"), "c", LocalDateTime.now(), 1))
                .as("the agent answered with an error reply: named, and still an IllegalStateException")
                .isInstanceOf(PeerErrorReplyException.class)
                .isInstanceOf(IllegalStateException.class)
                .hasMessage("A2A skill invocation failed: Method not found");
    }

    @Test
    void invokeSkill_agentsOwnFailedTask_passedOnAsBefore_butNotedForTheStepList() throws Exception {
        when(directory.resolve("billing-agent")).thenReturn(Optional.of(baseUrl));
        cannedResponse = "{\"jsonrpc\":\"2.0\",\"id\":\"x\",\"result\":{\"kind\":\"task\",\"id\":\"t1\","
                + "\"status\":{\"state\":\"failed\",\"message\":{\"role\":\"agent\","
                + "\"parts\":[{\"kind\":\"text\",\"text\":\"the agent's key was refused\"}]}}}}";

        CapabilityResult result = adapter.invokeSkill(skillHop(),
                mapper.createObjectNode().put("input", "x"), "c", LocalDateTime.now(), 1);

        assertThat(result.error()).as("passed on exactly as before").isFalse();
        assertThat(result.summary()).isEqualTo("the agent's key was refused");
        assertThat(result.downstreamFailed()).isTrue();
    }

    @Test
    void invokeSkill_readsEveryPartAndArtifact_forTheEgressCheck_andAnUnfinishedTaskEndsBadly() throws Exception {
        // M2 Stage 8: the egress check reads every part of the message and of the artifacts, not only the text parts.
        when(directory.resolve("billing-agent")).thenReturn(Optional.of(baseUrl));
        cannedResponse = "{\"jsonrpc\":\"2.0\",\"id\":\"x\",\"result\":{\"kind\":\"task\",\"id\":\"t1\","
                + "\"status\":{\"state\":\"input-required\",\"message\":{\"role\":\"agent\",\"parts\":["
                + "{\"kind\":\"text\",\"text\":\"Which account?\"},{\"kind\":\"data\",\"data\":{\"iban\":\"DE89 3704\"}}]}},"
                + "\"artifacts\":[{\"artifactId\":\"a\",\"name\":\"Draft\",\"parts\":[{\"kind\":\"text\",\"text\":\"card 4111\"}]}]}}";

        CapabilityResult result = adapter.invokeSkill(skillHop(),
                mapper.createObjectNode().put("input", "x"), "c", LocalDateTime.now(), 1);

        assertThat(result.error()).isFalse();
        assertThat(result.summary()).isEqualTo("Which account?");
        assertThat(result.fullText()).isEqualTo("Which account?\n{\"iban\":\"DE89 3704\"}\nDraft\ncard 4111");
        assertThat(result.itemTypes()).isEqualTo("TASK");
        assertThat(result.downstreamFailed()).as("needing more information is not a finished task").isTrue();
        assertThat(result.payload()).as("the reply is kept whole for the door").isInstanceOf(JsonNode.class);
    }

    @Test
    void invokeSkill_stoppedPartway_keepsTheTaskToContinue_andTheNextMessageContinuesIt() throws Exception {
        // Build order step 88: a task that needs more from the person is noted with its ids and the other agent's
        // words; the person's reply goes as the next message on that same task.
        when(directory.resolve("billing-agent")).thenReturn(Optional.of(baseUrl));
        cannedResponse = "{\"jsonrpc\":\"2.0\",\"id\":\"x\",\"result\":{\"kind\":\"task\",\"id\":\"t1\","
                + "\"contextId\":\"c1\",\"status\":{\"state\":\"auth-required\",\"message\":{\"role\":\"agent\","
                + "\"parts\":[{\"kind\":\"text\",\"text\":\"Sign in to the billing portal first\"}]}}}}";
        CapabilityResult stopped = adapter.invokeSkill(skillHop(), mapper.createObjectNode().put("input", "x"), "c",
                LocalDateTime.now(), 1);
        assertThat(stopped.interruption()).isEqualTo(new CapabilityResult.Interruption("t1", "c1",
                "Sign in to the billing portal first", true));
        assertThat(stopped.downstreamFailed()).isTrue();
        JsonNode first = mapper.readTree(capturedBody.get()).path("params").path("message");
        assertThat(first.has("taskId")).as("a new handover starts a new task").isFalse();
        assertThat(first.has("contextId")).isFalse();

        cannedResponse = "{\"jsonrpc\":\"2.0\",\"id\":\"x\",\"result\":{\"kind\":\"task\",\"id\":\"t1\","
                + "\"status\":{\"state\":\"completed\",\"message\":{\"role\":\"agent\","
                + "\"parts\":[{\"kind\":\"text\",\"text\":\"done\"}]}}}}";
        Hop next = skillHop();
        next.continueTask(new Hop.Continuation("t1", "c1"));
        CapabilityResult done = adapter.invokeSkill(next, mapper.createObjectNode().put("input", "signed in"), "c",
                LocalDateTime.now(), 2);
        assertThat(done.interruption()).isNull();
        JsonNode reply = mapper.readTree(capturedBody.get()).path("params").path("message");
        assertThat(reply.path("taskId").asText()).isEqualTo("t1");
        assertThat(reply.path("contextId").asText()).isEqualTo("c1");
        assertThat(reply.path("parts").get(0).path("text").asText()).isEqualTo("signed in");

        // A task that stopped partway with no usable id has nothing to continue: passed on as before.
        cannedResponse = "{\"jsonrpc\":\"2.0\",\"id\":\"x\",\"result\":{\"kind\":\"task\","
                + "\"status\":{\"state\":\"input-required\"}}}";
        assertThat(adapter.invokeSkill(skillHop(), mapper.createObjectNode().put("input", "x"), "c",
                LocalDateTime.now(), 3).interruption()).isNull();
    }

    @Test
    void invokeSkill_finishNote_goesAsATextPartOfItsOwnAfterTheWork() throws Exception {
        // Build order step 106: what the gateway tells the agent with its work, in a turn that finishes the request,
        // is a text part of its own after the work's; the work's own words go exactly as they were checked.
        when(directory.resolve("billing-agent")).thenReturn(Optional.of(baseUrl));
        cannedResponse = "{\"jsonrpc\":\"2.0\",\"id\":\"x\",\"result\":{\"kind\":\"task\",\"id\":\"t1\","
                + "\"status\":{\"state\":\"completed\",\"message\":{\"role\":\"agent\","
                + "\"parts\":[{\"kind\":\"text\",\"text\":\"done\"}]}}}}";
        Hop told = skillHop();
        told.tellWithWork("Note from the gateway: 1. billing_create_refund: it ran.");
        adapter.invokeSkill(told, mapper.createObjectNode().put("input", "Refund PAY-90312"), "c",
                LocalDateTime.now(), 1);
        JsonNode parts = mapper.readTree(capturedBody.get()).path("params").path("message").path("parts");
        assertThat(parts).hasSize(2);
        assertThat(parts.get(0).path("text").asText()).isEqualTo("Refund PAY-90312");
        assertThat(parts.get(1).path("kind").asText()).isEqualTo("text");
        assertThat(parts.get(1).path("text").asText())
                .isEqualTo("Note from the gateway: 1. billing_create_refund: it ran.");

        adapter.invokeSkill(skillHop(), mapper.createObjectNode().put("input", "Refund PAY-90312"), "c",
                LocalDateTime.now(), 2);
        assertThat(mapper.readTree(capturedBody.get()).path("params").path("message").path("parts"))
                .as("nothing to tell: the work alone").hasSize(1);
        Hop blank = skillHop();
        blank.tellWithWork("  ");
        adapter.invokeSkill(blank, mapper.createObjectNode().put("input", "x"), "c", LocalDateTime.now(), 3);
        assertThat(mapper.readTree(capturedBody.get()).path("params").path("message").path("parts")).hasSize(1);
    }

    @Test
    void endedBadly_readsBothSpellingsOfTheTaskState() throws Exception {
        // M2 Stage 8: anything but a finished task or a message ended badly, including needing input or a sign-in,
        // unfinished, unrecognised, blank, and a result that isn't a reply at all.
        for (String state : new String[]{"failed", "rejected", "canceled", "cancelled", "TASK_STATE_FAILED",
                "TASK_STATE_REJECTED", "TASK_STATE_CANCELED", "working", "submitted", "input-required", "auth-required",
                "TASK_STATE_INPUT_REQUIRED", "TASK_STATE_AUTH_REQUIRED", "TASK_STATE_WORKING", "unknown", "bogus", ""}) {
            assertThat(A2aAdapter.endedBadly(mapper.readTree("{\"kind\":\"task\",\"status\":{\"state\":\""
                    + state + "\"}}"))).as(state).isTrue();
            assertThat(A2aAdapter.endedBadly(mapper.readTree("{\"task\":{\"status\":{\"state\":\"" + state
                    + "\"}}}"))).as("wrapped " + state).isTrue();
        }
        for (String state : new String[]{"completed", "TASK_STATE_COMPLETED"}) {
            assertThat(A2aAdapter.endedBadly(mapper.readTree("{\"kind\":\"task\",\"status\":{\"state\":\""
                    + state + "\"}}"))).as(state).isFalse();
        }
        assertThat(A2aAdapter.endedBadly(mapper.readTree("{\"kind\":\"message\",\"parts\":[]}"))).isFalse();
        assertThat(A2aAdapter.endedBadly(null)).as("no result is no reply").isTrue();
    }
}
