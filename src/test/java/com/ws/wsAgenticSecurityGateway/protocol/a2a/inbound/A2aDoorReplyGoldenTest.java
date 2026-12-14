package com.ws.wsAgenticSecurityGateway.protocol.a2a.inbound;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityResult;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.wire.A2aRoleWire;
import org.a2aproject.sdk.jsonrpc.common.json.JsonUtil;
import org.a2aproject.sdk.spec.MessageSendParams;
import org.a2aproject.sdk.spec.Task;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * What the agent door sends back for another agent's reply, byte for byte (engine plan M2 Stage 8, design 5.10).
 *
 * <p>{@code door-reply-single-text.json} was captured from the door before Stage 8: a reply of one text part must stay
 * exactly that, whether the other agent sent a message or a finished task, so the agents that read the first text are
 * unaffected. The other goldens pin the richer replies: several parts and artifacts, files (one passed on, one withheld,
 * one by reference), and the two unfinished states with their sentence first. The task id, the reply's message id and
 * the time differ on every call, so they are blanked before comparing.
 */
class A2aDoorReplyGoldenTest {

    private static final ObjectMapper JSON = new ObjectMapper();

    static final String TEXT = "AAPL closed at $200.10, up 1.2% (\"strong\") <b>é</b> a=b & c\nSource: market data";

    /** The other agent's replies behind the richer goldens, as the sample agents' library (0.3) sends them. */
    static final Map<String, String> REPLIES = new LinkedHashMap<>();

    static {
        REPLIES.put("multi-part", """
                {"kind":"task","id":"t-1","contextId":"c-1","status":{"state":"completed","message":{"kind":"message",
                 "role":"agent","messageId":"m-1","metadata":{"internal":"never passed on"},"parts":[
                   {"kind":"text","text":"Here is the comparison."},
                   {"kind":"data","data":{"symbol":"AAPL","close":200.1,"history":[198.5,null,200.1]}},
                   {"kind":"text","text":"Prices are end of day."}]}},
                 "artifacts":[{"artifactId":"art-1","name":"Comparison","description":"Two symbols side by side",
                   "metadata":{"internal":"never passed on"},
                   "parts":[{"kind":"text","text":"AAPL 200.10 vs MSFT 410.00"},{"kind":"data","data":[1,2,3]}]}],
                 "history":[{"kind":"message","role":"user","parts":[{"kind":"text","text":"never passed on"}]}]}""");
        REPLIES.put("files", """
                {"kind":"message","role":"agent","messageId":"m-2","parts":[
                  {"kind":"text","text":"Three files."},
                  {"kind":"file","file":{"name":"notes.txt","mimeType":"text/plain","bytes":"%s"}},
                  {"kind":"file","file":{"name":"chart.png","mimeType":"image/png","bytes":"%s"}},
                  {"kind":"file","file":{"name":"report.pdf","mimeType":"application/pdf","uri":"https://files.example/report.pdf"}}]}"""
                .formatted(Base64.getEncoder().encodeToString("Close 200.10\nOpen 198.50\n".getBytes(StandardCharsets.UTF_8)),
                        Base64.getEncoder().encodeToString(new byte[]{(byte) 0x89, 'P', 'N', 'G', 0, 1})));
        REPLIES.put("input-required", """
                {"kind":"task","id":"t-3","contextId":"c-3","status":{"state":"input-required","message":{"kind":"message",
                 "role":"agent","messageId":"m-3","parts":[{"kind":"text","text":"Which market do you mean: US or India?"}]}}}""");
        REPLIES.put("auth-required", """
                {"task":{"id":"t-4","contextId":"c-4","status":{"state":"TASK_STATE_AUTH_REQUIRED","message":{
                 "role":"ROLE_AGENT","messageId":"m-4","parts":[{"text":"Sign in to the broker first."}]}}}}""");
    }

    /** The calling agent's request: role user, its own context, the skill on the metadata. */
    static MessageSendParams params() throws Exception {
        ObjectNode in = JSON.createObjectNode();
        ObjectNode msg = in.putObject("message");
        msg.put("role", "user").put("messageId", "m-in").put("contextId", "ctx-golden");
        msg.putArray("parts").addObject().put("text", "price of AAPL?");
        msg.putObject("metadata").put("skillId", "market-data.quote");
        A2aRoleWire.toSdk(in);
        return JsonUtil.fromJson(in.toString(), MessageSendParams.class);
    }

    /** The door's result for this payload as the door writes it (A2aInboundController), its moving values blanked. */
    static String doorReply(JsonNode payload, String summary) throws Exception {
        Task task = A2aMessageMapper.toTask(params(), CapabilityResult.ok(payload, summary, summary, 1, "MESSAGE"));
        JsonNode tree = JSON.readTree(JsonUtil.toJson(task));
        A2aRoleWire.toSpec(tree);
        ObjectNode t = (ObjectNode) tree.get("task");
        t.put("id", "");
        ObjectNode status = (ObjectNode) t.get("status");
        status.put("timestamp", "");
        ((ObjectNode) status.get("message")).put("messageId", "");
        return JSON.writeValueAsString(tree);
    }

    static String golden(String name) throws Exception {
        try (InputStream in = A2aDoorReplyGoldenTest.class.getResourceAsStream("/a2a/door-reply-" + name + ".json")) {
            assertThat(in).as("golden " + name).isNotNull();
            return new String(in.readAllBytes(), StandardCharsets.UTF_8).stripTrailing();
        }
    }

    @Test
    @DisplayName("one text part sent as a message: exactly the reply from before Stage 8")
    void singleTextMessage() throws Exception {
        JsonNode payload = JSON.readTree("{\"kind\":\"message\",\"role\":\"agent\",\"messageId\":\"x\",\"parts\":"
                + "[{\"kind\":\"text\",\"text\":" + JSON.writeValueAsString(TEXT) + "}]}");
        assertThat(doorReply(payload, TEXT)).isEqualTo(golden("single-text"));
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"task-0.3", "task-1.0", "message-1.0"})
    @DisplayName("one text part in a finished task, or a 1.0 message: the same reply")
    void singleTextOtherShapes(String shape) throws Exception {
        String text = JSON.writeValueAsString(TEXT);
        String payload = switch (shape) {
            case "task-0.3" -> "{\"kind\":\"task\",\"id\":\"t\",\"contextId\":\"c\",\"status\":{\"state\":\"completed\","
                    + "\"message\":{\"kind\":\"message\",\"role\":\"agent\",\"messageId\":\"x\",\"parts\":[{\"kind\":\"text\",\"text\":"
                    + text + "}]}}}";
            case "task-1.0" -> "{\"task\":{\"id\":\"t\",\"contextId\":\"c\",\"status\":{\"state\":\"TASK_STATE_COMPLETED\","
                    + "\"message\":{\"role\":\"ROLE_AGENT\",\"messageId\":\"x\",\"parts\":[{\"text\":" + text + "}]}}}}";
            default -> "{\"message\":{\"role\":\"ROLE_AGENT\",\"messageId\":\"x\",\"parts\":[{\"text\":" + text + "}]}}";
        };
        assertThat(doorReply(JSON.readTree(payload), TEXT)).isEqualTo(golden("single-text"));
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"multi-part", "files", "input-required", "auth-required"})
    @DisplayName("richer replies: every part in sequence, artifacts, files by the rule, unfinished states said plainly")
    void richerReplies(String name) throws Exception {
        String reply = doorReply(JSON.readTree(REPLIES.get(name)), "");
        assertThat(reply).isEqualTo(golden(name));
        assertThat(reply).doesNotContain("never passed on");
    }

    @Test
    @DisplayName("a gateway error, or a result that isn't another agent's reply, keeps the reply from before Stage 8")
    void notAReply() throws Exception {
        Task failed = A2aMessageMapper.toTask(params(), CapabilityResult.error("Skill not allowed"));
        assertThat(failed.status().state().name()).isEqualTo("TASK_STATE_FAILED");
        assertThat(JsonUtil.toJson(failed)).contains("Skill not allowed");
        Task other = A2aMessageMapper.toTask(params(), CapabilityResult.ok(Map.of("x", 1), "plain words", "plain words", 1, "X"));
        assertThat(other.status().state().name()).isEqualTo("TASK_STATE_COMPLETED");
        assertThat(JsonUtil.toJson(other)).contains("plain words");
    }

    @Test
    @DisplayName("failed, declined and canceled keep their state; unfinished and unreadable states fail")
    void states() throws Exception {
        Map<String, String> expected = Map.of("failed", "TASK_STATE_FAILED", "rejected", "TASK_STATE_REJECTED",
                "canceled", "TASK_STATE_CANCELED", "working", "TASK_STATE_FAILED", "submitted", "TASK_STATE_FAILED",
                "input-required", "TASK_STATE_FAILED", "unknown", "TASK_STATE_FAILED", "completed", "TASK_STATE_COMPLETED");
        for (Map.Entry<String, String> e : expected.entrySet()) {
            JsonNode payload = JSON.readTree("{\"kind\":\"task\",\"status\":{\"state\":\"" + e.getKey() + "\"}}");
            Task task = A2aMessageMapper.toTask(params(), CapabilityResult.ok(payload, "", "", 1, "TASK"));
            assertThat(task.status().state().name()).as(e.getKey()).isEqualTo(e.getValue());
        }
        Task declined = A2aMessageMapper.toTask(params(), CapabilityResult.ok(
                JSON.readTree("{\"kind\":\"task\",\"status\":{\"state\":\"rejected\"}}"), "", "", 1, "TASK"));
        assertThat(JsonUtil.toJson(declined)).contains("The other agent declined the task.");
    }
}
