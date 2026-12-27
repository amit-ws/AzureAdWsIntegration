package com.ws.wsAgenticSecurityGateway.orchestration.adapter;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.wsAgenticSecurityGateway.common.crypto.CredentialMask;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityResult;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.outbound.A2aAgentDirectory;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.reply.A2aReply;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.time.LocalDateTime;
import java.util.Map;
import java.util.UUID;

/**
 * A2A implementation of {@link ProtocolAdapter}: dispatches a governed SKILL hop to the resolved downstream
 * agent, attaching the per-hop OBO token (from {@link OboTokenHolder}) as the outbound {@code Authorization}
 * bearer — so the downstream agent receives a scoped, short-TTL delegation credential representing the governed
 * act_chain, not the caller's original token. This is the agent→agent analogue of {@code McpAdapter}.
 *
 * <p><b>Spec-native wire.</b> The outbound call is a hand-rolled A2A JSON-spec {@code message/send} over HTTP
 * (JSON-RPC 2.0), not routed through the a2a-java client's transport. The a2a-java 1.0.0.Final client
 * serializes protobuf-derived JSON (enum names like {@code ROLE_USER}, RPC method {@code SendMessage},
 * empty-string optional ids, a proto {@code oneof} response) that spec-compliant agents (e.g. the a2a-python
 * SDK) reject. Speaking the spec directly makes the gateway a first-class A2A caller that interoperates with
 * any spec agent, and keeps the OBO attachment fully under the gateway's control. The inbound boundary still
 * uses the a2a-java SDK types.
 *
 * <p>Registered under {@link #protocol()} = {@code "A2A"}; the spine's generic adapter router dispatches SKILL
 * hops here purely by that key. Tool/prompt/resource are MCP capabilities and are intentionally unsupported.
 */
@Service
@Slf4j
public class A2aAdapter implements ProtocolAdapter {

    private final A2aAgentDirectory directory;
    private final ObjectMapper mapper;
    private final HttpClient httpClient;

    // A2A hop timeout. Raised from 30s because an orchestrator agent's hop (one that calls other agents) can
    // legitimately take longer than 30s: it fans out to sub-agents (each doing its own LLM + tool calls) and then
    // synthesises.
    @Value("${ws.a2a.outbound.timeout-seconds:120}")
    private long timeoutSeconds;

    public A2aAdapter(A2aAgentDirectory directory, ObjectMapper mapper) {
        this.directory = directory;
        this.mapper = mapper;
        this.httpClient = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(10))
                .build();
    }

    @Override
    public String protocol() {
        return "A2A";
    }

    @Override
    public boolean isTargetConnected(String targetName) {
        return directory.isKnown(targetName);
    }

    @Override
    public String downstreamSessionId(String targetName) {
        return null; // A2A calls are per-message — there is no persistent downstream session id
    }

    @Override
    public boolean applyCredentials(Hop hop, String correlationId) {
        // The outbound credential for A2A is the per-hop OBO token, attached at send time from OboTokenHolder;
        // there is no agent-provided-token override to apply here.
        return false;
    }

    @Override
    public void clearCredentials(String correlationId) {
        // no-op — the OBO holder is cleared by the spine in the hop's finally
    }

    @Override
    public CapabilityResult invokeSkill(Hop hop, JsonNode argsJson, String correlationId,
                                        LocalDateTime firedAt, int eventSequence) {
        String agentName = hop.serverName();
        String skillId = hop.originalName();
        String endpoint = directory.resolve(agentName)
                // Nothing is sent to an agent the gateway doesn't know (piece 13: the person's step list says so).
                .orElseThrow(() -> new NotSentException("Unknown A2A agent: " + agentName));

        String requestBody = buildMessageSend(skillId, extractInput(argsJson), hop.continues(), hop.finishNote());
        String obo = OboTokenHolder.get();

        // The pass is this agent's alone, and its address may hold a key: neither may come back in what it answers.
        CredentialMask hidden = CredentialMask.sentWith(endpoint,
                obo != null ? Map.of("Authorization", "Bearer " + obo) : null);
        HttpRequest.Builder builder = HttpRequest.newBuilder(addressOf(endpoint, agentName))
                .timeout(Duration.ofSeconds(timeoutSeconds))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(requestBody));
        if (obo != null) {
            builder.header("Authorization", "Bearer " + obo);
        }

        try {
            log.info("[{}] A2A dispatch → agent='{}', skill='{}' (obo={})",
                    correlationId, agentName, skillId, obo != null ? "attached" : "none");
            HttpResponse<String> response = httpClient.send(builder.build(), HttpResponse.BodyHandlers.ofString());
            return parseResult(response, agentName, hidden);
        } catch (IllegalStateException e) {
            throw e;
        } catch (Exception e) {
            String why = hidden.mask(e.getMessage());
            log.error("[{}] A2A dispatch failed for agent '{}' skill '{}': {}",
                    correlationId, agentName, skillId, why);
            throw new IllegalStateException("A2A skill invocation failed: " + why, e);
        }
    }

    /** The agent's address; one that isn't valid is named without quoting it, since it may hold a key. */
    private static URI addressOf(String endpoint, String agentName) {
        try {
            return URI.create(endpoint);
        } catch (IllegalArgumentException e) {
            throw new NotSentException("The address of agent '" + agentName + "' isn't valid");
        }
    }

    /** {@link #buildMessageSend(String, String, Hop.Continuation, String)} with nothing told beside the work. */
    String buildMessageSend(String skillId, String input, Hop.Continuation continues) {
        return buildMessageSend(skillId, input, continues, null);
    }

    /**
     * Build a spec-compliant JSON-RPC {@code message/send} envelope targeting a skill via message metadata. Since build
     * order step 88 it may be the next message on a task the other agent stopped partway, which names that task (and
     * its conversation) as A2A continues one. Since build order step 106 a note the gateway tells the agent with the
     * work (the steps it asked for that already ran on the person's approval) goes as a text part of its own, after
     * the work's, so the work's own words stay exactly as they were checked; an agent reads every text part of a
     * message.
     */
    String buildMessageSend(String skillId, String input, Hop.Continuation continues, String note) {
        try {
            ObjectNode message = mapper.createObjectNode();
            message.put("kind", "message");
            message.put("role", "user");
            message.put("messageId", UUID.randomUUID().toString());
            if (continues != null) {
                message.put("taskId", continues.taskId());
                if (continues.contextId() != null) {
                    message.put("contextId", continues.contextId());
                }
            }
            ArrayNode parts = message.putArray("parts");
            ObjectNode textPart = parts.addObject();
            textPart.put("kind", "text");
            textPart.put("text", input);
            if (note != null && !note.isBlank()) {
                ObjectNode notePart = parts.addObject();
                notePart.put("kind", "text");
                notePart.put("text", note);
            }
            if (skillId != null && !skillId.isBlank()) {
                message.putObject("metadata").put("skillId", skillId);
            }

            ObjectNode params = mapper.createObjectNode();
            params.set("message", message);

            ObjectNode envelope = mapper.createObjectNode();
            envelope.put("jsonrpc", "2.0");
            envelope.put("id", UUID.randomUUID().toString());
            envelope.put("method", "message/send");
            envelope.set("params", params);
            return mapper.writeValueAsString(envelope);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to build A2A message/send request: " + e.getMessage(), e);
        }
    }

    private CapabilityResult parseResult(HttpResponse<String> response, String agentName, CredentialMask hidden) {
        if (response.statusCode() / 100 != 2) {
            throw new IllegalStateException("A2A skill invocation failed: HTTP " + response.statusCode()
                    + " from agent '" + agentName + "'");
        }
        JsonNode body;
        try {
            body = hidden.maskTree(mapper.readTree(response.body()));
        } catch (Exception e) {
            throw new IllegalStateException("A2A skill invocation failed: unparseable response from '" + agentName + "'", e);
        }
        JsonNode error = body.get("error");
        if (error != null && !error.isNull()) {
            // The other agent ran the call and answered with an error: sent, and named as such for the step list.
            throw new PeerErrorReplyException("A2A skill invocation failed: "
                    + error.path("message").asText("downstream A2A error"));
        }
        JsonNode result = body.get("result");
        // Every part and the real final state, read one way for the egress check, the step list and the door (M2 Stage
        // 8): anything but a finished task or a message ended badly; the door re-reads the payload to pass it on.
        A2aReply reply = A2aReply.parse(result);
        CapabilityResult out = answerOf(result, reply);
        if (reply.interrupted() && reply.taskId() != null) {
            // Build order step 88: the task stopped partway for the person; the spine decides if it waits for them.
            out = out.withInterruption(new CapabilityResult.Interruption(reply.taskId(), reply.contextId(),
                    reply.egressText(), reply.state() == A2aReply.State.AUTH_REQUIRED));
        }
        return out;
    }

    /**
     * Build order step 89: the other agent's reply as the answer to work handed to it, read the way a reply that just
     * arrived is: its summary, the text the egress check reads, whether it's a task or a message, and whether it ended
     * badly. Used to hand a kept reply to the agent that handed the work over.
     */
    public static CapabilityResult answerOf(JsonNode result) {
        return answerOf(result, A2aReply.parse(result));
    }

    private static CapabilityResult answerOf(JsonNode result, A2aReply reply) {
        return CapabilityResult.ok(result, reply.summary(), reply.egressText(), 1, reply.task() ? "TASK" : "MESSAGE")
                .withDownstreamFailed(!reply.completed());
    }

    /**
     * Whether the agent's own answer ended badly: any state but completed (M2 Stage 8; failed, rejected and canceled
     * since piece 13, and now also needing input or a sign-in, unfinished and unreadable). Both spellings of the state
     * are read: the protocol's ({@code "failed"}) and the SDK enum's ({@code "TASK_STATE_FAILED"}).
     */
    static boolean endedBadly(JsonNode result) {
        return !A2aReply.parse(result).completed();
    }

    @Override
    public CapabilityResult callTool(Hop hop, JsonNode argsJson, String correlationId,
                                     LocalDateTime firedAt, int eventSequence) {
        throw new UnsupportedOperationException("A2A adapter handles SKILL, not TOOL");
    }

    @Override
    public CapabilityResult getPrompt(Hop hop) {
        throw new UnsupportedOperationException("A2A adapter handles SKILL, not PROMPT");
    }

    @Override
    public CapabilityResult readResource(Hop hop, String correlationId,
                                         LocalDateTime firedAt, int eventSequence) {
        throw new UnsupportedOperationException("A2A adapter handles SKILL, not RESOURCE");
    }

    private String extractInput(JsonNode argsJson) {
        if (argsJson == null) {
            return "";
        }
        JsonNode input = argsJson.get("input");
        return input != null && !input.isNull() ? input.asText() : argsJson.toString();
    }
}
