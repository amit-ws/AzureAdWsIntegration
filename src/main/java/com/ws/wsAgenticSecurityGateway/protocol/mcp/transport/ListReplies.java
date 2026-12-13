package com.ws.wsAgenticSecurityGateway.protocol.mcp.transport;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.wsAgenticSecurityGateway.agentRegistry.service.AgentCapabilityFilterService;
import jakarta.servlet.http.HttpServletResponse;
import lombok.extern.slf4j.Slf4j;
import org.springframework.web.util.ContentCachingResponseWrapper;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Set;
import java.util.UUID;

/**
 * What an agent is shown when it lists tools, prompts or resources, on either MCP door: only the entries its own
 * profiles allow. The session door ({@code /mcp}) and the stateless door ({@code /stateless/mcp}) both answer lists
 * through this one class, so the two can't drift apart (M1: the stateless door used to show every caller the whole
 * catalogue).
 */
@Slf4j
final class ListReplies {

    /** The four list requests, on either door. */
    static final Set<String> METHODS = Set.of(
            "tools/list", "prompts/list", "resources/list", "resources/templates/list");

    /** The JSON-RPC error a list reply is replaced with when the gateway can't check it against the agent's profile. */
    static final String REFUSED_MESSAGE = "The gateway couldn't prepare this list. Please try again.";

    /** The session door's record of a list its library answered with HTTP 404. */
    static final String SESSION_HAD_ENDED = "The session had already ended (HTTP 404), so the client opens a new one";

    /**
     * The stateless door's: it has no sessions, so its library answers 404 only for an address that isn't the door's
     * own (M1 re-review: recorded as a session that had ended).
     */
    static final String NOT_THIS_DOORS_ADDRESS = "The list was sent to an address this door doesn't answer (HTTP 404)";

    /** The record of a list the tool library turned down before answering it (the HTTP status follows). */
    static final String TURNED_DOWN = "The tool library turned the list request down";

    private final ObjectMapper objectMapper;
    private final AgentCapabilityFilterService capabilityFilterService;
    private final String notFound;

    /** @param notFound the record of a list the library answered with HTTP 404, in the door's own words */
    ListReplies(ObjectMapper objectMapper, AgentCapabilityFilterService capabilityFilterService, String notFound) {
        this.objectMapper = objectMapper;
        this.capabilityFilterService = capabilityFilterService;
        this.notFound = notFound;
    }

    /**
     * Keep only the entries the agent's profiles allow (none when the request can't be tied to an agent,
     * {@code agentId} null) and say what the agent was shown. An error reply carries no entries and goes out as it
     * was, so the client can recover. Anything else that can't be checked (no list in the reply, an unreadable or
     * batched reply, a failure while checking) is refused with an error instead of being passed on: an agent is never
     * shown entries the gateway didn't check.
     */
    ListOutcome filter(ContentCachingResponseWrapper responseWrapper,
                       HttpServletResponse originalResponse,
                       UUID agentId,
                       String protocolMethod,
                       String requestIdRaw) {
        byte[] responseBody = responseWrapper.getContentAsByteArray();
        String trimmed = new String(responseBody, StandardCharsets.UTF_8).trim();
        boolean sse = !trimmed.isEmpty() && !trimmed.startsWith("{") && !trimmed.startsWith("[");
        try {
            if (originalResponse.getStatus() == HttpServletResponse.SC_NOT_FOUND) {
                // On the session door: the gateway's MCP server no longer has the session (it drops one whose event
                // stream it can't write to, such as a connection the client let go quiet), and the client opens a new
                // session on a 404. It's told what any request on that session is told (M1: a list was told to try
                // again, which can only fail again). On the stateless door: an address that isn't the door's own,
                // answered with the server's standard 404, which goes out as it is.
                PlainLibraryErrors.Plain plain = PlainLibraryErrors.plainWords(HttpServletResponse.SC_NOT_FOUND, null);
                writeError(originalResponse, sse, requestIdRaw, plain.code(), plain.message());
                return ListOutcome.failed(notFound);
            }
            if (responseBody.length == 0) {
                responseWrapper.copyBodyToResponse();
                return ListOutcome.failed("The list request got an empty reply" + httpStatus(originalResponse));
            }

            String capabilityType;
            String resultArrayField;
            switch (protocolMethod) {
                case "tools/list" -> { capabilityType = "TOOL"; resultArrayField = "tools"; }
                case "prompts/list" -> { capabilityType = "PROMPT"; resultArrayField = "prompts"; }
                case "resources/list", "resources/templates/list" -> {
                    capabilityType = "RESOURCE"; resultArrayField = "resources";
                    if ("resources/templates/list".equals(protocolMethod)) {
                        resultArrayField = "resourceTemplates";
                    }
                }
                default -> {
                    return refuse(originalResponse, sse, requestIdRaw, "Not a list request: " + protocolMethod);
                }
            }

            String jsonPayload;
            String sseIdLine = null;
            if (sse) {
                String dataPayload = null;
                for (String line : trimmed.split("\n")) {
                    String l = line.trim();
                    if (l.startsWith("id:")) {
                        sseIdLine = l;
                    } else if (l.startsWith("data:")) {
                        dataPayload = l.substring(5);
                    }
                }
                if (dataPayload == null) {
                    return refuse(originalResponse, true, requestIdRaw,
                            "The reply to the list request had no content" + httpStatus(originalResponse));
                }
                jsonPayload = dataPayload;
            } else {
                jsonPayload = trimmed;
            }

            JsonNode responseJson = objectMapper.readTree(jsonPayload);
            if (responseJson == null || !responseJson.isObject()) {
                return refuse(originalResponse, sse, requestIdRaw,
                        "The reply to the list request wasn't a single answer" + httpStatus(originalResponse));
            }
            if (originalResponse.getStatus() >= 400 && !responseJson.has("jsonrpc")) {
                // The library turned the request down before answering it (its own error object, not an answer): the
                // same plain words as for any request it turns down, and the detail only in the log (M1 re-review).
                String said = PlainLibraryErrors.librarySaid(responseBody);
                log.warn("A list request: the MCP library refused it (HTTP {}): {}", originalResponse.getStatus(),
                        said);
                PlainLibraryErrors.Plain plain = PlainLibraryErrors.plainWords(originalResponse.getStatus(), said);
                writeError(originalResponse, sse, requestIdRaw, plain.code(), plain.message());
                return ListOutcome.failed(TURNED_DOWN + httpStatus(originalResponse));
            }
            JsonNode resultNode = responseJson.path("result");
            JsonNode errorNode = responseJson.get("error");
            if (resultNode.isMissingNode() && errorNode != null) {
                responseWrapper.copyBodyToResponse();
                return ListOutcome.failed("The list request failed: " + describeError(errorNode)
                        + httpStatus(originalResponse));
            }
            if (!(resultNode.get(resultArrayField) instanceof ArrayNode itemsArray)) {
                return refuse(originalResponse, sse, requestIdRaw,
                        "The reply to the list request had no list" + httpStatus(originalResponse));
            }

            Set<String> allowedNames = agentId != null
                    ? capabilityFilterService.getAllowedCapabilities(agentId, capabilityType)
                    : Set.of();
            ArrayNode filteredArray = objectMapper.createArrayNode();
            for (JsonNode item : itemsArray) {
                String itemName = item.path("name").asText("");
                if (allowedNames.contains(itemName)) {
                    filteredArray.add(item);
                }
            }

            ((ObjectNode) resultNode).set(resultArrayField, filteredArray);

            byte[] filteredBody;
            if (sseIdLine != null) {
                String sseOutput = sseIdLine + "\ndata:" + objectMapper.writeValueAsString(responseJson) + "\n\n";
                filteredBody = sseOutput.getBytes(StandardCharsets.UTF_8);
            } else if (sse) {
                filteredBody = ("data:" + objectMapper.writeValueAsString(responseJson) + "\n\n")
                        .getBytes(StandardCharsets.UTF_8);
            } else {
                filteredBody = objectMapper.writeValueAsBytes(responseJson);
            }
            originalResponse.setContentLength(filteredBody.length);
            originalResponse.getOutputStream().write(filteredBody);
            originalResponse.getOutputStream().flush();

            log.debug("Filtered {}: {} -> {} items for agent {}",
                    protocolMethod, itemsArray.size(), filteredArray.size(), agentId);
            return ListOutcome.shown(filteredArray.size());

        } catch (Exception e) {
            log.error("Error filtering {} response for agent {}: {}",
                    protocolMethod, agentId, e.getMessage(), e);
            // The record says what happened in plain words; the error's kind is in the log line above (M1 review).
            if (originalResponse.isCommitted()) {
                // Part of the checked reply is already out: nothing unchecked is added to it.
                return ListOutcome.failed("The list reply couldn't be finished");
            }
            return refuse(originalResponse, sse, requestIdRaw,
                    "The gateway couldn't check the list against the agent's profile");
        }
    }

    /**
     * Answer a list request with an error in place of a reply the gateway couldn't check, so nothing unchecked reaches
     * the agent. The status the tool server set is kept; only the body is replaced.
     */
    ListOutcome refuse(HttpServletResponse response, boolean sse, String requestIdRaw, String why) {
        writeError(response, sse, requestIdRaw, -32603, REFUSED_MESSAGE);
        return ListOutcome.failed(why);
    }

    /** Replaces the reply's body with a JSON-RPC error; the status the tool server set is kept. */
    private static void writeError(HttpServletResponse response, boolean sse, String requestIdRaw, int code,
                                   String message) {
        String error = "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":" + code + ",\"message\":\"" + message
                + "\"},\"id\":" + (requestIdRaw != null ? requestIdRaw : "null") + "}";
        byte[] body = (sse ? "data:" + error + "\n\n" : error).getBytes(StandardCharsets.UTF_8);
        try {
            response.resetBuffer();
            response.setContentLength(body.length);
            response.getOutputStream().write(body);
            response.getOutputStream().flush();
        } catch (IOException | IllegalStateException e) {
            log.error("Couldn't send the refusal of a list reply: {}", e.getMessage());
        }
    }

    /** A JSON-RPC error as "code n: message" for the record (the message cut to 200 characters). */
    private static String describeError(JsonNode error) {
        String message = error.path("message").asText("");
        if (message.length() > 200) {
            message = message.substring(0, 200) + "...";
        }
        return "code " + error.path("code").asText("?") + (message.isEmpty() ? "" : ": " + message);
    }

    private static String httpStatus(HttpServletResponse response) {
        int status = response.getStatus();
        return status == 200 ? "" : " (HTTP " + status + ")";
    }
}
