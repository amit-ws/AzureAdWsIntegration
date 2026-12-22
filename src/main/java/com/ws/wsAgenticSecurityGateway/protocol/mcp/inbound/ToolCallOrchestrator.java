package com.ws.wsAgenticSecurityGateway.protocol.mcp.inbound;
import com.ws.wsAgenticSecurityGateway.orchestration.HopOrchestrator;
import com.ws.wsAgenticSecurityGateway.orchestration.StepRefusedException;

import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityResult;
import com.ws.wsAgenticSecurityGateway.orchestration.model.CapabilityType;
import com.ws.wsAgenticSecurityGateway.orchestration.model.Hop;
import io.modelcontextprotocol.server.McpSyncServerExchange;
import io.modelcontextprotocol.spec.McpError;
import io.modelcontextprotocol.spec.McpSchema;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;

import java.util.List;
import java.util.Map;
import java.util.UUID;

/**
 * The MCP inbound facade over the protocol-neutral {@link HopOrchestrator} spine.
 *
 * <p>Preserves the exact public surface that the MCP transport initializers
 * ({@code HttpMcpServerInitializer}, {@code StdioMcpServerInitializer}) call, so those classes
 * need no change. Each method builds a {@link Hop}, delegates to the spine (which runs the governance
 * lifecycle and dispatches through the MCP adapter), and maps the neutral {@link CapabilityResult} back
 * into the MCP wire type. This mapping is the one place MCP result types are reconstructed — the A2A
 * inbound facade will map the same {@code CapabilityResult} into its own shapes.
 */
@Service
@Slf4j
public class ToolCallOrchestrator {

    /**
     * The gateway's key on a result whose tool itself reported the error, so a client can tell it from the gateway's
     * own refusal (both carry {@code isError}). Only the gateway sets it: upstream {@code _meta} is never passed on,
     * and whatever passes it on later (M15) must drop this key from a tool's own {@code _meta}.
     */
    public static final String TOOL_ERROR_KEY = "io.whiteswansec/toolError";

    static final Map<String, Object> TOOL_ERROR_META = Map.of(TOOL_ERROR_KEY, true);

    /**
     * The gateway's key on its own refusal of a step it didn't run for a reason other than a block, so a client can say
     * why (build order step 56: {@value #NOT_RECORDED}, its decision record couldn't be saved first, nothing was sent).
     * Only the gateway sets it, on its own refusals.
     */
    public static final String NOT_RUN_KEY = "io.whiteswansec/notRun";
    public static final String NOT_RECORDED = "record-not-saved";

    static final Map<String, Object> NOT_RECORDED_META = Map.of(NOT_RUN_KEY, NOT_RECORDED);

    /**
     * Build order step 88: the gateway's key on its answer to a step that waits for the person, a waiting handle
     * holding the hold's reference ({@code ref}). Asking again with the same step returns its outcome: the same
     * reference while it waits, and the stored outcome once the person has answered. Only the gateway sets it: on a
     * tool's waiting result, and in the error data of a waiting prompt or resource read.
     */
    public static final String WAITING_KEY = "io.whiteswansec/waiting";

    /** The JSON-RPC code every MCP door gives a refused prompt or resource read, as it always has. */
    static final int REFUSED_STEP_CODE = McpSchema.ErrorCodes.INTERNAL_ERROR;

    private final HopOrchestrator hopOrchestrator;

    public ToolCallOrchestrator(HopOrchestrator hopOrchestrator) {
        this.hopOrchestrator = hopOrchestrator;
    }

    @SuppressWarnings("unchecked")
    public McpSchema.CallToolResult orchestrate(McpSyncServerExchange exchange,
                                                String publicName,
                                                Map<String, Object> arguments) {
        Hop hop = new Hop(CapabilityType.TOOL, publicName, arguments, null,
                McpRequestContextFactory.from(exchange));
        CapabilityResult result = hopOrchestrator.handle(hop);
        if (result.recordNotSaved()) {
            // The gateway's own refusal, marked so the client can say it wasn't a block (build order step 56).
            return new McpSchema.CallToolResult(List.of(new McpSchema.TextContent(result.summary())), true, null,
                    NOT_RECORDED_META);
        }
        if (result.waitingOn() != null) {
            // Build order step 88: the gateway's own refusal of a call waiting for the person, with its handle.
            return new McpSchema.CallToolResult(List.of(new McpSchema.TextContent(result.summary())), true, null,
                    waitingHandle(result.waitingOn()));
        }
        if (result.error()) {
            return new McpSchema.CallToolResult(result.summary(), true); // the gateway's own refusal
        }
        // The tool's whole answer (M2 Stage 6): its blocks, its structured part and its own error flag. Upstream _meta
        // is not passed on; a tool's own error is marked with the gateway's key, which no tool can set.
        List<McpSchema.Content> content = result.payload() instanceof List<?> blocks
                ? (List<McpSchema.Content>) blocks : List.of();
        boolean toolError = result.downstreamFailed();
        return new McpSchema.CallToolResult(content, toolError, result.structured(),
                toolError ? TOOL_ERROR_META : null);
    }

    public McpSchema.GetPromptResult orchestrateGetPrompt(McpSyncServerExchange exchange,
                                                          String publicName,
                                                          Map<String, Object> arguments) {
        Hop hop = new Hop(CapabilityType.PROMPT, publicName, arguments, null,
                McpRequestContextFactory.from(exchange));
        // Prompt errors surface as exceptions from the spine (not error results), so a returned
        // result is always a successful GetPromptResult payload.
        try {
            return (McpSchema.GetPromptResult) hopOrchestrator.handle(hop).payload();
        } catch (StepRefusedException refused) {
            throw withWaitingHandle(refused);
        }
    }

    /** Build order step 88: the waiting handle of a step waiting for the person on this hold. */
    static Map<String, Object> waitingHandle(UUID holdId) {
        return Map.of(WAITING_KEY, Map.of("ref", holdId.toString()));
    }

    /**
     * Build order step 88: a prompt or resource read waiting for the person is refused with the same code and words as
     * always, its waiting handle as the error's data (a door that passes error data on hands it to the caller; the
     * words carry the reference either way). Any other refusal is passed on as it is.
     */
    static RuntimeException withWaitingHandle(StepRefusedException refused) {
        if (refused.waitingOn() == null) {
            return refused;
        }
        return McpError.builder(REFUSED_STEP_CODE).message(refused.getMessage())
                .data(waitingHandle(refused.waitingOn())).build();
    }

    /** A read of one address for a published name already worked out. */
    public McpSchema.ReadResourceResult orchestrateReadResource(McpSyncServerExchange exchange, String publicName,
                                                               String resourceUri) {
        return orchestrateReadResource(exchange, new ResourceAddresses.Resolution(publicName, null), resourceUri);
    }

    /**
     * A read of one address, for the published resource or address template the door found it is for (build order
     * step 85). An address that is for none keeps its own text as the name, so it is refused as not found; one that
     * can't be read is refused with the door's plain reason.
     */
    @SuppressWarnings("unchecked")
    public McpSchema.ReadResourceResult orchestrateReadResource(McpSyncServerExchange exchange,
                                                               ResourceAddresses.Resolution where,
                                                               String resourceUri) {
        String publicName = where != null && where.publicName() != null ? where.publicName() : resourceUri;
        Hop hop = new Hop(CapabilityType.RESOURCE, publicName, null, resourceUri,
                McpRequestContextFactory.from(exchange));
        if (where != null && where.refusal() != null) {
            hop.refuseAddress(where.refusal());
        }
        // Resource errors surface as exceptions from the spine (not error results).
        CapabilityResult result;
        try {
            result = hopOrchestrator.handle(hop);
        } catch (StepRefusedException refused) {
            throw withWaitingHandle(refused);
        }
        return new McpSchema.ReadResourceResult((List<McpSchema.ResourceContents>) result.payload());
    }
}
