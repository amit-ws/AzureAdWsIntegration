package com.ws.wsAgenticSecurityGateway.audit.service;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditEventType;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditModule;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditSeverity;
import com.ws.wsAgenticSecurityGateway.audit.constants.AuditStatus;
import com.ws.wsAgenticSecurityGateway.audit.entity.GatewayAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.entity.PdpAuditLog;
import com.ws.wsAgenticSecurityGateway.audit.error.GatewayErrorCode;
import com.ws.wsAgenticSecurityGateway.audit.repository.GatewayAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.audit.repository.PdpAuditLogRepository;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.intent.mode.IntentMode;
import com.ws.wsAgenticSecurityGateway.intent.model.WouldHave;
import com.ws.wsAgenticSecurityGateway.intent.service.StopCause;
import com.ws.wsAgenticSecurityGateway.intent.service.TaskStore;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.result.McpResultText;
import com.ws.wsAgenticSecurityGateway.sts.model.MintedToken;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Service;

import java.time.Instant;
import java.time.LocalDateTime;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

@Service
@Slf4j
public class GatewayAuditService {

        private final GatewayAuditLogRepository repository;
        private final PdpAuditLogRepository pdpRepository;
        private final ObjectMapper objectMapper;

        private final java.util.concurrent.ConcurrentHashMap<String, AuditIdentityContext> sessionIdentityCache =
                new java.util.concurrent.ConcurrentHashMap<>();

        public record AuditIdentityContext(
                String tokenType,
                String userIdentity,
                String humanUserId,
                String authMethod,
                String authIdentity,
                String agentClientId,
                List<String> agentRoles,
                String nhiId,
                String sourceIp,
                String wsTenantName
        ) {
                public AuditIdentityContext(
                        String tokenType, String userIdentity, String humanUserId,
                        String authMethod, String authIdentity, String agentClientId,
                        List<String> agentRoles) {
                    this(tokenType, userIdentity, humanUserId, authMethod, authIdentity,
                         agentClientId, agentRoles, null, null, null);
                }

                public AuditIdentityContext(
                        String tokenType, String userIdentity, String humanUserId,
                        String authMethod, String authIdentity, String agentClientId,
                        List<String> agentRoles, String nhiId) {
                    this(tokenType, userIdentity, humanUserId, authMethod, authIdentity,
                         agentClientId, agentRoles, nhiId, null, null);
                }

                public AuditIdentityContext(
                        String tokenType, String userIdentity, String humanUserId,
                        String authMethod, String authIdentity, String agentClientId,
                        List<String> agentRoles, String nhiId, String sourceIp) {
                    this(tokenType, userIdentity, humanUserId, authMethod, authIdentity,
                         agentClientId, agentRoles, nhiId, sourceIp, null);
                }

                /**
                 * Only the address a request came from (Step 51): for a refusal of a request on its sender's own
                 * session, whose other details are the session's and are filled in as the record is saved.
                 */
                public static AuditIdentityContext addressOnly(String sourceIp) {
                    return new AuditIdentityContext(null, null, null, null, null, null, null, null, sourceIp, null);
                }
        }

        public void registerSessionIdentity(String sessionId, AuditIdentityContext ctx) {
                if (sessionId != null && ctx != null) {
                        sessionIdentityCache.put(sessionId, ctx);
                        log.debug("Audit identity registered for session {}: tokenType={}, user={}",
                                sessionId, ctx.tokenType(), ctx.userIdentity());
                }
        }

        public void evictSessionIdentity(String sessionId) {
                if (sessionId != null) {
                        sessionIdentityCache.remove(sessionId);
                }
        }

        /** How long a session's identity is kept, once the gateway has forgotten the session, for its last records. */
        @org.springframework.beans.factory.annotation.Value("${ws.gateway.audit.identity-evict-grace-seconds:60}")
        private long identityEvictGraceSeconds = 60;

        private final java.util.concurrent.ScheduledExecutorService identityEvictions =
                        java.util.concurrent.Executors.newSingleThreadScheduledExecutor(r -> {
                                Thread thread = new Thread(r, "audit-identity-evict");
                                thread.setDaemon(true);
                                return thread;
                        });

        /**
         * Forgets a session's identity once the records still being written about it have been saved. A session the
         * gateway ends itself (closed after a period of inactivity, or replaced when its owner reconnects) is recorded in
         * the background, and that record still needs the session's person and tenant (M1 review: such sessions'
         * identities were never forgotten, so the cache only grew, and records on those ids kept being filled in from
         * them).
         */
        public void evictSessionIdentityLater(String sessionId) {
                if (sessionId == null) {
                        return;
                }
                try {
                        identityEvictions.schedule(() -> evictSessionIdentity(sessionId),
                                        Math.max(0, identityEvictGraceSeconds), java.util.concurrent.TimeUnit.SECONDS);
                } catch (java.util.concurrent.RejectedExecutionException shuttingDown) {
                        evictSessionIdentity(sessionId);
                }
        }

        @jakarta.annotation.PreDestroy
        void stopIdentityEvictions() {
                identityEvictions.shutdownNow();
        }

        public GatewayAuditService(GatewayAuditLogRepository repository,
                        PdpAuditLogRepository pdpRepository) {
                this.repository = repository;
                this.pdpRepository = pdpRepository;
                this.objectMapper = new ObjectMapper()
                        .registerModule(new JavaTimeModule())
                        .disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);
        }

        /** Counts the records that couldn't be saved. Optional, so tests that build this class directly still work. */
        private volatile AuditGapTracker gaps;

        /** Finds whose sign-in a sign-in record is about. Optional, like the gap tracker. */
        private volatile SignInPeople signInPeople;

        @Autowired(required = false)
        public void setSignInPeople(SignInPeople signInPeople) {
                this.signInPeople = signInPeople;
        }

        @Autowired(required = false)
        public void setGapTracker(AuditGapTracker gaps) {
                this.gaps = gaps;
        }

        /** Writes the records that must be saved before the gateway acts (build order step 56). */
        private volatile MustWriteRecords mustWrite;

        @Autowired(required = false)
        public void setMustWriteRecords(MustWriteRecords mustWrite) {
                this.mustWrite = mustWrite;
        }

        /**
         * Makes the match of each hidden input (build order step 58). Optional, like the rest: without it inputs are
         * hidden all the same, with no match.
         */
        private volatile RecordInputs.Matcher inputMatcher;

        @Autowired(required = false)
        public void setInputMatcher(RecordValueMatcher inputMatcher) {
                this.inputMatcher = inputMatcher;
        }

        /** Adds decisions and intent records to their tenant's chain (build order step 57). Optional, like the rest. */
        private volatile RecordChain chain;

        @Autowired(required = false)
        public void setRecordChain(RecordChain chain) {
                this.chain = chain;
        }

        /**
         * Adds records just saved in the current transaction to their tenants' chains (build order step 57): each
         * record to its own tenant's chain, in the order given. Without Spring there is no chain, and nothing is added.
         */
        private void chainNow(List<String> tenants, List<RecordChain.Entry> entries) {
                RecordChain c = chain;
                if (c == null) {
                        return;
                }
                java.util.Map<String, List<RecordChain.Entry>> byChain = new java.util.LinkedHashMap<>();
                for (int i = 0; i < entries.size(); i++) {
                        byChain.computeIfAbsent(RecordChain.chainOf(tenants.get(i)), k -> new java.util.ArrayList<>())
                                        .add(entries.get(i));
                }
                byChain.forEach(c::link);
        }

        /** Saves a timeline row and, when its kind is chained, adds it to its tenant's chain in the same transaction. */
        private void saveTimeline(GatewayAuditLog row, boolean flush) {
                RecordChain c = chain;
                if (c != null && RecordChain.chained(row.getEventType())) {
                        c.saveChained(row.getWsTenantName(), () -> repository.saveAndFlush(row),
                                        () -> List.of(RecordChain.Entry.timeline(row.getId())));
                } else if (flush) {
                        repository.saveAndFlush(row);
                } else {
                        repository.save(row);
                }
        }

        /** The must-write writer; without Spring, one that writes with no transaction of its own. */
        private MustWriteRecords mustWrite() {
                MustWriteRecords w = mustWrite;
                return w != null ? w : MustWriteRecords.direct(gaps);
        }

        /** The protocols a record can be under: the tool doors' and the agent-to-agent door's (Step 48). */
        public static final String PROTOCOL_MCP = "MCP";
        public static final String PROTOCOL_A2A = "A2A";

        /** The log-context keys a step puts its run and intent state under (HopOrchestrator; RunTagFilter). */
        static final String MDC_INTENT_MODE = "wsIntentMode";
        static final String MDC_MODE_VERSION = "wsModeVersion";
        static final String MDC_MODE_SOURCE = "wsModeSource";
        /** The log-context key a step puts the door it came through under (build order step 44; HopOrchestrator). */
        static final String MDC_INTENT_DOOR = "wsIntentDoor";
        static final String MDC_RUN_ID = "wsRunId";
        /** The log-context key a step puts what it does under (build order step 17; HopOrchestrator). */
        static final String MDC_STEP_EFFECT = "wsStepEffect";
        /** The log-context keys a step puts the label that decided it under (build order step 35; HopOrchestrator). */
        static final String MDC_LABEL_ID = "wsLabelId";
        static final String MDC_LABEL_VERSION = "wsLabelVersion";
        /** What a step may be recorded as doing: its label's effect, or UNKNOWN for a tool nobody reviewed. */
        static final Set<String> STEP_EFFECTS = Set.of("READ", "WRITE", "SEND", "UNKNOWN");

        private static final Pattern SOURCE_VALUE = Pattern.compile("[A-Z_]{1,16}");
        private static final Pattern DOOR_VALUE = Pattern.compile("[A-Za-z0-9][A-Za-z0-9._:-]{0,127}");

        @Async("auditExecutor")
        public void auditClientSessionInitialized(String sessionId,
                        String serverName,
                        String protocolVersion,
                        Map<String, Object> serverInfo,
                        Map<String, Object> capabilities,
                        long durationMs) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.CLIENT_SESSION_INITIALIZED)
                                .module(AuditModule.MCP_OUTBOUND)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .sessionId(sessionId)
                                .serverName(serverName)
                                .protocolMethod("initialize")
                                .protocolVersion(protocolVersion)
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(Map.of("serverName", serverName)))
                                .responsePayload(toJson(Map.of(
                                                "serverInfo", serverInfo != null ? serverInfo : Map.of(),
                                                "capabilities", capabilities != null ? capabilities : Map.of())))
                                .durationMs(durationMs)
                                .build());
        }

        @Async("auditExecutor")
        public void auditClientSessionInitFailed(String sessionId,
                        String serverName,
                        String errorMessage,
                        long durationMs) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.CLIENT_SESSION_INITIALIZED)
                                .module(AuditModule.MCP_OUTBOUND)
                                .status(AuditStatus.FAILURE)
                                .severity(AuditSeverity.ERROR)
                                .sessionId(sessionId)
                                .serverName(serverName)
                                .protocolMethod("initialize")
                                .correlationId(generateCorrelationId())
                                .errorCode(GatewayErrorCode.TRANSPORT_ERROR.getCode())
                                .errorMessage(errorMessage)
                                .durationMs(durationMs)
                                .build());
        }

        /**
         * The gateway ended its session with a tool server while it runs (an admin's disconnect or connect, a
         * reconnect, or the start's clean-up of sessions a stopped gateway left open). Written in the background
         * (build order step 56), so a records table that refuses writes or doesn't answer never holds the server's lock
         * or stops the gateway's start; a loss is counted. The synchronous variant below is kept for the gateway's stop.
         */
        @Async("auditExecutor")
        public void auditClientSessionDisconnected(String sessionId, String serverName) {
                auditClientSessionDisconnectedSync(sessionId, serverName);
        }

        public void auditClientSessionDisconnectedSync(String sessionId,
                        String serverName) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.CLIENT_SESSION_DISCONNECTED)
                                .module(AuditModule.MCP_OUTBOUND)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .sessionId(sessionId)
                                .serverName(serverName)
                                .correlationId(generateCorrelationId())
                                .build());
        }

        /**
         * The gateway lost its connection to a tool server after it was set up (engine plan Step 50). The reason is
         * the plain words for the problem, never the raw error, which can carry the server's address.
         */
        @Async("auditExecutor")
        public void auditClientSessionLost(String sessionId, String serverName, String reason) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.CLIENT_SESSION_LOST)
                                .module(AuditModule.MCP_OUTBOUND)
                                .status(AuditStatus.FAILURE)
                                .severity(AuditSeverity.WARN)
                                .sessionId(sessionId)
                                .serverName(serverName)
                                .correlationId(generateCorrelationId())
                                .errorCode(GatewayErrorCode.TRANSPORT_ERROR.getCode())
                                .errorMessage(reason)
                                .build());
        }

        /**
         * The gateway reconnected to a tool server by itself after losing it (Step 50): the new session, how many tries
         * it took and how long the server was unavailable.
         */
        @Async("auditExecutor")
        public void auditClientSessionReconnected(String sessionId, String serverName, int tries,
                        long unavailableMs) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.CLIENT_SESSION_RECONNECTED)
                                .module(AuditModule.MCP_OUTBOUND)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .sessionId(sessionId)
                                .serverName(serverName)
                                .protocolMethod("initialize")
                                .correlationId(generateCorrelationId())
                                .durationMs(unavailableMs)
                                .responsePayload(toJson(Map.of("tries", tries, "by", "automatic")))
                                .build());
        }

        @Async("auditExecutor")
        public void auditClientHealthCheckFailed(String sessionId,
                        String serverName,
                        int consecutiveFailures,
                        String reason) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.CLIENT_HEALTH_CHECK_FAILED)
                                .module(AuditModule.MCP_OUTBOUND)
                                .status(AuditStatus.FAILURE)
                                .severity(consecutiveFailures >= 3 ? AuditSeverity.ERROR : AuditSeverity.WARN)
                                .sessionId(sessionId)
                                .serverName(serverName)
                                .correlationId(generateCorrelationId())
                                .errorMessage("Health check failed (attempt " + consecutiveFailures + "): " + reason)
                                .build());
        }

        @Async("auditExecutor")
        public void auditClientToolsListFetched(String sessionId,
                        String serverName,
                        int toolCount,
                        Object toolsList,
                        long durationMs) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.CLIENT_TOOLS_LIST_FETCHED)
                                .module(AuditModule.MCP_OUTBOUND)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .sessionId(sessionId)
                                .serverName(serverName)
                                .protocolMethod("tools/list")
                                .capabilityType("TOOL")
                                .correlationId(generateCorrelationId())
                                .responsePayload(toJson(Map.of(
                                                "toolCount", toolCount,
                                                "tools", toolsList != null ? toolsList : "[]")))
                                .durationMs(durationMs)
                                .build());
        }

        @Async("auditExecutor")
        public void auditClientToolsListFailed(String sessionId,
                        String serverName,
                        String errorMessage,
                        long durationMs) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.CLIENT_TOOLS_LIST_FETCHED)
                                .module(AuditModule.MCP_OUTBOUND)
                                .status(AuditStatus.FAILURE)
                                .severity(AuditSeverity.ERROR)
                                .sessionId(sessionId)
                                .serverName(serverName)
                                .protocolMethod("tools/list")
                                .capabilityType("TOOL")
                                .correlationId(generateCorrelationId())
                                .errorCode(GatewayErrorCode.INTERNAL_ERROR.getCode())
                                .errorMessage(errorMessage)
                                .durationMs(durationMs)
                                .build());
        }

        @Async("auditExecutor")
        public void auditClientResourcesListFetched(String sessionId,
                        String serverName,
                        int resourceCount,
                        Object resourcesList,
                        long durationMs) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.CLIENT_RESOURCES_LIST_FETCHED)
                                .module(AuditModule.MCP_OUTBOUND)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .sessionId(sessionId)
                                .serverName(serverName)
                                .protocolMethod("resources/list")
                                .capabilityType("RESOURCE")
                                .correlationId(generateCorrelationId())
                                .responsePayload(toJson(Map.of(
                                                "resourceCount", resourceCount,
                                                "resources", resourcesList != null ? resourcesList : "[]")))
                                .durationMs(durationMs)
                                .build());
        }

        @Async("auditExecutor")
        public void auditClientResourcesListFailed(String sessionId,
                        String serverName,
                        String errorMessage,
                        long durationMs) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.CLIENT_RESOURCES_LIST_FETCHED)
                                .module(AuditModule.MCP_OUTBOUND)
                                .status(AuditStatus.FAILURE)
                                .severity(AuditSeverity.ERROR)
                                .sessionId(sessionId)
                                .serverName(serverName)
                                .protocolMethod("resources/list")
                                .capabilityType("RESOURCE")
                                .correlationId(generateCorrelationId())
                                .errorCode(GatewayErrorCode.INTERNAL_ERROR.getCode())
                                .errorMessage(errorMessage)
                                .durationMs(durationMs)
                                .build());
        }

        @Async("auditExecutor")
        public void auditClientPromptsListFetched(String sessionId,
                        String serverName,
                        int promptCount,
                        Object promptsList,
                        long durationMs) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.CLIENT_PROMPTS_LIST_FETCHED)
                                .module(AuditModule.MCP_OUTBOUND)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .sessionId(sessionId)
                                .serverName(serverName)
                                .protocolMethod("prompts/list")
                                .capabilityType("PROMPT")
                                .correlationId(generateCorrelationId())
                                .responsePayload(toJson(Map.of(
                                                "promptCount", promptCount,
                                                "prompts", promptsList != null ? promptsList : "[]")))
                                .durationMs(durationMs)
                                .build());
        }

        @Async("auditExecutor")
        public void auditClientPromptsListFailed(String sessionId,
                        String serverName,
                        String errorMessage,
                        long durationMs) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.CLIENT_PROMPTS_LIST_FETCHED)
                                .module(AuditModule.MCP_OUTBOUND)
                                .status(AuditStatus.FAILURE)
                                .severity(AuditSeverity.ERROR)
                                .sessionId(sessionId)
                                .serverName(serverName)
                                .protocolMethod("prompts/list")
                                .capabilityType("PROMPT")
                                .correlationId(generateCorrelationId())
                                .errorCode(GatewayErrorCode.INTERNAL_ERROR.getCode())
                                .errorMessage(errorMessage)
                                .durationMs(durationMs)
                                .build());
        }

        /** The tool-call record's message when the tool itself reported the error (M2 Stage 6). */
        public static final String TOOL_REPORTED_ERROR = "The tool reported an error.";

        /**
         * A tool's answer (M2 Stage 6). The record keeps the content blocks with their kinds, the structured part only
         * when no text block already carries it, and {@code "isError": true} only when the tool flagged its answer as an
         * error; such a record is a FAILURE at WARN, so error counts and run reports include a tool's own errors. Every
         * record is masked before it is stored.
         *
         * @param content    the content blocks as the protocol writes them (McpResultText.contentJson)
         * @param toolError  the tool's own {@code isError}
         * @param structured the structured part, or null for none
         */
        @Async("auditExecutor")
        public void auditClientToolInvocation(String sessionId,
                        String correlationId,
                        String serverName,
                        String toolName,
                        Object requestArgs,
                        JsonNode content,
                        boolean toolError,
                        JsonNode structured,
                        long durationMs,
                        LocalDateTime firedAt,
                        Integer eventSequence) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.CLIENT_TOOL_INVOCATION)
                                .module(AuditModule.MCP_OUTBOUND)
                                .status(toolError ? AuditStatus.FAILURE : AuditStatus.SUCCESS)
                                .severity(toolError ? AuditSeverity.WARN : AuditSeverity.INFO)
                                .errorMessage(toolError ? TOOL_REPORTED_ERROR : null)
                                .sessionId(sessionId)
                                .serverName(serverName)
                                .capabilityName(toolName)
                                .capabilityType("TOOL")
                                .protocolMethod("tools/call")
                                .correlationId(correlationId)
                                .requestPayload(toJson(Map.of(
                                                "toolName", toolName,
                                                "arguments", requestArgs != null ? requestArgs : Map.of())))
                                .responsePayload(toolAnswer(content, toolError, structured))
                                .durationMs(durationMs)
                                .timestamp(firedAt)
                                .eventSequence(eventSequence)
                                .build());
        }

        /** The record's copy of a tool's answer, by the rule above. */
        static JsonNode toolAnswer(JsonNode content, boolean toolError, JsonNode structured) {
                com.fasterxml.jackson.databind.node.ObjectNode answer =
                                com.fasterxml.jackson.databind.node.JsonNodeFactory.instance.objectNode();
                answer.set("content", content != null && content.isArray() ? content
                                : com.fasterxml.jackson.databind.node.JsonNodeFactory.instance.arrayNode());
                if (structured != null && !structured.isNull() && !McpResultText.carried(content, structured)) {
                        answer.set("structuredContent", structured);
                }
                if (toolError) {
                        answer.put("isError", true);
                }
                return answer;
        }

        @Async("auditExecutor")
        public void auditClientToolInvocationFailed(String sessionId,
                        String correlationId,
                        String serverName,
                        String toolName,
                        Object requestArgs,
                        String errorMessage,
                        GatewayErrorCode errorCode,
                        long durationMs,
                        LocalDateTime firedAt,
                        Integer eventSequence) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.CLIENT_TOOL_INVOCATION)
                                .module(AuditModule.MCP_OUTBOUND)
                                .status(AuditStatus.FAILURE)
                                .severity(AuditSeverity.ERROR)
                                .sessionId(sessionId)
                                .serverName(serverName)
                                .capabilityName(toolName)
                                .capabilityType("TOOL")
                                .protocolMethod("tools/call")
                                .correlationId(correlationId)
                                .requestPayload(toJson(Map.of(
                                                "toolName", toolName,
                                                "arguments", requestArgs != null ? requestArgs : Map.of())))
                                .errorCode(errorCode != null ? errorCode.getCode()
                                                : GatewayErrorCode.INTERNAL_ERROR.getCode())
                                .errorMessage(errorMessage)
                                .durationMs(durationMs)
                                .timestamp(firedAt)
                                .eventSequence(eventSequence)
                                .build());
        }

        @Async("auditExecutor")
        public void auditClientResourceRead(String sessionId,
                        String correlationId,
                        String serverName,
                        String resourceUri,
                        Object responseContent,
                        long durationMs,
                        LocalDateTime firedAt,
                        Integer eventSequence) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.CLIENT_RESOURCE_READ)
                                .module(AuditModule.MCP_OUTBOUND)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .sessionId(sessionId)
                                .serverName(serverName)
                                .capabilityName(resourceUri)
                                .capabilityType("RESOURCE")
                                .protocolMethod("resources/read")
                                .correlationId(correlationId)
                                .requestPayload(toJson(Map.of("uri", resourceUri)))
                                .responsePayload(toJson(Map.of(
                                                "content", responseContent != null ? responseContent : "[]")))
                                .durationMs(durationMs)
                                .timestamp(firedAt)
                                .eventSequence(eventSequence)
                                .build());
        }

        @Async("auditExecutor")
        public void auditClientResourceReadFailed(String sessionId,
                        String correlationId,
                        String serverName,
                        String resourceUri,
                        String errorMessage,
                        long durationMs,
                        LocalDateTime firedAt,
                        Integer eventSequence) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.CLIENT_RESOURCE_READ)
                                .module(AuditModule.MCP_OUTBOUND)
                                .status(AuditStatus.FAILURE)
                                .severity(AuditSeverity.ERROR)
                                .sessionId(sessionId)
                                .serverName(serverName)
                                .capabilityName(resourceUri)
                                .capabilityType("RESOURCE")
                                .protocolMethod("resources/read")
                                .correlationId(correlationId)
                                .requestPayload(toJson(Map.of("uri", resourceUri)))
                                .errorCode(GatewayErrorCode.INTERNAL_ERROR.getCode())
                                .errorMessage(errorMessage)
                                .durationMs(durationMs)
                                .timestamp(firedAt)
                                .eventSequence(eventSequence)
                                .build());
        }

        @Async("auditExecutor")
        public void auditClientNotificationReceived(String sessionId,
                        String serverName,
                        String notificationType) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.CLIENT_NOTIFICATION_RECEIVED)
                                .module(AuditModule.MCP_OUTBOUND)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .sessionId(sessionId)
                                .serverName(serverName)
                                .protocolMethod(notificationType)
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(Map.of(
                                                "notification", notificationType,
                                                "serverName", serverName,
                                                "description", "Enterprise MCP server '" + serverName
                                                                + "' sent " + notificationType + " notification")))
                                .build());
        }

        @Async("auditExecutor")
        public void auditServerSessionInitialized(String sessionId,
                        String protocolVersion,
                        Object clientInfo,
                        Object clientCapabilities,
                        String requestId,
                        String agentName) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.SERVER_SESSION_INITIALIZED)
                                .module(AuditModule.MCP_INBOUND)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .sessionId(sessionId)
                                .agentName(agentName)
                                .protocolMethod("initialize")
                                .protocolVersion(protocolVersion)
                                .requestId(requestId)
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(Map.of(
                                                "clientInfo", clientInfo != null ? clientInfo : Map.of(),
                                                "clientCapabilities",
                                                clientCapabilities != null ? clientCapabilities : Map.of())))
                                .build());
        }

        @Async("auditExecutor")
        public void auditServerToolsListRequested(String sessionId,
                        int toolCount,
                        long durationMs,
                        String requestId,
                        String agentName) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.SERVER_TOOLS_LIST_REQUESTED)
                                .module(AuditModule.MCP_INBOUND)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .sessionId(sessionId)
                                .agentName(agentName)
                                .requestId(requestId)
                                .protocolMethod("tools/list")
                                .correlationId(generateCorrelationId())
                                .responsePayload(toJson(Map.of("toolCount", toolCount)))
                                .durationMs(durationMs)
                                .build());
        }

        @Async("auditExecutor")
        public void auditServerResourcesListRequested(String sessionId,
                        int resourceCount,
                        long durationMs,
                        String requestId,
                        String agentName) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.SERVER_RESOURCES_LIST_REQUESTED)
                                .module(AuditModule.MCP_INBOUND)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .sessionId(sessionId)
                                .agentName(agentName)
                                .requestId(requestId)
                                .protocolMethod("resources/list")
                                .correlationId(generateCorrelationId())
                                .responsePayload(toJson(Map.of("resourceCount", resourceCount)))
                                .durationMs(durationMs)
                                .build());
        }

        @Async("auditExecutor")
        public void auditServerPromptsListRequested(String sessionId,
                        int promptCount,
                        long durationMs,
                        String requestId,
                        String agentName) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.SERVER_PROMPTS_LIST_REQUESTED)
                                .module(AuditModule.MCP_INBOUND)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .sessionId(sessionId)
                                .agentName(agentName)
                                .requestId(requestId)
                                .protocolMethod("prompts/list")
                                .correlationId(generateCorrelationId())
                                .responsePayload(toJson(Map.of("promptCount", promptCount)))
                                .durationMs(durationMs)
                                .build());
        }

        /**
         * A list request on a session whose reply showed the agent nothing: the list failed (the reply was an error,
         * passed on as it was), or the gateway refused a reply it couldn't check against the agent's profile. The
         * record counts what the agent was shown (none) and says why, instead of reporting the list as answered.
         */
        @Async("auditExecutor")
        public void auditServerListFailed(String sessionId,
                        String protocolMethod,
                        long durationMs,
                        String requestId,
                        String agentName,
                        String why) {
                AuditEventType eventType;
                String countKey;
                switch (protocolMethod) {
                        case "prompts/list" -> {
                                eventType = AuditEventType.SERVER_PROMPTS_LIST_REQUESTED;
                                countKey = "promptCount";
                        }
                        case "resources/list", "resources/templates/list" -> {
                                eventType = AuditEventType.SERVER_RESOURCES_LIST_REQUESTED;
                                countKey = "resourceCount";
                        }
                        default -> {
                                eventType = AuditEventType.SERVER_TOOLS_LIST_REQUESTED;
                                countKey = "toolCount";
                        }
                }
                persist(GatewayAuditLog.builder()
                                .eventType(eventType)
                                .module(AuditModule.MCP_INBOUND)
                                .status(AuditStatus.FAILURE)
                                .severity(AuditSeverity.WARN)
                                .sessionId(sessionId)
                                .agentName(agentName)
                                .requestId(requestId)
                                .protocolMethod(protocolMethod)
                                .correlationId(generateCorrelationId())
                                .responsePayload(toJson(Map.of(countKey, 0)))
                                .errorMessage(why)
                                .durationMs(durationMs)
                                .build());
        }

        @Async("auditExecutor")
        public void auditServerNotificationReceived(String sessionId,
                        String method,
                        Object params,
                        String agentName) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.SERVER_NOTIFICATION_RECEIVED)
                                .module(AuditModule.MCP_INBOUND)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.DEBUG)
                                .sessionId(sessionId)
                                .agentName(agentName)
                                .protocolMethod(method)
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(Map.of(
                                                "method", method != null ? method : "unknown",
                                                "params", params != null ? params : Map.of())))
                                .build());
        }

        public void auditServerSessionDisconnectedSync(String sessionId, String agentName) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.SERVER_SESSION_DISCONNECTED)
                                .module(AuditModule.MCP_INBOUND)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .sessionId(sessionId)
                                .agentName(agentName)
                                .correlationId(generateCorrelationId())
                                .build());
        }

        /**
         * A session that ended while the gateway runs: replaced because the same person or service identity opened a
         * new one with the agent, or ended by its client. Written in the background (build order step 56): only the
         * records a step or an approval answer depends on are written before the gateway acts, so a record that can't
         * be saved, or a database slow to answer, never stops or holds a session's opening or its client's close. A
         * loss is counted, as for every background record. The synchronous variant is kept for the gateway's stop,
         * where a background write would race the closing database pool.
         */
        @Async("auditExecutor")
        public void auditServerSessionDisconnected(String sessionId, String agentName) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.SERVER_SESSION_DISCONNECTED)
                                .module(AuditModule.MCP_INBOUND)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .sessionId(sessionId)
                                .agentName(agentName)
                                .correlationId(generateCorrelationId())
                                .build());
        }

        /**
         * The gateway closed a session itself, for the reason given in plain words (engine plan Step 50): its opening
         * couldn't be registered, its sign-in opened more sessions than allowed, or the library behind the door had
         * dropped it.
         */
        @Async("auditExecutor")
        public void auditServerSessionClosedByGateway(String sessionId, String agentName, String reason) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.SERVER_SESSION_DISCONNECTED)
                                .module(AuditModule.MCP_INBOUND)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.WARN)
                                .sessionId(sessionId)
                                .agentName(agentName)
                                .correlationId(generateCorrelationId())
                                .errorMessage(reason)
                                .build());
        }

        @Async("auditExecutor")
        public void auditServerSessionIdleReaped(String sessionId, String agentName,
                        long idleDurationMs) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.SERVER_SESSION_IDLE_REAPED)
                                .module(AuditModule.MCP_INBOUND)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.WARN)
                                .sessionId(sessionId)
                                .agentName(agentName)
                                .correlationId(generateCorrelationId())
                                .durationMs(idleDurationMs)
                                .errorMessage("Session reaped: idle timeout exceeded")
                                .build());
        }

        /**
         * A request on a session the gateway no longer knows (its owner ended it, it was closed after a period of
         * inactivity, or it's from before a restart), recorded as its sender's: {@code sender} is the request's own
         * sign-in, the tenant that sign-in belongs to and the address it came from. Nothing is filled in from whoever
         * owned the session, who may not be who sent it (M1: such a record named no one and was filed under no
         * tenant, so the tenant's administrators never saw it).
         */
        @Async("auditExecutor")
        public void auditServerRequestRejected(String sessionId, String agentName, JsonNode requestJson,
                        String errorMessage, AuditIdentityContext sender) {

                String requestId = "null";
                String method = "unknown";
                if (requestJson != null) {
                        if (requestJson.has("id")) {
                                requestId = requestJson.get("id").asText();
                        }
                        if (requestJson.has("method")) {
                                method = requestJson.get("method").asText();
                        }
                }
                AuditIdentityContext from = sender != null ? sender
                                : new AuditIdentityContext(null, null, null, null, null, null, null);

                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.SERVER_REQUEST_REJECTED)
                                .module(AuditModule.MCP_INBOUND)
                                .status(AuditStatus.DENIED)
                                .severity(AuditSeverity.WARN)
                                .sessionId(sessionId)
                                .agentName(agentName)
                                .requestId(requestId)
                                .protocolMethod(method)
                                .tokenType(from.tokenType())
                                .userIdentity(from.userIdentity())
                                .humanUserId(from.humanUserId())
                                .nhiId(from.nhiId())
                                .authMethod(from.authMethod())
                                .authIdentity(from.authIdentity())
                                .agentClientId(from.agentClientId())
                                .agentRoles(from.agentRoles())
                                .sourceIp(cut(from.sourceIp(), 64))
                                .wsTenantName(from.wsTenantName())
                                .correlationId(generateCorrelationId())
                                .errorCode(GatewayErrorCode.REQUEST_TIMEOUT.getCode())
                                .errorMessage(errorMessage)
                                .requestPayload(toJson(requestJson))
                                .build(), true, false);
        }

        @Async("auditExecutor")
        public void auditRegistryCapabilityRegistered(String sessionId,
                        String serverName,
                        String publicName,
                        String capabilityType) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.REGISTRY_CAPABILITY_REGISTERED)
                                .module(AuditModule.CAPABILITY_REGISTRY)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .sessionId(sessionId)
                                .serverName(serverName)
                                .capabilityName(publicName)
                                .capabilityType(capabilityType)
                                .correlationId(generateCorrelationId())
                                .build());
        }

        /**
         * Records that a downstream A2A agent was registered via the admin path — distinct from the per-skill
         * capability events — so the trail unambiguously shows whether the agent was newly onboarded or an
         * already-registered agent whose card was re-ingested. The comment states which, in plain words.
         */
        @Async("auditExecutor")
        public void auditAgentRegistered(String agentName, String baseUrl, String cardName,
                        int skillCount, boolean newlyRegistered) {
                String comment = newlyRegistered
                                ? "New A2A agent '" + agentName + "' registered from " + baseUrl + " — "
                                        + skillCount + " skill(s)."
                                : "A2A agent '" + agentName + "' already registered — endpoint + "
                                        + skillCount + " skill(s) refreshed.";
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.AGENT_REGISTERED)
                                .module(AuditModule.AGENT_REGISTRY)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .agentName(agentName)
                                .correlationId(generateCorrelationId())
                                .comment(comment)
                                .responsePayload(toJson(Map.of(
                                                "baseUrl", baseUrl == null ? "" : baseUrl,
                                                "cardName", cardName == null ? "" : cardName,
                                                "skillsRegistered", skillCount,
                                                "newlyRegistered", newlyRegistered)))
                                .build());
        }

        @Async("auditExecutor")
        public void auditRegistryCapabilityRemoved(String sessionId,
                        String serverName,
                        String publicName,
                        String capabilityType) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.REGISTRY_CAPABILITY_REMOVED)
                                .module(AuditModule.CAPABILITY_REGISTRY)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .sessionId(sessionId)
                                .serverName(serverName)
                                .capabilityName(publicName)
                                .capabilityType(capabilityType)
                                .correlationId(generateCorrelationId())
                                .build());
        }

        @Async("auditExecutor")
        public void auditRegistryBulkLoad(String sessionId,
                        String serverName,
                        int toolCount,
                        int resourceCount,
                        int promptCount,
                        long durationMs) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.REGISTRY_BULK_LOAD)
                                .module(AuditModule.CAPABILITY_REGISTRY)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .sessionId(sessionId)
                                .serverName(serverName)
                                .correlationId(generateCorrelationId())
                                .responsePayload(toJson(Map.of(
                                                "toolCount", toolCount,
                                                "resourceCount", resourceCount,
                                                "promptCount", promptCount)))
                                .durationMs(durationMs)
                                .build());
        }

        @Async("auditExecutor")
        public void auditRegistryServerRefresh(String sessionId,
                        String serverName,
                        AuditStatus status,
                        String errorMessage,
                        long durationMs) {
                GatewayAuditLog.GatewayAuditLogBuilder builder = GatewayAuditLog.builder()
                                .eventType(AuditEventType.REGISTRY_SERVER_REFRESH)
                                .module(AuditModule.CAPABILITY_REGISTRY)
                                .status(status)
                                .severity(status == AuditStatus.SUCCESS ? AuditSeverity.INFO : AuditSeverity.ERROR)
                                .sessionId(sessionId)
                                .serverName(serverName)
                                .correlationId(generateCorrelationId())
                                .durationMs(durationMs);

                if (errorMessage != null) {
                        builder.errorCode(GatewayErrorCode.REGISTRY_ERROR.getCode())
                                        .errorMessage(errorMessage);
                }

                persist(builder.build());
        }

        @Async("auditExecutor")
        public void auditNotificationBroadcast(String reason,
                        String serverConfigName,
                        int toolsAdded, int toolsUpdated, int toolsRemoved,
                        int promptsAdded, int promptsUpdated, int promptsRemoved,
                        int resourcesAdded, int resourcesUpdated, int resourcesRemoved,
                        boolean toolsNotified, boolean promptsNotified, boolean resourcesNotified,
                        List<String> notifiedAgents) {
                List<String> notified = new java.util.ArrayList<>();
                if (toolsNotified) notified.add("tools");
                if (promptsNotified) notified.add("prompts");
                if (resourcesNotified) notified.add("resources");

                // A listing worked out again for every server (a label approved or changed, build order step 41) has
                // no one server: the record is kept without it rather than lost.
                Map<String, Object> payload = new java.util.LinkedHashMap<>();
                if (reason != null) payload.put("reason", reason);
                if (serverConfigName != null) payload.put("serverConfigName", serverConfigName);
                Map<String, Object> changes = new java.util.LinkedHashMap<>();
                changes.put("tools", counts(toolsAdded, toolsUpdated, toolsRemoved));
                changes.put("prompts", counts(promptsAdded, promptsUpdated, promptsRemoved));
                changes.put("resources", counts(resourcesAdded, resourcesUpdated, resourcesRemoved));
                payload.put("changes", changes);
                payload.put("notificationsSent", notified);
                payload.put("notifiedAgents", notifiedAgents != null ? notifiedAgents : List.of());

                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.REGISTRY_NOTIFICATION_BROADCAST)
                                .module(AuditModule.CAPABILITY_REGISTRY)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .serverName(serverConfigName)
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(payload))
                                .build());
        }

        private static Map<String, Integer> counts(int added, int updated, int removed) {
                Map<String, Integer> m = new java.util.LinkedHashMap<>();
                m.put("added", added);
                m.put("updated", updated);
                m.put("removed", removed);
                return m;
        }

        @Async("auditExecutor")
        public void auditProfileNotificationBroadcast(String reason,
                        String profileName,
                        java.util.UUID profileId,
                        List<String> affectedAgents,
                        List<String> notifiedAgents) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.REGISTRY_NOTIFICATION_BROADCAST)
                                .module(AuditModule.CAPABILITY_REGISTRY)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(Map.of(
                                                "reason", reason,
                                                "profileName", profileName,
                                                "profileId", profileId != null ? profileId.toString() : "",
                                                "affectedAgents", affectedAgents != null ? affectedAgents : List.of(),
                                                "notifiedAgents", notifiedAgents != null ? notifiedAgents : List.of(),
                                                "notificationsSent", List.of("tools", "prompts", "resources"))))
                                .build());
        }

        @Async("auditExecutor")
        public void auditOrchestrationToolExtracted(String correlationId,
                        String toolName,
                        String sessionId,
                        String requestId,
                        String agentName,
                        LocalDateTime firedAt, Integer eventSequence) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.ORCHESTRATION_TOOL_EXTRACTED)
                                .module(AuditModule.ORCHESTRATION_LAYER)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.DEBUG)
                                .correlationId(correlationId)
                                .sessionId(sessionId)
                                .agentName(agentName)
                                .requestId(requestId)
                                .capabilityName(toolName)
                                .capabilityType("TOOL")
                                .timestamp(firedAt)
                                .eventSequence(eventSequence)
                                .build());
        }

        @Async("auditExecutor")
        public void auditOrchestrationRegistryLookup(String correlationId,
                        String sessionId,
                        String publicCapabilityName,
                        String resolvedServerName,
                        long durationMs,
                        String requestId,
                        String agentName,
                        LocalDateTime firedAt, Integer eventSequence) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.ORCHESTRATION_REGISTRY_LOOKUP)
                                .module(AuditModule.ORCHESTRATION_LAYER)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.DEBUG)
                                .correlationId(correlationId)
                                .sessionId(sessionId)
                                .agentName(agentName)
                                .requestId(requestId)
                                .capabilityName(publicCapabilityName)
                                .serverName(resolvedServerName)
                                .durationMs(durationMs)
                                .timestamp(firedAt)
                                .eventSequence(eventSequence)
                                .build());
        }

        @Async("auditExecutor")
        public void auditOrchestrationCallForwarded(String correlationId,
                        String sessionId,
                        String serverName,
                        String toolName,
                        long durationMs,
                        String requestId,
                        String agentName,
                        LocalDateTime firedAt, Integer eventSequence,
                        String capabilityType, String responseText) {
                auditOrchestrationCallForwarded(correlationId, sessionId, serverName, toolName, durationMs, requestId,
                                agentName, firedAt, eventSequence, capabilityType, responseText, false);
        }

        /**
         * The same marker, noting when the other side itself reported a problem: another agent's task that didn't
         * complete (M2 Stage 8). The record stays a success (the call came back), and its payload carries
         * {@code "downstreamFailed": true} so the run report can say the other agent reported a problem.
         */
        public void auditOrchestrationCallForwarded(String correlationId,
                        String sessionId,
                        String serverName,
                        String toolName,
                        long durationMs,
                        String requestId,
                        String agentName,
                        LocalDateTime firedAt, Integer eventSequence,
                        String capabilityType, String responseText, boolean downstreamFailed) {
                auditOrchestrationCallForwarded(correlationId, sessionId, serverName, toolName, durationMs, requestId,
                                agentName, firedAt, eventSequence, capabilityType, responseText, downstreamFailed,
                                false);
        }

        /**
         * Build order step 96: the same marker for a tool answer that Watch only let through though it didn't match
         * the shape the tool declares, so On would have withheld it. Its payload carries
         * {@code "wouldWithholdAnswer": true}, so the run report can say so.
         */
        @Async("auditExecutor")
        public void auditOrchestrationCallForwarded(String correlationId,
                        String sessionId,
                        String serverName,
                        String toolName,
                        long durationMs,
                        String requestId,
                        String agentName,
                        LocalDateTime firedAt, Integer eventSequence,
                        String capabilityType, String responseText, boolean downstreamFailed,
                        boolean wouldWithholdAnswer) {
                GatewayAuditLog.GatewayAuditLogBuilder entry = GatewayAuditLog.builder()
                                .eventType(AuditEventType.ORCHESTRATION_RESPONSE_RETURNED)
                                .module(AuditModule.ORCHESTRATION_LAYER)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .correlationId(correlationId)
                                .sessionId(sessionId)
                                .agentName(agentName)
                                .requestId(requestId)
                                .serverName(serverName)
                                .capabilityName(toolName)
                                .capabilityType(capabilityType != null ? capabilityType : "TOOL")
                                .protocolMethod("tools/call")
                                .durationMs(durationMs)
                                .timestamp(firedAt)
                                .eventSequence(eventSequence);
                // Retain the downstream response only where nothing else keeps it. MCP tools/resources are
                // persisted by their client-service layer; A2A skills and MCP prompts have no such layer, so this
                // shared orchestration marker is where their body is kept for the egress post-processor to reprocess.
                // Callers pass a body for skills and prompts (null for tool/resource) to avoid double-storing.
                Map<String, Object> payload = new LinkedHashMap<>();
                if (responseText != null && !responseText.isBlank()) {
                        payload.put("content", responseText);
                }
                if (downstreamFailed) {
                        payload.put("downstreamFailed", true);
                }
                if (wouldWithholdAnswer) {
                        payload.put("wouldWithholdAnswer", true);
                }
                if (!payload.isEmpty()) {
                        entry.responsePayload(toJson(payload));
                }
                persist(entry.build());
        }

        /** Resolve the tenant for a request: the per-session identity context, else the request-thread tenant. */
        public String resolveTenant(String sessionId) {
                if (sessionId != null) {
                        AuditIdentityContext ctx = sessionIdentityCache.get(sessionId);
                        if (ctx != null && ctx.wsTenantName() != null) {
                                return ctx.wsTenantName();
                        }
                }
                // Session-less data planes (A2A) carry the tenant on the request thread (TenantContext), not a
                // per-session cache — so fall back to it. MCP sessions hit the cache above and are unaffected.
                return TenantContext.get();
        }

        /**
         * Tenant for an async-persisted audit row. The {@code @PrePersist} tenant listener can't fire on the
         * audit executor thread (no {@code TenantContext} there), so resolve it explicitly: the per-session
         * identity cache first, then the request-scoped MDC tenant (captured at submission time). MDC is the
         * safety net for the stateless path, whose per-request identity is evicted as soon as the request
         * returns — before this async row is guaranteed to have persisted.
         */
        private String resolveTenantForAudit(String sessionId) {
                String tenant = resolveTenant(sessionId);
                if (tenant == null) {
                        tenant = org.slf4j.MDC.get("wsTenant");
                }
                return tenant;
        }

        @Async("auditExecutor")
        public void auditStsTokenMinted(String correlationId,
                        String sessionId,
                        String tenant,
                        String serverName,
                        String capabilityName,
                        String capabilityType,
                        MintedToken minted,
                        long ttlSeconds,
                        java.util.List<java.util.Map<String, Object>> actChain,
                        String requestId,
                        LocalDateTime firedAt, Integer eventSequence,
                        java.util.Map<String, Object> taskRef) {
                // Full token receipt (everything the minted JWT carried, except the raw token itself),
                // so an auditor can reconstruct exactly what was granted, to whom, by which key, for how long.
                java.util.Map<String, Object> payload = new java.util.LinkedHashMap<>();
                payload.put("jti", minted.jti());
                payload.put("trace_id", org.slf4j.MDC.get("traceId")); // umbrella (also the trace_id column)
                payload.put("corr_id", correlationId);                 // per-leg (also the correlation_id column)
                payload.put("kid", minted.kid());
                payload.put("alg", minted.alg());
                payload.put("tokenType", "OBO");
                payload.put("iss", minted.issuer());
                payload.put("sub", minted.subject());
                payload.put("aud", minted.audience());
                payload.put("scope", minted.scope());
                payload.put("ttlSeconds", ttlSeconds);
                payload.put("issuedAt", minted.issuedAt() != null ? minted.issuedAt().toString() : null);
                payload.put("expiresAt", minted.expiresAt() != null ? minted.expiresAt().toString() : null);
                payload.put("act_chain", actChain);
                if (actChain != null && !actChain.isEmpty()) {
                        payload.put("actor", actChain.get(actChain.size() - 1));
                }
                payload.put("obo_invariants", minted.oboInvariants()); // Hardening 10 — integrity status, faithful to the token
                if (taskRef != null) {
                        // Intent (piece 6): the person's task sealed into this token ({id, s256}; never the words)
                        payload.put(com.ws.wsAgenticSecurityGateway.sts.model.TaskRefClaim.NAME, taskRef);
                }
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.STS_TOKEN_MINTED)
                                .module(AuditModule.STS)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .correlationId(correlationId)
                                .sessionId(sessionId)
                                .wsTenantName(tenant)
                                .serverName(serverName)
                                .capabilityName(capabilityName)
                                .capabilityType(capabilityType)
                                .protocolMethod("sts/mint")
                                .requestId(requestId)
                                .responsePayload(objectMapper.valueToTree(payload))
                                .timestamp(firedAt)
                                .eventSequence(eventSequence)
                                .build());
        }

        /**
         * A per-tenant STS signing key was rotated: a fresh ACTIVE key now signs OBO tokens and the previous
         * key(s) were demoted to RETIRING. {@code trigger} is {@code "manual"} (admin) or {@code "auto"} (policy
         * sweep). Non-request-scoped — tenant is passed explicitly (the sweep has no {@code TenantContext}).
         */
        @Async("auditExecutor")
        public void auditStsKeyRotated(String tenant, String newKid,
                        List<String> retiredKids, String trigger) {
                Map<String, Object> payload = new LinkedHashMap<>();
                payload.put("newKid", newKid != null ? newKid : "");
                payload.put("retiredKids", retiredKids != null ? retiredKids : List.of());
                payload.put("trigger", trigger != null ? trigger : "manual");
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.STS_KEY_ROTATED)
                                .module(AuditModule.STS)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.WARN)
                                .wsTenantName(tenant)
                                .capabilityName(newKid)
                                .protocolMethod("sts/keys/rotate")
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(payload))
                                .build());
        }

        /**
         * An STS signing key reached the terminal RETIRED state after its JWKS grace window: dropped from the
         * JWKS and its private material scrubbed. One row per retired {@code kid}. Non-request-scoped — the
         * retire sweep has no {@code TenantContext}, so tenant is passed explicitly.
         */
        @Async("auditExecutor")
        public void auditStsKeyRetired(String tenant, String kid) {
                Map<String, Object> payload = new LinkedHashMap<>();
                payload.put("kid", kid != null ? kid : "");
                payload.put("note", "Dropped from JWKS; private key material scrubbed; kept as bounded rotation history.");
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.STS_KEY_RETIRED)
                                .module(AuditModule.STS)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .wsTenantName(tenant)
                                .capabilityName(kid)
                                .protocolMethod("sts/keys/retire")
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(payload))
                                .build());
        }

        @Async("auditExecutor")
        public void auditOrchestrationError(String correlationId,
                        String sessionId,
                        String serverName,
                        String capabilityName,
                        GatewayErrorCode errorCode,
                        String errorMessage,
                        String requestId,
                        String agentName,
                        LocalDateTime firedAt, Integer eventSequence) {
                auditOrchestrationError(correlationId, sessionId, serverName, capabilityName, errorCode, errorMessage,
                                requestId, agentName, firedAt, eventSequence, false);
        }

        /**
         * As {@link #auditOrchestrationError(String, String, String, String, GatewayErrorCode, String, String, String,
         * LocalDateTime, Integer)}, saying too whether the gateway knows the call never left it (the server isn't
         * connected or couldn't be reached, or its session was gone before the send). Such a record carries
         * {@code {"sent": false}}, so a run's report doesn't count a failed attempt's tool-call record as a call that
         * was sent (found in build order step 69's live check, where a call to a server that couldn't be reached read
         * "Sent").
         */
        @Async("auditExecutor")
        public void auditOrchestrationError(String correlationId,
                        String sessionId,
                        String serverName,
                        String capabilityName,
                        GatewayErrorCode errorCode,
                        String errorMessage,
                        String requestId,
                        String agentName,
                        LocalDateTime firedAt, Integer eventSequence, boolean notSent) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.ORCHESTRATION_ERROR)
                                .module(AuditModule.ORCHESTRATION_LAYER)
                                .status(AuditStatus.ERROR)
                                .severity(AuditSeverity.ERROR)
                                .correlationId(correlationId)
                                .sessionId(sessionId)
                                .agentName(agentName)
                                .requestId(requestId)
                                .serverName(serverName)
                                .capabilityName(capabilityName)
                                .errorCode(errorCode.getCode())
                                .errorMessage(errorMessage)
                                .responsePayload(notSent ? notSentMark() : null)
                                .timestamp(firedAt)
                                .eventSequence(eventSequence)
                                .build());
        }

        /** The mark of a call the gateway knows never left it: {@code {"sent": false}}. */
        static com.fasterxml.jackson.databind.JsonNode notSentMark() {
                return com.fasterxml.jackson.databind.node.JsonNodeFactory.instance.objectNode().put("sent", false);
        }

        @Async("auditExecutor")
        public void auditPdpEvaluationRequested(String correlationId,
                        String sessionId,
                        String subject,
                        String resource,
                        String action,
                        String serverName,
                        Object context,
                        String requestId,
                        String agentName,
                        LocalDateTime firedAt, Integer eventSequence) {
                persistPdp(PdpAuditLog.builder()
                                .eventType(AuditEventType.PDP_EVALUATION_REQUESTED)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .correlationId(correlationId)
                                .wsTenantName(resolveTenantForAudit(sessionId))
                                .pdpSubject(subject)
                                .pdpResource(resource)
                                .pdpAction(action)
                                .pdpContext(toJson(context))
                                .build());

                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.PDP_EVALUATION_REQUESTED)
                                .module(AuditModule.PDP)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .correlationId(correlationId)
                                .sessionId(sessionId)
                                .agentName(agentName)
                                .capabilityName(resource)
                                .serverName(serverName)
                                .protocolMethod(action)
                                .requestId(requestId)
                                .requestPayload(toJson(context))
                                .timestamp(firedAt)
                                .eventSequence(eventSequence)
                                .build());
        }

        @Async("auditExecutor")
        public void auditPdpDecisionRendered(String correlationId,
                        String sessionId,
                        String subject,
                        String resource,
                        String action,
                        String decision,
                        String decidedBy,
                        String reason,
                        String serverName,
                        Object context,
                        long durationMs,
                        String requestId,
                        String agentName,
                        LocalDateTime firedAt, Integer eventSequence) {
                writePdpDecision(correlationId, sessionId, subject, resource, action, decision, decidedBy, reason,
                                serverName, context, durationMs, requestId, agentName, firedAt, eventSequence, null,
                                null);
        }

        /**
         * Watch only (M0b): the decision of a step whose enforced answer is Off's, with what On would have done beside
         * it. The enforced columns read exactly as Off's; On's answer goes only into the would-have columns, which are
         * never enforced and never shown to the person.
         */
        @Async("auditExecutor")
        public void auditPdpDecisionWatched(String correlationId,
                        String sessionId,
                        String subject,
                        String resource,
                        String action,
                        String decision,
                        String decidedBy,
                        String reason,
                        String serverName,
                        Object context,
                        long durationMs,
                        String requestId,
                        String agentName,
                        LocalDateTime firedAt, Integer eventSequence, WouldHave wouldHave) {
                writePdpDecision(correlationId, sessionId, subject, resource, action, decision, decidedBy, reason,
                                serverName, context, durationMs, requestId, agentName, firedAt, eventSequence, null,
                                wouldHave);
        }

        /**
         * Intent-authZ MVP: the re-check of an action the person approved (piece 9). The engine's own answer is kept
         * (it still asks the person), but the person's approval answers it and the action goes ahead, so both rows read
         * SUCCESS, the ledger's reason and the row's note say so, and the decision carries the hold
         * ({@code answeredByApproval}). Without this, the run's decision read as a refusal while the action ran.
         */
        @Async("auditExecutor")
        public void auditPdpDecisionAnsweredByApproval(String correlationId,
                        String sessionId,
                        String subject,
                        String resource,
                        String action,
                        String decision,
                        String decidedBy,
                        String reason,
                        String serverName,
                        Object context,
                        long durationMs,
                        String requestId,
                        String agentName,
                        LocalDateTime firedAt, Integer eventSequence, String holdId) {
                writePdpDecision(correlationId, sessionId, subject, resource, action, decision, decidedBy, reason,
                                serverName, context, durationMs, requestId, agentName, firedAt, eventSequence,
                                holdId != null ? holdId : "unknown", null);
        }

        /** A step's decision as its two rows: the decision ledger's and the timeline's. */
        private record DecisionRows(PdpAuditLog ledger, GatewayAuditLog timeline) {
        }

        /**
         * Both decision rows, written in the background; {@code answeredBy} is the approving hold for an approved run's
         * re-check, else null; {@code wouldHave} is Watch only's answer for On (M0b), else null.
         */
        private void writePdpDecision(String correlationId, String sessionId, String subject, String resource,
                        String action, String decision, String decidedBy, String reason, String serverName,
                        Object context, long durationMs, String requestId, String agentName,
                        LocalDateTime firedAt, Integer eventSequence, String answeredBy, WouldHave wouldHave) {
                DecisionRows rows = decisionRows(correlationId, sessionId, subject, resource, action, decision,
                                decidedBy, reason, serverName, context, durationMs, requestId, agentName, firedAt,
                                eventSequence, answeredBy, wouldHave);
                persistPdp(rows.ledger());
                persist(rows.timeline());
        }

        /**
         * Build order step 56: the decision rows of a step the intent engine decided (its state is On, or it is an
         * approved run), written now on the caller's thread, both in one transaction or neither, before the gateway acts
         * on the decision. When they can't be saved the loss is counted under {@code ifLost} and
         * {@link RecordNotSavedException} is thrown, so the caller refuses what the record was for. {@code answeredBy}
         * as for the background rows.
         */
        public void recordPdpDecisionNow(AuditGapTracker.Reason ifLost, String correlationId, String sessionId,
                        String subject, String resource, String action, String decision, String decidedBy,
                        String reason, String serverName, Object context, long durationMs, String requestId,
                        String agentName, LocalDateTime firedAt, Integer eventSequence, String answeredBy) {
                DecisionRows rows;
                try {
                        rows = decisionRows(correlationId, sessionId, subject, resource, action, decision, decidedBy,
                                        reason, serverName, context, durationMs, requestId, agentName, firedAt,
                                        eventSequence, answeredBy, null);
                        preparePdp(rows.ledger());
                        prepare(rows.timeline(), true, true);
                } catch (RuntimeException e) {
                        // A row that can't even be built is a record that can't be saved: refused the same way.
                        String tenant = resolveTenantForAudit(sessionId);
                        mustWrite().write(tenant, ifLost, () -> {
                                throw e;
                        });
                        return;
                }
                mustWrite().write(rows.ledger().getWsTenantName(), ifLost, () -> {
                        pdpRepository.saveAndFlush(rows.ledger());
                        repository.saveAndFlush(rows.timeline());
                        chainNow(List.of(rows.ledger().getWsTenantName(), rows.timeline().getWsTenantName()),
                                        List.of(RecordChain.Entry.ledger(rows.ledger().getId()),
                                                        RecordChain.Entry.timeline(rows.timeline().getId())));
                });
        }

        /** The two decision rows, built as every decision is. */
        private DecisionRows decisionRows(String correlationId, String sessionId, String subject, String resource,
                        String action, String decision, String decidedBy, String reason, String serverName,
                        Object context, long durationMs, String requestId, String agentName,
                        LocalDateTime firedAt, Integer eventSequence, String answeredBy, WouldHave wouldHave) {
                boolean goesAhead = "ALLOW".equalsIgnoreCase(decision) || answeredBy != null;
                AuditStatus decisionStatus = goesAhead ? AuditStatus.SUCCESS : AuditStatus.DENIED;
                AuditSeverity decisionSeverity = goesAhead ? AuditSeverity.INFO : AuditSeverity.WARN;
                if (answeredBy != null) {
                        String note = "Answered by the person's approval (ref " + answeredBy + ").";
                        reason = reason != null && !reason.isBlank() ? reason + " " + note : note;
                }

                PdpAuditLog ledger = PdpAuditLog.builder()
                                .eventType(AuditEventType.PDP_DECISION_RENDERED)
                                .status(decisionStatus)
                                .severity(decisionSeverity)
                                .correlationId(correlationId)
                                .wsTenantName(resolveTenantForAudit(sessionId))
                                .pdpSubject(subject)
                                .pdpResource(resource)
                                .pdpAction(action)
                                .pdpDecision(decision)
                                // Authoritative deciding-policy + reason live here on the dedicated ledger (covers
                                // every case: matched policy id(s), or the DEFAULT_DENY / NO_POLICIES / EVAL_ERROR marker).
                                .pdpPolicyId(decidedBy != null && decidedBy.length() > 512 ? decidedBy.substring(0, 512) : decidedBy)
                                .pdpReason(reason != null && reason.length() > 1024 ? reason.substring(0, 1024) : reason)
                                .pdpContext(withAnswer(toJson(context), answeredBy))
                                .durationMs(durationMs)
                                .wouldDecision(wouldHave != null ? wouldHave.decision() : null)
                                .wouldPolicyId(wouldHave != null ? wouldHave.decidedBy() : null)
                                .wouldReason(wouldHave != null ? wouldHave.reason() : null)
                                .wouldDurationUs(wouldHave != null ? wouldHave.durationMicros() : null)
                                .wouldHold(wouldHave != null ? wouldHave.hold() : null)
                                .wouldCard(wouldHave != null ? wouldHave.card() : null)
                                .build();

                GatewayAuditLog timeline = GatewayAuditLog.builder()
                                .eventType(AuditEventType.PDP_DECISION_RENDERED)
                                .module(AuditModule.PDP)
                                .status(decisionStatus)
                                .severity(decisionSeverity)
                                .correlationId(correlationId)
                                .sessionId(sessionId)
                                .agentName(agentName)
                                .capabilityName(resource)
                                .serverName(serverName)
                                .protocolMethod(action)
                                // Timeline marker only: the decision verb in its proper column (no longer misfiled
                                // into capability_type), for the /logs feed + the activity roll-up. The deciding
                                // policy + reason are NOT persisted here — they live on pdp_audit_log (authoritative)
                                // and are merged onto this row in the chain view at read time.
                                .pdpDecision(decision)
                                .wouldDecision(wouldHave != null ? wouldHave.decision() : null)
                                .durationMs(durationMs)
                                .requestId(requestId)
                                .responsePayload(withAnswer(toJson(context), answeredBy))
                                .comment(answeredBy != null
                                                ? "The rules ask the person to confirm this; their approval (ref "
                                                                + answeredBy + ") answers it, so it goes ahead"
                                                : null)
                                .timestamp(firedAt)
                                .eventSequence(eventSequence)
                                .build();
                return new DecisionRows(ledger, timeline);
        }

        /** The decision's JSON, marked with the approving hold when the person's approval answered it. */
        private static JsonNode withAnswer(JsonNode context, String answeredBy) {
                if (answeredBy != null && context instanceof com.fasterxml.jackson.databind.node.ObjectNode o) {
                        o.put("answeredByApproval", answeredBy);
                }
                return context;
        }

        @Async("auditExecutor")
        public void auditPdpPolicyCreated(String policyName, String effect, String source,
                        String description, String policyText, String createdBy,
                        String tags, String originalPrompt,
                        Map<String, String> refs) {
                Map<String, Object> payload = new LinkedHashMap<>();
                payload.put("policyName", policyName != null ? policyName : "");
                payload.put("effect", effect != null ? effect : "");
                payload.put("source", source != null ? source : "MANUAL");
                payload.put("description", description != null ? description : "");
                payload.put("policyText", policyText != null ? policyText : "");
                payload.put("createdBy", createdBy != null ? createdBy : "");
                payload.put("tags", tags != null ? tags : "");
                payload.put("originalPrompt", originalPrompt != null ? originalPrompt : "");
                if (refs != null) {
                        payload.put("referencedAgent", refs.getOrDefault("agentName", ""));
                        payload.put("referencedCapability", refs.getOrDefault("capabilityName", ""));
                        payload.put("referencedCapabilityType", refs.getOrDefault("capabilityType", ""));
                        payload.put("referencedServer", refs.getOrDefault("serverName", ""));
                        payload.put("referencedAction", refs.getOrDefault("actionName", ""));
                }

                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.PDP_POLICY_CREATED)
                                .module(AuditModule.PDP)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .agentName(refs != null ? refs.get("agentName") : null)
                                .serverName(refs != null ? refs.get("serverName") : null)
                                .capabilityName(policyName)
                                .capabilityType(effect)
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(payload))
                                .build());
        }

        @Async("auditExecutor")
        public void auditPdpPolicyUpdated(String policyName, String changedFields,
                        String description, String policyText, String effect,
                        String tags, Map<String, String> refs) {
                Map<String, Object> payload = new LinkedHashMap<>();
                payload.put("policyName", policyName != null ? policyName : "");
                payload.put("changedFields", changedFields != null ? changedFields : "");
                payload.put("description", description != null ? description : "");
                payload.put("policyText", policyText != null ? policyText : "");
                payload.put("effect", effect != null ? effect : "");
                payload.put("tags", tags != null ? tags : "");
                if (refs != null) {
                        payload.put("referencedAgent", refs.getOrDefault("agentName", ""));
                        payload.put("referencedCapability", refs.getOrDefault("capabilityName", ""));
                        payload.put("referencedCapabilityType", refs.getOrDefault("capabilityType", ""));
                        payload.put("referencedServer", refs.getOrDefault("serverName", ""));
                        payload.put("referencedAction", refs.getOrDefault("actionName", ""));
                }

                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.PDP_POLICY_UPDATED)
                                .module(AuditModule.PDP)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .agentName(refs != null ? refs.get("agentName") : null)
                                .serverName(refs != null ? refs.get("serverName") : null)
                                .capabilityName(policyName)
                                .capabilityType(effect)
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(payload))
                                .build());
        }

        @Async("auditExecutor")
        public void auditPdpPolicyDeleted(String policyName) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.PDP_POLICY_DELETED)
                                .module(AuditModule.PDP)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.WARN)
                                .capabilityName(policyName)
                                .correlationId(generateCorrelationId())
                                .build());
        }

        @Async("auditExecutor")
        public void auditPdpPolicyToggled(String policyName, boolean enabled) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.PDP_POLICY_TOGGLED)
                                .module(AuditModule.PDP)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .capabilityName(policyName)
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(Map.of(
                                                "policyName", policyName != null ? policyName : "",
                                                "enabled", enabled)))
                                .build());
        }

        @Async("auditExecutor")
        public void auditPdpPolicyValidated(String cedarText, boolean valid, String error) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.PDP_POLICY_VALIDATED)
                                .module(AuditModule.PDP)
                                .status(valid ? AuditStatus.SUCCESS : AuditStatus.FAILURE)
                                .severity(AuditSeverity.INFO)
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(Map.of("policyText",
                                                cedarText != null && cedarText.length() > 500
                                                                ? cedarText.substring(0, 500) + "...[truncated]"
                                                                : (cedarText != null ? cedarText : ""))))
                                .errorMessage(error)
                                .build());
        }

        @Async("auditExecutor")
        public void auditPdpEngineReloaded(int policyCount) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.PDP_ENGINE_RELOADED)
                                .module(AuditModule.PDP)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(Map.of("policyCount", policyCount)))
                                .build());
        }

        @Async("auditExecutor")
        public void auditPdpLlmChatRequested(String prompt, int messageCount) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.PDP_LLM_CHAT_REQUESTED)
                                .module(AuditModule.PDP)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(Map.of(
                                                "prompt", prompt != null && prompt.length() > 500
                                                                ? prompt.substring(0, 500) + "...[truncated]"
                                                                : (prompt != null ? prompt : ""),
                                                "messageCount", messageCount)))
                                .build());
        }

        @Async("auditExecutor")
        public void auditPdpLlmChatCompleted(String prompt, String responseText,
                        long durationMs, boolean success) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.PDP_LLM_CHAT_COMPLETED)
                                .module(AuditModule.PDP)
                                .status(success ? AuditStatus.SUCCESS : AuditStatus.FAILURE)
                                .severity(success ? AuditSeverity.INFO : AuditSeverity.WARN)
                                .correlationId(generateCorrelationId())
                                .durationMs(durationMs)
                                .requestPayload(toJson(Map.of("prompt",
                                                prompt != null && prompt.length() > 500
                                                                ? prompt.substring(0, 500) + "...[truncated]"
                                                                : (prompt != null ? prompt : ""))))
                                .responsePayload(toJson(Map.of("response",
                                                responseText != null && responseText.length() > 500
                                                                ? responseText.substring(0, 500) + "...[truncated]"
                                                                : (responseText != null ? responseText : ""))))
                                .build());
        }

        @Async("auditExecutor")
        public void auditPdpCustomAttrCreated(String attrName, String valueSource, String dataType) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.PDP_CUSTOM_ATTR_CREATED)
                                .module(AuditModule.PDP)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .capabilityName(attrName)
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(Map.of(
                                                "attributeName", attrName != null ? attrName : "",
                                                "valueSource", valueSource != null ? valueSource : "",
                                                "dataType", dataType != null ? dataType : "")))
                                .build());
        }

        @Async("auditExecutor")
        public void auditPdpCustomAttrUpdated(String attrName) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.PDP_CUSTOM_ATTR_UPDATED)
                                .module(AuditModule.PDP)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .capabilityName(attrName)
                                .correlationId(generateCorrelationId())
                                .build());
        }

        @Async("auditExecutor")
        public void auditPdpCustomAttrDeleted(String attrName) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.PDP_CUSTOM_ATTR_DELETED)
                                .module(AuditModule.PDP)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.WARN)
                                .capabilityName(attrName)
                                .correlationId(generateCorrelationId())
                                .build());
        }

        @Async("auditExecutor")
        public void auditPdpCustomAttrToggled(String attrName, boolean enabled) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.PDP_CUSTOM_ATTR_TOGGLED)
                                .module(AuditModule.PDP)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .capabilityName(attrName)
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(Map.of(
                                                "attributeName", attrName != null ? attrName : "",
                                                "enabled", enabled)))
                                .build());
        }

        @Async("auditExecutor")
        public void auditServerConfigCreated(String serverName, String url) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.SERVER_CONFIG_CREATED)
                                .module(AuditModule.SERVER_CONFIG)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .serverName(serverName)
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(Map.of(
                                                "serverName", serverName,
                                                "url", url != null ? url : "")))
                                .comment("Server '" + serverName + "' created"
                                                + (url != null && !url.isBlank() ? " (url=" + url + ")" : ""))
                                .build());
        }

        @Async("auditExecutor")
        public void auditServerConfigUpdated(String serverName, String url, String comment) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.SERVER_CONFIG_UPDATED)
                                .module(AuditModule.SERVER_CONFIG)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .serverName(serverName)
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(Map.of(
                                                "serverName", serverName,
                                                "url", url != null ? url : "")))
                                .comment(comment)
                                .build());
        }

        @Async("auditExecutor")
        public void auditServerConfigDeleted(String serverName) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.SERVER_CONFIG_DELETED)
                                .module(AuditModule.SERVER_CONFIG)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.WARN)
                                .serverName(serverName)
                                .correlationId(generateCorrelationId())
                                .comment("Server '" + serverName + "' deleted")
                                .build());
        }

        /** One row per admin "Test Connection" (dry-run probe) — outcome + counts in the comment; no capability rows. */
        @Async("auditExecutor")
        public void auditServerConfigTested(String serverName, String url, boolean ok, String comment) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.SERVER_CONFIG_TESTED)
                                .module(AuditModule.SERVER_CONFIG)
                                .status(ok ? AuditStatus.SUCCESS : AuditStatus.FAILURE)
                                .severity(ok ? AuditSeverity.INFO : AuditSeverity.WARN)
                                .serverName(serverName)
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(Map.of(
                                                "serverName", serverName != null ? serverName : "",
                                                "url", url != null ? url : "",
                                                "ok", ok)))
                                .comment(comment)
                                .build());
        }

        public void auditAgentApproved(UUID agentId,
                        String agentName,
                        String agentVersion,
                        String previousApprovalStatus,
                        String adminActor,
                        String adminIp) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.AGENT_APPROVED)
                                .module(AuditModule.AGENT_REGISTRY)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .agentName(agentName)
                                .protocolMethod("admin/agents/approve")
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(Map.of(
                                                "agentId", agentId != null ? agentId.toString() : "",
                                                "agentName", agentName != null ? agentName : "unknown",
                                                "agentVersion", agentVersion != null ? agentVersion : "",
                                                "previousApprovalStatus",
                                                previousApprovalStatus != null ? previousApprovalStatus : "UNKNOWN",
                                                "newApprovalStatus", "APPROVED",
                                                "adminActor", adminActor != null ? adminActor : "unknown",
                                                "adminIp", adminIp != null ? adminIp : "unknown")))
                                .build());
        }

        public void auditAgentBlocked(UUID agentId,
                        String agentName,
                        String agentVersion,
                        String previousApprovalStatus,
                        String adminActor,
                        String adminIp,
                        int sessionsTerminated,
                        java.util.List<java.util.Map<String, Object>> affectedHumanUsers,
                        java.util.List<java.util.Map<String, Object>> affectedNhis) {
                java.util.Map<String, Object> payload = new java.util.LinkedHashMap<>();
                payload.put("agentId", agentId != null ? agentId.toString() : "");
                payload.put("agentName", agentName != null ? agentName : "unknown");
                payload.put("agentVersion", agentVersion != null ? agentVersion : "");
                payload.put("previousApprovalStatus", previousApprovalStatus != null ? previousApprovalStatus : "UNKNOWN");
                payload.put("newApprovalStatus", "BLOCKED");
                payload.put("adminActor", adminActor != null ? adminActor : "unknown");
                payload.put("adminIp", adminIp != null ? adminIp : "unknown");
                payload.put("sessionsTerminated", sessionsTerminated);
                payload.put("affectedHumanUsers", affectedHumanUsers != null ? affectedHumanUsers : java.util.List.of());
                payload.put("affectedNhis", affectedNhis != null ? affectedNhis : java.util.List.of());
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.AGENT_BLOCKED)
                                .module(AuditModule.AGENT_REGISTRY)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.WARN)
                                .agentName(agentName)
                                .protocolMethod("admin/agents/block")
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(payload))
                                .build());
        }

        public void auditAgentDeprovisioned(UUID agentId,
                        String agentName,
                        String agentVersion,
                        String previousStatus,
                        String adminActor,
                        String adminIp,
                        int sessionsTerminated) {
                java.util.Map<String, Object> payload = new java.util.LinkedHashMap<>();
                payload.put("agentId", agentId != null ? agentId.toString() : "");
                payload.put("agentName", agentName != null ? agentName : "unknown");
                payload.put("agentVersion", agentVersion != null ? agentVersion : "");
                payload.put("previousStatus", previousStatus != null ? previousStatus : "UNKNOWN");
                payload.put("newStatus", "DEPROVISIONED");
                payload.put("adminActor", adminActor != null ? adminActor : "unknown");
                payload.put("adminIp", adminIp != null ? adminIp : "unknown");
                payload.put("sessionsTerminated", sessionsTerminated);
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.AGENT_DEPROVISIONED)
                                .module(AuditModule.AGENT_REGISTRY)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.WARN)
                                .agentName(agentName)
                                .protocolMethod("admin/agents/deprovision")
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(payload))
                                .build());
        }

        /**
         * A door refused a request because of the agent or its pass, with the code it was refused with (Step 51: every
         * caller names its code, so a revoked pass is never recorded as a blocked agent).
         */
        public void auditAgentConnectionRejected(String sessionId, String requestId, String agentName,
                        String agentVersion, String method, String transport, String reason, GatewayErrorCode code) {
                auditAgentConnectionRejected(sessionId, requestId, agentName, agentVersion, method, transport, reason,
                                code, null);
        }

        /**
         * As above, with who sent it as the door read it (Step 51, see {@link #fromSender}): the request's own address,
         * and for a request on no session of the sender's, the sign-in that sent it and its tenant.
         */
        public void auditAgentConnectionRejected(String sessionId, String requestId, String agentName,
                        String agentVersion, String method, String transport, String reason, GatewayErrorCode code,
                        AuditIdentityContext sender) {
                GatewayAuditLog record = GatewayAuditLog.builder()
                                .eventType(AuditEventType.AGENT_CONNECTION_REJECTED)
                                .module(AuditModule.AGENT_REGISTRY)
                                .status(AuditStatus.DENIED)
                                .severity(AuditSeverity.WARN)
                                .sessionId(sessionId)
                                .requestId(requestId)
                                .agentName(agentName)
                                .protocol(protocolOf(transport))
                                .protocolMethod(method != null ? method : "initialize")
                                .correlationId(generateCorrelationId())
                                .errorCode(code != null ? code.getCode() : null)
                                .errorMessage(reason != null ? reason : "Agent rejected by admin policy")
                                .requestPayload(toJson(Map.of(
                                                "agentName", agentName != null ? agentName : "unknown",
                                                "agentVersion", agentVersion != null ? agentVersion : "",
                                                "transport", transport != null ? transport : "HTTP")))
                                .build();
                fromSender(record, sender);
                persist(record);
        }

        /** The protocol a door's refusal is recorded under (Step 48): the agent-to-agent door's, else the tool doors'. */
        static String protocolOf(String transport) {
                return PROTOCOL_A2A.equals(transport) ? PROTOCOL_A2A : PROTOCOL_MCP;
        }

        /**
         * Puts who sent a refused request, as the door read it, on its record (Step 51). For a request on the
         * sender's own session the door gives only the request's own address, and the rest is the session's, filled
         * in as the record is saved (the address had been the one the session opened from). For an opening, or a door
         * without sessions, it gives the sending sign-in with its tenant, and the record names the sign-in's own
         * person or service identity, found by its subject in that tenant (such refusals had been filed under
         * "system", naming no one).
         */
        private void fromSender(GatewayAuditLog record, AuditIdentityContext sender) {
                if (sender == null) {
                        return;
                }
                if (sender.tokenType() != null) record.setTokenType(sender.tokenType());
                if (sender.userIdentity() != null) record.setUserIdentity(sender.userIdentity());
                if (sender.humanUserId() != null) record.setHumanUserId(sender.humanUserId());
                if (sender.nhiId() != null) record.setNhiId(sender.nhiId());
                if (sender.authMethod() != null) record.setAuthMethod(sender.authMethod());
                if (sender.authIdentity() != null) record.setAuthIdentity(sender.authIdentity());
                if (sender.agentClientId() != null) record.setAgentClientId(sender.agentClientId());
                if (sender.agentRoles() != null) record.setAgentRoles(sender.agentRoles());
                if (sender.sourceIp() != null) record.setSourceIp(cut(sender.sourceIp(), 64));
                if (sender.wsTenantName() != null && !sender.wsTenantName().isBlank()) {
                        record.setWsTenantName(sender.wsTenantName());
                }
                if (sender.authIdentity() != null && sender.humanUserId() == null && sender.nhiId() == null
                                && sender.wsTenantName() != null) {
                        SignInPeople.Ids found = sendersPeople(sender.authIdentity(), sender.tokenType(),
                                        sender.wsTenantName());
                        record.setHumanUserId(found.humanUserId());
                        record.setNhiId(found.nhiId());
                        if (found.kind() != null) {
                                record.setTokenType(found.kind());
                        }
                }
        }

        /**
         * A door refused a request because of its tenant (M0b, step 4): the sign-in belongs to no tenant, or not to
         * the tenant the request names, or a session it named was opened under another tenant. The record carries the
         * refusal's own code, and is filed under {@code tenant} when it's known (the sign-in's own, or the session's
         * for a request on another tenant's session), else as other door refusals are. Nothing in it comes from who
         * opened a session the request named: they didn't send it.
         */
        public void auditTenantRefused(String sessionId, String requestId, String agentName, String method,
                        String transport, GatewayErrorCode code, String why, String tenant) {
                auditTenantRefused(sessionId, requestId, agentName, method, transport, code, why, tenant, null);
        }

        /** As above, with the address the request came from ({@code null} when not known). */
        public void auditTenantRefused(String sessionId, String requestId, String agentName, String method,
                        String transport, GatewayErrorCode code, String why, String tenant, String sourceIp) {
                persistNotTheOwners(GatewayAuditLog.builder()
                                .eventType(AuditEventType.AGENT_CONNECTION_REJECTED)
                                .module(AuditModule.AGENT_REGISTRY)
                                .status(AuditStatus.DENIED)
                                .severity(AuditSeverity.WARN)
                                .sessionId(sessionId)
                                .requestId(requestId)
                                .agentName(agentName != null && !agentName.isBlank() ? agentName : "unknown")
                                .protocolMethod(method != null && !method.isBlank() ? method : "unknown")
                                .correlationId(generateCorrelationId())
                                .errorCode(code != null ? code.getCode() : GatewayErrorCode.TENANT_UNKNOWN.getCode())
                                .errorMessage(why != null ? why : "Refused: the request's tenant couldn't be decided")
                                .wsTenantName(tenant != null && !tenant.isBlank() ? tenant : null)
                                .sourceIp(cut(sourceIp, 64))
                                .requestPayload(toJson(Map.of(
                                                "agentName", agentName != null ? agentName : "unknown",
                                                "transport", transport != null ? transport : "HTTP")))
                                .build());
        }

        /**
         * A door refused a request because of its sign-in, recorded as its sender's (M1 review): naming the sign-in that
         * sent it, under the tenant that sign-in belongs to (as other door refusals are when it belongs to none). Used
         * when a sign-in doesn't match the tenant its request names, belongs to no tenant, or names a session of another
         * tenant (whose own record of it names no one, see {@link #auditTenantRefused}), and when a sign-in doesn't say
         * who it is. {@code agentName} is a session's agent only when that session is of the sender's own tenant;
         * otherwise the record names the sender's own client. Nothing in it comes from a session's owner.
         */
        public void auditSignInRefused(String sessionId, String requestId, String agentName, String method,
                        String transport, GatewayErrorCode code, String why, AuditIdentityContext sender) {
                AuditIdentityContext from = sender != null ? sender
                                : new AuditIdentityContext(null, null, null, null, null, null, null);
                String agent = agentName != null && !agentName.isBlank() ? agentName
                                : from.agentClientId() != null ? from.agentClientId() : "unknown";
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.AGENT_CONNECTION_REJECTED)
                                .module(AuditModule.AGENT_REGISTRY)
                                .status(AuditStatus.DENIED)
                                .severity(AuditSeverity.WARN)
                                .sessionId(sessionId)
                                .requestId(requestId)
                                .agentName(agent)
                                .protocolMethod(method != null && !method.isBlank() ? method : "unknown")
                                .tokenType(from.tokenType())
                                .userIdentity(from.userIdentity())
                                .humanUserId(from.humanUserId())
                                .nhiId(from.nhiId())
                                .authMethod(from.authMethod())
                                .authIdentity(from.authIdentity())
                                .agentClientId(from.agentClientId())
                                .agentRoles(from.agentRoles())
                                .sourceIp(from.sourceIp())
                                .wsTenantName(from.wsTenantName())
                                .correlationId(generateCorrelationId())
                                .errorCode(code != null ? code.getCode() : GatewayErrorCode.TENANT_UNKNOWN.getCode())
                                .errorMessage(why != null ? why : "Refused: the request's sign-in")
                                .requestPayload(toJson(Map.of(
                                                "agentName", agent,
                                                "transport", transport != null ? transport : "HTTP")))
                                .build(), true, false);
        }

        @Async("auditExecutor")
        public void auditHumanUserBlocked(UUID humanUserId, String preferredUsername, String idpSubject,
                        String previousStatus, String reason, String adminActor, String adminIp,
                        int sessionsTerminated, java.util.List<java.util.Map<String, Object>> affectedAgents) {
                java.util.Map<String, Object> payload = new java.util.LinkedHashMap<>();
                payload.put("humanUserId", humanUserId != null ? humanUserId.toString() : "");
                payload.put("preferredUsername", preferredUsername != null ? preferredUsername : "unknown");
                payload.put("idpSubject", idpSubject != null ? idpSubject : "");
                payload.put("previousStatus", previousStatus != null ? previousStatus : "ACTIVE");
                payload.put("newStatus", "BLOCKED");
                payload.put("reason", reason != null ? reason : "");
                payload.put("adminActor", adminActor != null ? adminActor : "unknown");
                payload.put("adminIp", adminIp != null ? adminIp : "unknown");
                payload.put("sessionsTerminated", sessionsTerminated);
                payload.put("affectedAgents", affectedAgents != null ? affectedAgents : java.util.List.of());
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.HUMAN_USER_BLOCKED)
                                .module(AuditModule.AGENT_REGISTRY)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.WARN)
                                .protocolMethod("admin/human-users/block")
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(payload))
                                .build());
        }

        @Async("auditExecutor")
        public void auditHumanUserUnblocked(UUID humanUserId, String preferredUsername, String idpSubject,
                        String adminActor, String adminIp) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.HUMAN_USER_UNBLOCKED)
                                .module(AuditModule.AGENT_REGISTRY)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .protocolMethod("admin/human-users/unblock")
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(Map.of(
                                                "humanUserId", humanUserId != null ? humanUserId.toString() : "",
                                                "preferredUsername", preferredUsername != null ? preferredUsername : "unknown",
                                                "idpSubject", idpSubject != null ? idpSubject : "",
                                                "adminActor", adminActor != null ? adminActor : "unknown",
                                                "adminIp", adminIp != null ? adminIp : "unknown")))
                                .build());
        }

        @Async("auditExecutor")
        public void auditHumanUserApproved(UUID humanUserId, String preferredUsername, String idpSubject,
                        String previousStatus, String adminActor, String adminIp) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.HUMAN_USER_APPROVED)
                                .module(AuditModule.AGENT_REGISTRY)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .protocolMethod("admin/human-users/approve")
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(Map.of(
                                                "humanUserId", humanUserId != null ? humanUserId.toString() : "",
                                                "preferredUsername", preferredUsername != null ? preferredUsername : "unknown",
                                                "idpSubject", idpSubject != null ? idpSubject : "",
                                                "previousStatus", previousStatus != null ? previousStatus : "",
                                                "newStatus", "ACTIVE",
                                                "adminActor", adminActor != null ? adminActor : "unknown",
                                                "adminIp", adminIp != null ? adminIp : "unknown")))
                                .build());
        }

        @Async("auditExecutor")
        public void auditNhiBlocked(UUID nhiId, String serviceName, String clientId, String idpSubject,
                        String previousStatus, String reason, String adminActor, String adminIp,
                        int sessionsTerminated, java.util.List<java.util.Map<String, Object>> affectedAgents) {
                java.util.Map<String, Object> payload = new java.util.LinkedHashMap<>();
                payload.put("nhiId", nhiId != null ? nhiId.toString() : "");
                payload.put("serviceName", serviceName != null ? serviceName : "unknown");
                payload.put("clientId", clientId != null ? clientId : "");
                payload.put("idpSubject", idpSubject != null ? idpSubject : "");
                payload.put("previousStatus", previousStatus != null ? previousStatus : "ACTIVE");
                payload.put("newStatus", "BLOCKED");
                payload.put("reason", reason != null ? reason : "");
                payload.put("adminActor", adminActor != null ? adminActor : "unknown");
                payload.put("adminIp", adminIp != null ? adminIp : "unknown");
                payload.put("sessionsTerminated", sessionsTerminated);
                payload.put("affectedAgents", affectedAgents != null ? affectedAgents : java.util.List.of());
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.NHI_IDENTITY_BLOCKED)
                                .module(AuditModule.AGENT_REGISTRY)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.WARN)
                                .protocolMethod("admin/nhis/block")
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(payload))
                                .build());
        }

        @Async("auditExecutor")
        public void auditNhiUnblocked(UUID nhiId, String serviceName, String clientId, String idpSubject,
                        String adminActor, String adminIp) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.NHI_IDENTITY_UNBLOCKED)
                                .module(AuditModule.AGENT_REGISTRY)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .protocolMethod("admin/nhis/unblock")
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(Map.of(
                                                "nhiId", nhiId != null ? nhiId.toString() : "",
                                                "serviceName", serviceName != null ? serviceName : "unknown",
                                                "clientId", clientId != null ? clientId : "",
                                                "idpSubject", idpSubject != null ? idpSubject : "",
                                                "adminActor", adminActor != null ? adminActor : "unknown",
                                                "adminIp", adminIp != null ? adminIp : "unknown")))
                                .build());
        }

        @Async("auditExecutor")
        public void auditNhiApproved(UUID nhiId, String serviceName, String clientId, String idpSubject,
                        String previousStatus, String adminActor, String adminIp) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.NHI_IDENTITY_APPROVED)
                                .module(AuditModule.AGENT_REGISTRY)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .protocolMethod("admin/nhis/approve")
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(Map.of(
                                                "nhiId", nhiId != null ? nhiId.toString() : "",
                                                "serviceName", serviceName != null ? serviceName : "unknown",
                                                "clientId", clientId != null ? clientId : "",
                                                "idpSubject", idpSubject != null ? idpSubject : "",
                                                "previousStatus", previousStatus != null ? previousStatus : "",
                                                "newStatus", "ACTIVE",
                                                "adminActor", adminActor != null ? adminActor : "unknown",
                                                "adminIp", adminIp != null ? adminIp : "unknown")))
                                .build());
        }

        /**
         * A door refused a request because of the person behind it, with its own code: the person blocked, or waiting
         * for an administrator's approval (Step 51: a waiting person was recorded as blocked). {@code sender} is as for
         * {@link #auditAgentConnectionRejected(String, String, String, String, String, String, String,
         * GatewayErrorCode, AuditIdentityContext)}.
         */
        @Async("auditExecutor")
        public void auditHumanConnectionRejected(String sessionId, String requestId,
                        String preferredUsername, String idpSubject,
                        String agentName, String method, String reason, GatewayErrorCode code,
                        AuditIdentityContext sender) {
                auditHumanConnectionRejected(sessionId, requestId, preferredUsername, idpSubject, agentName, method,
                                reason, code, sender, PROTOCOL_MCP);
        }

        /**
         * As above, at the door of the given protocol (Step 48): a refusal at the agent-to-agent door is recorded as
         * A2A, not as the tool door's MCP.
         */
        @Async("auditExecutor")
        public void auditHumanConnectionRejected(String sessionId, String requestId,
                        String preferredUsername, String idpSubject,
                        String agentName, String method, String reason, GatewayErrorCode code,
                        AuditIdentityContext sender, String protocol) {
                GatewayAuditLog record = GatewayAuditLog.builder()
                                .eventType(AuditEventType.HUMAN_CONNECTION_REJECTED)
                                .module(AuditModule.AGENT_REGISTRY)
                                .status(AuditStatus.DENIED)
                                .severity(AuditSeverity.WARN)
                                .sessionId(sessionId)
                                .requestId(requestId)
                                .agentName(agentName)
                                .protocol(protocol != null ? protocol : PROTOCOL_MCP)
                                .protocolMethod(method != null ? method : "unknown")
                                .errorCode((code != null ? code : GatewayErrorCode.HUMAN_BLOCKED).getCode())
                                .errorMessage(reason)
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(Map.of(
                                                "preferredUsername", preferredUsername != null ? preferredUsername : "unknown",
                                                "idpSubject", idpSubject != null ? idpSubject : "",
                                                "agentName", agentName != null ? agentName : "unknown")))
                                .build();
                fromSender(record, sender);
                persist(record);
        }

        /**
         * A door refused a request because of the service identity behind it, with its own code: blocked, or waiting
         * for an administrator's approval (Step 51: a waiting one was recorded as blocked).
         */
        @Async("auditExecutor")
        public void auditNhiConnectionRejected(String sessionId, String requestId,
                        String serviceName, String clientId, String idpSubject,
                        String agentName, String method, String reason, GatewayErrorCode code,
                        AuditIdentityContext sender) {
                auditNhiConnectionRejected(sessionId, requestId, serviceName, clientId, idpSubject, agentName, method,
                                reason, code, sender, PROTOCOL_MCP);
        }

        /** As above, at the door of the given protocol (Step 48), as for the person's refusal. */
        @Async("auditExecutor")
        public void auditNhiConnectionRejected(String sessionId, String requestId,
                        String serviceName, String clientId, String idpSubject,
                        String agentName, String method, String reason, GatewayErrorCode code,
                        AuditIdentityContext sender, String protocol) {
                GatewayAuditLog record = GatewayAuditLog.builder()
                                .eventType(AuditEventType.NHI_CONNECTION_REJECTED)
                                .module(AuditModule.AGENT_REGISTRY)
                                .status(AuditStatus.DENIED)
                                .severity(AuditSeverity.WARN)
                                .sessionId(sessionId)
                                .requestId(requestId)
                                .agentName(agentName)
                                .protocol(protocol != null ? protocol : PROTOCOL_MCP)
                                .protocolMethod(method != null ? method : "unknown")
                                .errorCode((code != null ? code : GatewayErrorCode.NHI_BLOCKED).getCode())
                                .errorMessage(reason)
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(Map.of(
                                                "serviceName", serviceName != null ? serviceName : "unknown",
                                                "clientId", clientId != null ? clientId : "",
                                                "idpSubject", idpSubject != null ? idpSubject : "",
                                                "agentName", agentName != null ? agentName : "unknown")))
                                .build();
                fromSender(record, sender);
                persist(record);
        }

        @Async("auditExecutor")
        public void auditBlockedSessionTerminated(String sessionId, String agentName,
                        String identityType, String identityName, String reason) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.BLOCKED_SESSION_TERMINATED)
                                .module(AuditModule.AGENT_REGISTRY)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.WARN)
                                .sessionId(sessionId)
                                .agentName(agentName)
                                .protocolMethod("admin/block/session-terminate")
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(Map.of(
                                                "identityType", identityType != null ? identityType : "unknown",
                                                "identityName", identityName != null ? identityName : "unknown",
                                                "reason", reason != null ? reason : "Identity blocked by admin")))
                                .build());
        }

        /**
         * A request on a session from a sign-in other than the one that opened it (M1): another subject, or the same
         * subject at another issuer or through another client (another agent acting for the same person). Filed under
         * {@code sessionTenant}, the tenant the session was opened under (when {@code null}, the session's recorded
         * tenant), and never filled in from the owner, who didn't send it. It names the session's owner (issuer,
         * subject, client) and the sign-in that sent the request.
         */
        @Async("auditExecutor")
        public void auditSessionIdentityMismatch(String sessionId, String agentName, String sessionTenant,
                        String foundingIssuer, String foundingSubject, String foundingClientId,
                        String currentIssuer, String currentSubject, String currentClientId,
                        String currentUsername, String currentEmail, String currentTokenType,
                        java.util.List<String> currentRoles,
                        String remoteAddr, String userAgent, String requestId) {

                Map<String, Object> forensics = new java.util.LinkedHashMap<>();
                forensics.put("incident", "SESSION_IDENTITY_MISMATCH");
                forensics.put("sessionId", sessionId != null ? sessionId : "");

                Map<String, Object> legitimateOwner = new java.util.LinkedHashMap<>();
                legitimateOwner.put("jwtSubject", foundingSubject != null ? foundingSubject : "");
                legitimateOwner.put("clientId", foundingClientId != null ? foundingClientId : "");
                legitimateOwner.put("idpIssuer", foundingIssuer != null ? foundingIssuer : "");
                forensics.put("legitimateOwner", legitimateOwner);

                Map<String, Object> intruder = new java.util.LinkedHashMap<>();
                intruder.put("jwtSubject", currentSubject != null ? currentSubject : "");
                intruder.put("clientId", currentClientId != null ? currentClientId : "");
                intruder.put("preferredUsername", currentUsername != null ? currentUsername : "");
                intruder.put("email", currentEmail != null ? currentEmail : "");
                intruder.put("tokenType", currentTokenType != null ? currentTokenType : "");
                intruder.put("idpIssuer", currentIssuer != null ? currentIssuer : "");
                intruder.put("roles", currentRoles != null ? currentRoles : java.util.List.of());
                forensics.put("intruder", intruder);

                Map<String, Object> network = new java.util.LinkedHashMap<>();
                network.put("remoteAddress", remoteAddr != null ? remoteAddr : "");
                network.put("userAgent", userAgent != null ? userAgent : "");
                forensics.put("network", network);

                forensics.put("timestamp", java.time.LocalDateTime.now().toString());
                forensics.put("action", "REQUEST_REJECTED");

                GatewayAuditLog record = GatewayAuditLog.builder()
                                .eventType(AuditEventType.SESSION_IDENTITY_MISMATCH)
                                .module(AuditModule.AGENT_REGISTRY)
                                .status(AuditStatus.DENIED)
                                .severity(AuditSeverity.WARN)
                                .sessionId(sessionId)
                                .requestId(requestId)
                                .agentName(agentName)
                                .agentClientId(currentClientId)
                                .authIdentity(currentSubject)
                                .userIdentity(currentUsername)
                                .tokenType(currentTokenType)
                                .agentRoles(currentRoles)
                                .sourceIp(cut(remoteAddr, 64))
                                .wsTenantName(sessionTenant)
                                .correlationId(generateCorrelationId())
                                .errorCode(-32001)
                                .errorMessage("Session identity mismatch: founding=" + foundingSubject
                                        + " (client " + foundingClientId + "), intruder=" + currentSubject
                                        + " (client " + currentClientId + "), ip=" + remoteAddr)
                                .requestPayload(toJson(forensics))
                                .build();
                // The sender is named as its own registered person or service identity, looked up in the session's
                // tenant (a request on another tenant's session is refused before this, so it's the sender's too).
                String tenant = sessionTenant;
                if (tenant == null && sessionId != null) {
                        AuditIdentityContext session = sessionIdentityCache.get(sessionId);
                        tenant = session != null ? session.wsTenantName() : null;
                }
                if (currentSubject != null && tenant != null) {
                        SignInPeople.Ids found = sendersPeople(currentSubject, currentTokenType, tenant);
                        record.setHumanUserId(found.humanUserId());
                        record.setNhiId(found.nhiId());
                        if (found.kind() != null) {
                                record.setTokenType(found.kind());
                        }
                }
                persistNotTheOwners(record);
        }

        @Async("auditExecutor")
        public void auditCapabilityProfileCreated(String profileName, UUID profileId,
                        String description, int ruleCount) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.CAPABILITY_PROFILE_CREATED)
                                .module(AuditModule.CAPABILITY_PROFILES)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .correlationId(generateCorrelationId())
                                .capabilityName(profileName)
                                .requestPayload(toJson(Map.of(
                                                "profileName", profileName != null ? profileName : "",
                                                "profileId", profileId != null ? profileId.toString() : "",
                                                "description", description != null ? description : "",
                                                "ruleCount", ruleCount)))
                                .build());
        }

        @Async("auditExecutor")
        public void auditCapabilityProfileUpdated(String profileName, UUID profileId,
                        String changedFields) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.CAPABILITY_PROFILE_UPDATED)
                                .module(AuditModule.CAPABILITY_PROFILES)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .correlationId(generateCorrelationId())
                                .capabilityName(profileName)
                                .requestPayload(toJson(Map.of(
                                                "profileName", profileName != null ? profileName : "",
                                                "profileId", profileId != null ? profileId.toString() : "",
                                                "changedFields", changedFields != null ? changedFields : "")))
                                .build());
        }

        @Async("auditExecutor")
        public void auditCapabilityProfileDeleted(String profileName, UUID profileId) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.CAPABILITY_PROFILE_DELETED)
                                .module(AuditModule.CAPABILITY_PROFILES)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.WARN)
                                .correlationId(generateCorrelationId())
                                .capabilityName(profileName)
                                .requestPayload(toJson(Map.of(
                                                "profileName", profileName != null ? profileName : "",
                                                "profileId", profileId != null ? profileId.toString() : "")))
                                .build());
        }

        @Async("auditExecutor")
        public void auditCapabilityProfileAssigned(String profileName, UUID profileId,
                        String agentName, UUID agentId) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.CAPABILITY_PROFILE_ASSIGNED)
                                .module(AuditModule.CAPABILITY_PROFILES)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .correlationId(generateCorrelationId())
                                .capabilityName(profileName)
                                .agentName(agentName)
                                .requestPayload(toJson(Map.of(
                                                "profileName", profileName != null ? profileName : "",
                                                "profileId", profileId != null ? profileId.toString() : "",
                                                "agentName", agentName != null ? agentName : "",
                                                "agentId", agentId != null ? agentId.toString() : "")))
                                .build());
        }

        @Async("auditExecutor")
        public void auditCapabilityProfileUnassigned(String profileName, UUID profileId,
                        String agentName, UUID agentId) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.CAPABILITY_PROFILE_UNASSIGNED)
                                .module(AuditModule.CAPABILITY_PROFILES)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .correlationId(generateCorrelationId())
                                .capabilityName(profileName)
                                .agentName(agentName)
                                .requestPayload(toJson(Map.of(
                                                "profileName", profileName != null ? profileName : "",
                                                "profileId", profileId != null ? profileId.toString() : "",
                                                "agentName", agentName != null ? agentName : "",
                                                "agentId", agentId != null ? agentId.toString() : "")))
                                .build());
        }

        /**
         * Intent-authZ MVP, piece 13: a person's request was captured for a console turn. Filed under the turn's trace and
         * its first step's correlation id, so the dashboard's task card can show what the person asked for. The payload
         * is the task's safe summary only: never the person's words, offsets into them, capture internals, the owner's
         * email or a recipient's address.
         */
        @Async("auditExecutor")
        public void auditIntentTaskCreated(String tenant, String traceId, String correlationId, String sessionId,
                        String protocol, java.util.Map<String, Object> payload, LocalDateTime firedAt) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.INTENT_TASK_CREATED)
                                .module(AuditModule.INTENT)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .wsTenantName(tenant)
                                .traceId(traceId)
                                .correlationId(correlationId != null ? correlationId : generateCorrelationId())
                                .sessionId(sessionId)
                                .protocol(protocol != null ? protocol : "MCP")
                                .protocolMethod("intent/task")
                                .requestPayload(toJson(payload))
                                .comment("The person's request was captured")
                                .timestamp(firedAt)
                                .build());
        }

        /**
         * Intent-authZ MVP, piece 8: a step held for the person's approval, reused, refused or expired. Written to the
         * gateway audit log only. The payload names the hold, never the call's arguments or the person's words.
         */
        @Async("auditExecutor")
        public void auditIntentHold(AuditEventType type, String tenant, String traceId, String correlationId,
                        String sessionId, String agentName, String capabilityName, String capabilityType,
                        String serverName, String protocol, Integer errorCode,
                        java.util.Map<String, Object> payload, String comment,
                        LocalDateTime firedAt, Integer eventSequence, RunStamp run) {
                persistStamped(GatewayAuditLog.builder()
                                .eventType(type)
                                .module(AuditModule.INTENT)
                                // A served step got its answer (build order step 71); every other hold record is a
                                // step not run.
                                .status(type == AuditEventType.INTENT_HOLD_SERVED ? AuditStatus.SUCCESS
                                                : AuditStatus.DENIED)
                                .severity(type == AuditEventType.INTENT_HOLD_REUSED
                                                || type == AuditEventType.INTENT_HOLD_SERVED ? AuditSeverity.INFO
                                                : AuditSeverity.WARN)
                                .wsTenantName(tenant)
                                .traceId(traceId)
                                .correlationId(correlationId != null ? correlationId : generateCorrelationId())
                                .sessionId(sessionId)
                                .agentName(agentName)
                                .capabilityName(capabilityName)
                                .capabilityType(capabilityType)
                                .serverName(serverName)
                                .protocol(protocol != null ? protocol : "MCP")
                                .protocolMethod("intent/hold")
                                .errorCode(errorCode)
                                .requestPayload(toJson(payload))
                                .comment(comment)
                                .timestamp(firedAt)
                                .eventSequence(eventSequence)
                                .build(), run);
        }

        /**
         * Intent-authZ MVP, piece 9: the person's answer to a hold (approve, decline, continue, stop), an answer that was
         * refused, or the one run of an approved call. Written to the gateway audit log under the hold's tenant and the
         * held step's trace, naming the person who answered. The payload holds ids, codes and flags only: never argument
         * values, what the person typed, rule ids or the person's words.
         */
        @Async("auditExecutor")
        public void auditIntentApproval(AuditEventType type, AuditStatus status, String tenant, String traceId,
                        String correlationId, String userIdentity, String authIdentity, String capabilityName,
                        String serverName, java.util.Map<String, Object> payload, String comment,
                        LocalDateTime firedAt, RunStamp run) {
                persistStamped(approvalRow(type, status, tenant, traceId, correlationId, userIdentity, authIdentity,
                                capabilityName, serverName, payload, comment, firedAt), run);
        }

        /**
         * Build order step 56: a person's answer written now, on the caller's thread, inside the caller's transaction
         * when it has one, so the answer and the change it makes to its card commit together or not at all. When it
         * can't be saved the loss is counted under {@code ifLost} and {@link RecordNotSavedException} is thrown.
         * Otherwise the same record as {@link #auditIntentApproval}.
         */
        public void recordIntentApprovalNow(AuditGapTracker.Reason ifLost, AuditEventType type, AuditStatus status,
                        String tenant, String traceId, String correlationId, String userIdentity, String authIdentity,
                        String capabilityName, String serverName, java.util.Map<String, Object> payload,
                        String comment, LocalDateTime firedAt, RunStamp run) {
                GatewayAuditLog row;
                try {
                        row = approvalRow(type, status, tenant, traceId, correlationId, userIdentity, authIdentity,
                                        capabilityName, serverName, payload, comment, firedAt);
                        stamp(row, run);
                        prepare(row, false, true);
                } catch (RuntimeException e) {
                        mustWrite().write(tenant, ifLost, () -> {
                                throw e;
                        });
                        return;
                }
                mustWrite().write(row.getWsTenantName(), ifLost, () -> {
                        repository.saveAndFlush(row);
                        if (RecordChain.chained(row.getEventType())) {
                                chainNow(List.of(row.getWsTenantName()), List.of(RecordChain.Entry.timeline(row.getId())));
                        }
                });
        }

        /** The row of a person's answer, an answer that was refused, or the one run of an approved call. */
        private GatewayAuditLog approvalRow(AuditEventType type, AuditStatus status, String tenant, String traceId,
                        String correlationId, String userIdentity, String authIdentity, String capabilityName,
                        String serverName, java.util.Map<String, Object> payload, String comment,
                        LocalDateTime firedAt) {
                return GatewayAuditLog.builder()
                                .eventType(type)
                                .module(AuditModule.INTENT)
                                .status(status)
                                .severity(status == AuditStatus.SUCCESS ? AuditSeverity.INFO : AuditSeverity.WARN)
                                .wsTenantName(tenant)
                                .traceId(traceId)
                                .correlationId(correlationId != null ? correlationId : generateCorrelationId())
                                .userIdentity(userIdentity)
                                .authIdentity(authIdentity)
                                .tokenType(authIdentity != null ? "HUMAN_DELEGATED" : null)
                                .capabilityName(capabilityName)
                                .capabilityType(capabilityName != null ? "TOOL" : null)
                                .serverName(serverName)
                                .protocol("MCP")
                                .protocolMethod("intent/approval")
                                .requestPayload(toJson(payload))
                                .comment(comment)
                                .timestamp(firedAt)
                                .build();
        }

        /**
         * Intent engine M0b: a person's request was stopped, so nothing more runs for it. {@code code} says why:
         * {@code loop} (the repeat limit), {@code too many steps were refused} (the refusal limit), the person's Stop or
         * {@code intent-off} (a step of the request ran while task checks were off). Filed under the request's run. The
         * payload is the task id, the code and, for a limit, the limit in force when it stopped the request (build
         * order step 23), so the record and the run reports name it even if the limit is changed later.
         */
        @Async("auditExecutor")
        public void auditIntentTaskStopped(String tenant, java.util.UUID taskId, String code, Integer limit,
                        RunStamp run, LocalDateTime firedAt) {
                writeIntentTaskStopped(tenant, taskId, code, limit, run, firedAt, null, null);
        }

        /**
         * Build order step 13: a gateway admin ended a person's request. The same record as any stop, plus the admin's
         * recorded name ({@code by}) and the reason they gave ({@code reason}), at warning level, the admin named in the
         * line.
         */
        @Async("auditExecutor")
        public void auditIntentTaskEndedByAdmin(String tenant, java.util.UUID taskId, RunStamp run,
                        LocalDateTime firedAt, String by, String reason) {
                writeIntentTaskStopped(tenant, taskId, TaskStore.STOP_ADMIN, null, run, firedAt, by, reason);
        }

        /**
         * Build order step 72: the person's newer message in the same conversation ended their earlier request. The same
         * record as any stop, filed under the earlier request's run, naming the newer request and its run so the run
         * reports can link the two.
         */
        @Async("auditExecutor")
        public void auditIntentTaskSuperseded(String tenant, java.util.UUID taskId, java.util.UUID newerTaskId,
                        java.util.UUID newerRunId, RunStamp run, LocalDateTime firedAt) {
                java.util.Map<String, Object> extra = new java.util.LinkedHashMap<>();
                extra.put("newerTaskId", newerTaskId != null ? newerTaskId.toString() : null);
                extra.put("newerRunId", newerRunId != null ? newerRunId.toString() : null);
                writeIntentTaskStopped(tenant, taskId, TaskStore.END_NEWER_MESSAGE, null, run, firedAt, null, null,
                                extra);
        }

        private void writeIntentTaskStopped(String tenant, java.util.UUID taskId, String code, Integer limit,
                        RunStamp run, LocalDateTime firedAt, String by, String reason) {
                writeIntentTaskStopped(tenant, taskId, code, limit, run, firedAt, by, reason, null);
        }

        private void writeIntentTaskStopped(String tenant, java.util.UUID taskId, String code, Integer limit,
                        RunStamp run, LocalDateTime firedAt, String by, String reason,
                        java.util.Map<String, Object> extra) {
                java.util.Map<String, Object> payload = new java.util.LinkedHashMap<>();
                payload.put("taskId", taskId != null ? taskId.toString() : null);
                payload.put("why", code);
                if (limit != null) {
                        payload.put("limit", limit);
                }
                if (by != null) {
                        payload.put("by", by);
                }
                if (reason != null) {
                        payload.put("reason", reason);
                }
                if (extra != null) {
                        payload.putAll(extra);
                }
                String line = StopCause.recordLine(StopCause.ofTask(code), limit);
                persistStamped(GatewayAuditLog.builder()
                                .eventType(AuditEventType.INTENT_TASK_STOPPED)
                                .module(AuditModule.INTENT)
                                .status(AuditStatus.SUCCESS)
                                .severity(TaskStore.STOP_LOOP.equals(code) || TaskStore.STOP_REFUSALS.equals(code)
                                                || TaskStore.STOP_ADMIN.equals(code)
                                                ? AuditSeverity.WARN : AuditSeverity.INFO)
                                .wsTenantName(tenant)
                                .correlationId(generateCorrelationId())
                                .protocol("MCP")
                                .protocolMethod("intent/task")
                                .requestPayload(toJson(payload))
                                .comment(by != null ? line + " (" + by + ")" : line)
                                .timestamp(firedAt)
                                .build(), run);
        }

        /**
         * Intent-authZ MVP, piece 14: a dashboard call that would have run a tool or read a resource around the checks
         * was refused while intent is on. Filed under the tenant the caller named. Every value from the request is cut to
         * its column, so a long value can't make the row fail to save. Never the call's inputs or body. It isn't part
         * of any person's request, so it has no run; the refusal itself happens only in On.
         */
        @Async("auditExecutor")
        public void auditIntentSideDoorRefused(String tenant, String serverName, String capabilityName,
                        String capabilityType, String operation, String sourceIp, String origin) {
                java.util.Map<String, Object> payload = new java.util.LinkedHashMap<>();
                payload.put("door", "dashboard");
                payload.put("operation", operation);
                payload.put("origin", origin != null ? cut(origin, 256) : "");
                persistStamped(GatewayAuditLog.builder()
                                .eventType(AuditEventType.INTENT_SIDE_DOOR_REFUSED)
                                .module(AuditModule.INTENT)
                                .status(AuditStatus.DENIED)
                                .severity(AuditSeverity.WARN)
                                .wsTenantName(cut(tenant, 255))
                                .correlationId(generateCorrelationId())
                                .serverName(cut(serverName, 128))
                                .capabilityName(cut(capabilityName, 256))
                                .capabilityType(capabilityType)
                                .protocol("MCP")
                                .protocolMethod("intent/side-door")
                                .sourceIp(cut(sourceIp, 64))
                                .requestPayload(toJson(payload))
                                .comment("RESOURCE".equals(capabilityType)
                                                ? "A direct resource read from the dashboard was refused: task checks are on"
                                                : "TOOL".equals(capabilityType)
                                                                ? "A direct tool run from the dashboard was refused: task checks are on"
                                                                : "A dashboard action was refused: task checks are on")
                                .build(), RunStamp.inState("ON"));
        }

        /**
         * Step 51: the dashboard calls refused like one already recorded, from the same address in the same minute,
         * counted into one record once the minute has ended (see SideDoorRefusals), with a few of the tools or
         * resources asked for. Filed under the tenant the caller named, as each refusal is.
         */
        @Async("auditExecutor")
        public void auditIntentSideDoorRepeats(String tenant, String capabilityType, String operation, String sourceIp,
                        java.time.Instant minute, int count, java.util.List<String> examples) {
                java.util.Map<String, Object> payload = new java.util.LinkedHashMap<>();
                payload.put("door", "dashboard");
                payload.put("operation", operation != null ? operation : "");
                payload.put("count", count);
                payload.put("minute", minute != null ? minute.toString() : "");
                payload.put("examples", examples != null ? examples : java.util.List.of());
                String what = "RESOURCE".equals(capabilityType) ? (count == 1 ? "direct resource read" : "direct resource reads")
                                : "TOOL".equals(capabilityType) ? (count == 1 ? "direct tool run" : "direct tool runs")
                                : (count == 1 ? "dashboard action" : "dashboard actions");
                String asked = examples == null || examples.isEmpty() ? ""
                                : ", among them " + String.join(", ", examples);
                persistStamped(GatewayAuditLog.builder()
                                .eventType(AuditEventType.INTENT_SIDE_DOOR_REFUSED)
                                .module(AuditModule.INTENT)
                                .status(AuditStatus.DENIED)
                                .severity(AuditSeverity.WARN)
                                .wsTenantName(cut(tenant, 255))
                                .correlationId(generateCorrelationId())
                                .capabilityType(capabilityType)
                                .protocol("MCP")
                                .protocolMethod("intent/side-door")
                                .sourceIp(cut(sourceIp, 64))
                                .requestPayload(toJson(payload))
                                .comment(cut(count + " more " + what + " from the dashboard "
                                                + (count == 1 ? "was" : "were") + " refused from this address"
                                                + " in the same minute (task checks are on)" + asked, 1000))
                                .build(), RunStamp.inState("ON"));
        }

        /**
         * Intent engine M0b: a dashboard call that ran a tool or read a resource around the checks went ahead in Watch
         * only, as it does in Off, and On would have refused it. Recorded like a refusal (never the call's inputs), but
         * as a success, with On's answer in the would-have column. It isn't part of any person's request, so it has no
         * run.
         */
        @Async("auditExecutor")
        public void auditIntentSideDoorWatched(String tenant, String serverName, String capabilityName,
                        String capabilityType, String operation, String sourceIp, String origin) {
                java.util.Map<String, Object> payload = new java.util.LinkedHashMap<>();
                payload.put("door", "dashboard");
                payload.put("operation", operation);
                payload.put("origin", origin != null ? cut(origin, 256) : "");
                persistStamped(GatewayAuditLog.builder()
                                .eventType(AuditEventType.INTENT_SIDE_DOOR_WATCHED)
                                .module(AuditModule.INTENT)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .wsTenantName(cut(tenant, 255))
                                .correlationId(generateCorrelationId())
                                .serverName(cut(serverName, 128))
                                .capabilityName(cut(capabilityName, 256))
                                .capabilityType(capabilityType)
                                .protocol("MCP")
                                .protocolMethod("intent/side-door")
                                .sourceIp(cut(sourceIp, 64))
                                .requestPayload(toJson(payload))
                                .wouldDecision("DENY")
                                .comment("RESOURCE".equals(capabilityType)
                                                ? "A direct resource read from the dashboard went ahead in Watch only; "
                                                                + "with task checks on it would have been refused"
                                                : "TOOL".equals(capabilityType)
                                                                ? "A direct tool run from the dashboard went ahead in "
                                                                                + "Watch only; with task checks on it "
                                                                                + "would have been refused"
                                                                : "A dashboard action went ahead in Watch only; with "
                                                                                + "task checks on it would have been "
                                                                                + "refused")
                                .build(), RunStamp.inState("WATCH"));
        }

        /**
         * Intent engine M0b: calls to the admin routes refused for one reason from one address during one minute,
         * counted in a single record. Never the token or the request's contents. Filed under the tenant of the
         * sign-in the gateway verified, or the gateway's own log when there was none.
         */
        @Async("auditExecutor")
        public void auditAdminCallRefused(String reasonCode, String reasonText, String sourceIp,
                        java.time.Instant minute, int count, String tenant) {
                java.util.Map<String, Object> payload = new java.util.LinkedHashMap<>();
                payload.put("reason", reasonCode != null ? reasonCode : "");
                payload.put("count", count);
                payload.put("minute", minute != null ? minute.toString() : "");
                persistStamped(GatewayAuditLog.builder()
                                .eventType(AuditEventType.ADMIN_CALL_REFUSED)
                                .module(AuditModule.AUTH_CONFIG)
                                .status(AuditStatus.FAILURE)
                                .severity(count >= 20 ? AuditSeverity.WARN : AuditSeverity.INFO)
                                .correlationId(generateCorrelationId())
                                .protocol("HTTP")
                                .protocolMethod("admin")
                                .sourceIp(cut(sourceIp, 64))
                                // the tenant of a verified sign-in; none means the gateway's own log
                                .wsTenantName(tenant != null && !tenant.isBlank() ? tenant : null)
                                .requestPayload(toJson(payload))
                                .comment(cut((count == 1 ? "An admin call was refused: "
                                                : count + " admin calls were refused: ")
                                                + (reasonText != null ? reasonText : "no reason given"), 1000))
                                .build(), RunStamp.NONE);
        }

        /**
         * Build order step 2: a machine client (client credentials) used the admin routes with a sign-in the gateway
         * verified. One record per sign-in it holds (a fresh one every few minutes), naming the client, its tenant, the
         * address it came from and the first call it made with it.
         */
        @Async("auditExecutor")
        public void auditAdminMachineSignedIn(String clientId, String subject, String tenant, String sourceIp,
                        String method, String path, java.time.Instant issuedAt, java.time.Instant expiresAt) {
                java.util.Map<String, Object> payload = new java.util.LinkedHashMap<>();
                payload.put("client", clientId != null ? clientId : "");
                payload.put("firstCall", ((method != null ? method : "") + " " + (path != null ? path : "")).trim());
                payload.put("issuedAt", issuedAt != null ? issuedAt.toString() : "");
                payload.put("expiresAt", expiresAt != null ? expiresAt.toString() : "");
                persistStamped(GatewayAuditLog.builder()
                                .eventType(AuditEventType.ADMIN_MACHINE_SIGNED_IN)
                                .module(AuditModule.AUTH_CONFIG)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .correlationId(generateCorrelationId())
                                .protocol("HTTP")
                                .protocolMethod("admin")
                                .sourceIp(cut(sourceIp, 64))
                                .wsTenantName(tenant != null && !tenant.isBlank() ? tenant : null)
                                .agentClientId(cut(clientId, 255))
                                .authIdentity(cut(subject, 255))
                                .tokenType("MACHINE")
                                .requestPayload(toJson(payload))
                                .comment(cut("Machine sign-in " + (clientId != null ? clientId : "(unnamed)")
                                                + " used the admin routes", 1000))
                                .build(), RunStamp.NONE);
        }

        /**
         * Intent engine M0b: a tenant's stored intent state disagrees with its history (someone changed it outside the
         * gateway). The history keeps deciding; this records that the two differ, once per time it's found.
         */
        @Async("auditExecutor")
        public void auditIntentModeOutsideChange(String tenant, String historyState, long historyVersion,
                        String storedState, Long storedVersion) {
                java.util.Map<String, Object> payload = new java.util.LinkedHashMap<>();
                payload.put("historyState", historyState != null ? historyState : "");
                payload.put("historyVersion", historyVersion);
                payload.put("storedState", storedState != null ? storedState : "");
                payload.put("storedVersion", storedVersion != null ? storedVersion : -1L);
                persistStamped(GatewayAuditLog.builder()
                                .eventType(AuditEventType.INTENT_MODE_OUTSIDE_CHANGE)
                                .module(AuditModule.INTENT)
                                .status(AuditStatus.FAILURE)
                                .severity(AuditSeverity.WARN)
                                .wsTenantName(cut(tenant, 255))
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(payload))
                                .comment("The stored intent state was changed outside the gateway; the gateway "
                                                + "keeps using the state its history records")
                                .build(), RunStamp.NONE);
        }

        /**
         * Intent engine M0b: an admin changed a tenant's intent state. Mirrors the change into the audit trail; the
         * state history is the record that decides. Turning the checks down (On to Watch only or Off, Watch only to
         * Off) is written as a warning, turning them up as information.
         */
        @Async("auditExecutor")
        public void auditIntentModeChanged(String tenant, String fromState, String toState, long version,
                        String adminSubject, String adminName, String reason, String requestId) {
                java.util.Map<String, Object> payload = new java.util.LinkedHashMap<>();
                payload.put("from", fromState != null ? fromState : "");
                payload.put("to", toState != null ? toState : "");
                payload.put("version", version);
                payload.put("reason", reason != null ? cut(reason, 500) : "");
                boolean weaker = rank(toState) < rank(fromState);
                persistStamped(GatewayAuditLog.builder()
                                .eventType(AuditEventType.INTENT_MODE_CHANGED)
                                .module(AuditModule.INTENT)
                                .status(AuditStatus.SUCCESS)
                                .severity(weaker ? AuditSeverity.WARN : AuditSeverity.INFO)
                                .wsTenantName(cut(tenant, 255))
                                .correlationId(generateCorrelationId())
                                .requestId(cut(requestId, 64))
                                .protocol("HTTP")
                                .protocolMethod("admin")
                                .userIdentity(cut(adminName != null && !adminName.isBlank() ? adminName : adminSubject,
                                                255))
                                .authIdentity(cut(adminSubject, 255))
                                .requestPayload(toJson(payload))
                                .comment(cut("Intent state changed from " + stateName(fromState) + " to "
                                                + stateName(toState) + " (version " + version + "): "
                                                + (reason != null ? reason : ""), 1000))
                                .build(), RunStamp.NONE);
        }

        /**
         * Build order step 44: an admin added, changed, removed or brought back one of the tenant's doors. Mirrors the
         * change into the audit trail; the door's history is the record that decides. A door turned down (On to Watch
         * only or Off, Watch only to Off, or removed while it had its own setting) is written as a warning.
         *
         * @param fromSetting the door's own setting before ("follow", "off", "watch" or "on"), null for a new door
         * @param toSetting   its setting now, null once removed
         */
        @Async("auditExecutor")
        public void auditIntentDoorChanged(String tenant, String clientId, String name, String kind,
                        java.util.List<String> changes, String fromSetting, String toSetting, long version,
                        String adminSubject, String adminName, String reason, String requestId) {
                java.util.Map<String, Object> payload = new java.util.LinkedHashMap<>();
                payload.put("door", clientId != null ? clientId : "");
                payload.put("name", name != null ? cut(name, 60) : "");
                payload.put("kind", kind != null ? kind : "");
                payload.put("changes", changes != null ? changes : java.util.List.of());
                payload.put("from", fromSetting != null ? fromSetting : "");
                payload.put("to", toSetting != null ? toSetting : "");
                payload.put("version", version);
                payload.put("reason", reason != null ? cut(reason, 500) : "");
                boolean weaker = doorTurnedDown(fromSetting, toSetting);
                String what = switch (kind != null ? kind : "") {
                        case "ADDED" -> "added";
                        case "REMOVED" -> "removed";
                        case "RESTORED" -> "brought back";
                        default -> "changed";
                };
                persistStamped(GatewayAuditLog.builder()
                                .eventType(AuditEventType.INTENT_DOOR_CHANGED)
                                .module(AuditModule.INTENT)
                                .status(AuditStatus.SUCCESS)
                                .severity(weaker ? AuditSeverity.WARN : AuditSeverity.INFO)
                                .wsTenantName(cut(tenant, 255))
                                .intentDoor(doorValue(clientId)) // so the Audit Log's door filter finds the change too
                                .correlationId(generateCorrelationId())
                                .requestId(cut(requestId, 64))
                                .protocol("HTTP")
                                .protocolMethod("admin")
                                .userIdentity(cut(adminName != null && !adminName.isBlank() ? adminName : adminSubject,
                                                255))
                                .authIdentity(cut(adminSubject, 255))
                                .requestPayload(toJson(payload))
                                .comment(cut("Door " + (name != null ? name : clientId) + " " + what + " (version "
                                                + version + ")" + (toSetting != null ? ", intent " + doorSettingName(toSetting)
                                                : "") + ": " + (reason != null ? reason : ""), 1000))
                                .build(), RunStamp.NONE);
        }

        /**
         * Build order step 55: an admin rotated the tenant's data key. A new key now encrypts and seals what's new; the
         * retired one keeps opening and checking what it sealed. Records who, why and both key ids, never a key.
         */
        @Async("auditExecutor")
        public void auditGatewayKeyRotated(String tenant, String newKeyId, String retiredKeyId, String adminSubject,
                        String adminName, String reason, String requestId) {
                java.util.Map<String, Object> payload = new java.util.LinkedHashMap<>();
                payload.put("newKeyId", newKeyId != null ? newKeyId : "");
                payload.put("retiredKeyId", retiredKeyId != null ? retiredKeyId : "");
                payload.put("reason", reason != null ? cut(reason, 500) : "");
                String what = retiredKeyId != null
                                ? "Encryption key rotated: " + newKeyId + " now seals new records; " + retiredKeyId
                                                + " is retired and still opens what it sealed"
                                : "Encryption key " + newKeyId + " made";
                persistStamped(GatewayAuditLog.builder()
                                .eventType(AuditEventType.GATEWAY_KEY_ROTATED)
                                .module(AuditModule.SYSTEM)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.WARN)
                                .wsTenantName(cut(tenant, 255))
                                .capabilityName(cut(newKeyId, 255))
                                .correlationId(generateCorrelationId())
                                .requestId(cut(requestId, 64))
                                .protocol("HTTP")
                                .protocolMethod("admin")
                                .userIdentity(cut(adminName != null && !adminName.isBlank() ? adminName : adminSubject,
                                                255))
                                .authIdentity(cut(adminSubject, 255))
                                .requestPayload(toJson(payload))
                                .comment(cut(what + (reason != null && !reason.isBlank() ? ": " + reason : ""), 1000))
                                .build(), RunStamp.NONE);
        }

        /**
         * Build order step 57: an admin rotated the tenant's report-signing key (or the gateway made the tenant's first
         * one when a report was first saved). A warning, like any key rotation.
         */
        @Async("auditExecutor")
        public void auditSigningKeyRotated(String tenant, String newKeyId, String retiredKeyId, String adminSubject,
                        String adminName, String reason, String requestId) {
                java.util.Map<String, Object> payload = new java.util.LinkedHashMap<>();
                payload.put("key", "report-signing");
                payload.put("newKeyId", newKeyId != null ? newKeyId : "");
                payload.put("retiredKeyId", retiredKeyId != null ? retiredKeyId : "");
                payload.put("reason", reason != null ? cut(reason, 500) : "");
                String what = retiredKeyId != null
                                ? "Report-signing key rotated: " + newKeyId + " now signs saved reports; " + retiredKeyId
                                                + " is retired and still checks what it signed"
                                : "Report-signing key " + newKeyId + " made";
                persistStamped(GatewayAuditLog.builder()
                                .eventType(AuditEventType.REPORT_SIGNING_KEY_ROTATED)
                                .module(AuditModule.SYSTEM)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.WARN)
                                .wsTenantName(cut(tenant, 255))
                                .capabilityName(cut(newKeyId, 255))
                                .correlationId(generateCorrelationId())
                                .requestId(cut(requestId, 64))
                                .protocol("HTTP")
                                .protocolMethod("admin")
                                .userIdentity(cut(adminName != null && !adminName.isBlank() ? adminName : adminSubject,
                                                255))
                                .authIdentity(cut(adminSubject, 255))
                                .requestPayload(toJson(payload))
                                .comment(cut(what + (reason != null && !reason.isBlank() ? ": " + reason : ""), 1000))
                                .build(), RunStamp.NONE);
        }

        /**
         * Build order step 57: an admin checked the tenant's chain of decision and approval records. What the check
         * covered and what it found, counted by kind; a warning when it found anything. Chained itself.
         */
        @Async("auditExecutor")
        public void auditRecordsChecked(String tenant, String adminSubject, String adminName, String requestId,
                        java.util.Map<String, Object> found, boolean clean, long problems) {
                persistStamped(GatewayAuditLog.builder()
                                .eventType(AuditEventType.INTENT_RECORDS_CHECKED)
                                .module(AuditModule.INTENT)
                                .status(AuditStatus.SUCCESS)
                                .severity(clean ? AuditSeverity.INFO : AuditSeverity.WARN)
                                .wsTenantName(cut(tenant, 255))
                                .correlationId(generateCorrelationId())
                                .requestId(cut(requestId, 64))
                                .protocol("HTTP")
                                .protocolMethod("admin")
                                .userIdentity(cut(adminName != null && !adminName.isBlank() ? adminName : adminSubject,
                                                255))
                                .authIdentity(cut(adminSubject, 255))
                                .requestPayload(toJson(found))
                                .comment(clean ? "Records checked: they check out"
                                                : "Records checked: " + problems + (problems == 1 ? " problem" : " problems")
                                                                + " found")
                                .build(), RunStamp.NONE);
        }

        /**
         * Build order step 57: an admin checked a saved run report file. Whether it is as the gateway saved it and,
         * when not, why; a warning when it isn't. Filed under the file's run when the file names one of the tenant's.
         */
        @Async("auditExecutor")
        public void auditRunReportChecked(String tenant, java.util.UUID runId, String adminSubject, String adminName,
                        String requestId, java.util.Map<String, Object> found, boolean valid) {
                persistStamped(GatewayAuditLog.builder()
                                .eventType(AuditEventType.INTENT_RUN_REPORT_CHECKED)
                                .module(AuditModule.INTENT)
                                .status(AuditStatus.SUCCESS)
                                .severity(valid ? AuditSeverity.INFO : AuditSeverity.WARN)
                                .wsTenantName(cut(tenant, 255))
                                .correlationId(generateCorrelationId())
                                .requestId(cut(requestId, 64))
                                .protocol("HTTP")
                                .protocolMethod("admin")
                                .userIdentity(cut(adminName != null && !adminName.isBlank() ? adminName : adminSubject,
                                                255))
                                .authIdentity(cut(adminSubject, 255))
                                .requestPayload(toJson(found))
                                .comment(valid ? "Saved run report file checked: it is as the gateway saved it"
                                                : "Saved run report file checked: it doesn't check out")
                                .build(), new RunStamp(runId, null));
        }

        /**
         * Build order step 45: an admin installed a config pack on a door, approved some of its items, or removed it.
         * Mirrors the change into the audit trail; the items' history is the record.
         *
         * @param kind    INSTALLED, APPROVED or REMOVED
         * @param titles  the items changed, by their titles
         * @param skipped items an approval of several left out, with why
         */
        @Async("auditExecutor")
        public void auditIntentPackChanged(String tenant, String door, String pack, int packVersion, String kind,
                        java.util.List<String> titles, java.util.Map<String, String> skipped, String adminSubject,
                        String adminName, String reason, String requestId) {
                java.util.Map<String, Object> payload = new java.util.LinkedHashMap<>();
                payload.put("door", door != null ? door : "");
                payload.put("pack", pack != null ? pack : "");
                payload.put("packVersion", packVersion);
                payload.put("kind", kind != null ? kind : "");
                payload.put("items", titles != null ? titles : java.util.List.of());
                payload.put("skipped", skipped != null ? skipped : java.util.Map.of());
                payload.put("reason", reason != null ? cut(reason, 500) : "");
                int n = titles != null ? titles.size() : 0;
                String items = n + " item" + (n == 1 ? "" : "s");
                String named = "config pack " + (pack != null ? pack : "") + " version " + packVersion;
                String what = switch (kind != null ? kind : "") {
                        case "INSTALLED" -> "C" + named.substring(1) + " installed (" + items + " to review)";
                        case "REMOVED" -> "C" + named.substring(1) + " removed (" + items + ")";
                        case "EDITED" -> "Wording edited in " + named + " (" + items + ")";
                        case "EDIT_DROPPED" -> "A waiting wording edit dropped in " + named + " (" + items + ")";
                        default -> items + " of " + named + " approved";
                };
                persistStamped(GatewayAuditLog.builder()
                                .eventType(AuditEventType.INTENT_PACK_CHANGED)
                                .module(AuditModule.INTENT)
                                .status(AuditStatus.SUCCESS)
                                .severity("REMOVED".equals(kind) ? AuditSeverity.WARN : AuditSeverity.INFO)
                                .wsTenantName(cut(tenant, 255))
                                .intentDoor(doorValue(door))
                                .correlationId(generateCorrelationId())
                                .requestId(cut(requestId, 64))
                                .protocol("HTTP")
                                .protocolMethod("admin")
                                .userIdentity(cut(adminName != null && !adminName.isBlank() ? adminName : adminSubject,
                                                255))
                                .authIdentity(cut(adminSubject, 255))
                                .requestPayload(toJson(payload))
                                .comment(cut(what + ": " + (reason != null ? reason : ""), 1000))
                                .build(), RunStamp.NONE);
        }

        /** One config pack item that stopped deciding (with why) or decides again (build order step 45). */
        public record PackItemNote(String title, String why) {
        }

        /**
         * Build order step 45: approved config pack items of one door stopped deciding (a label they rely on stopped
         * deciding as when they were approved), or decide again. Items that stopped for the same reason are named
         * together, each reason once: one changed tool usually stops several items.
         *
         * @param stopped true when they stopped, false when they decide again
         * @param items   the items, in order: each title, and for a stop, why
         */
        public void auditIntentPackItemsState(String tenant, String door, boolean stopped,
                        java.util.List<PackItemNote> items) {
                java.util.List<PackItemNote> list = items != null ? items : java.util.List.of();
                java.util.List<java.util.Map<String, Object>> rows = new java.util.ArrayList<>();
                java.util.Map<String, java.util.List<String>> byWhy = new java.util.LinkedHashMap<>();
                for (PackItemNote item : list) {
                        java.util.Map<String, Object> row = new java.util.LinkedHashMap<>();
                        row.put("title", item.title() != null ? item.title() : "");
                        if (stopped) {
                                row.put("why", item.why() != null ? item.why() : "");
                        }
                        rows.add(row);
                        String why = item.why() == null ? "" : item.why().strip();
                        byWhy.computeIfAbsent(why.endsWith(".") ? why.substring(0, why.length() - 1) : why,
                                        w -> new java.util.ArrayList<>()).add(item.title() != null ? item.title() : "");
                }
                java.util.Map<String, Object> payload = new java.util.LinkedHashMap<>();
                payload.put("door", door != null ? door : "");
                payload.put("items", rows);
                int n = list.size();
                String said;
                if (stopped) {
                        java.util.List<String> groups = new java.util.ArrayList<>();
                        byWhy.forEach((why, titles) -> groups.add(String.join(", ", titles)
                                        + (why.isEmpty() ? "" : " (" + why + ")")));
                        said = n + " config pack item" + (n == 1 ? "" : "s") + " stopped deciding: "
                                        + String.join("; ", groups);
                } else {
                        said = (n == 1 ? "1 config pack item decides again: " : n + " config pack items decide again: ")
                                        + String.join(", ", list.stream().map(x -> x.title() != null ? x.title() : "")
                                                        .toList());
                }
                persistStamped(GatewayAuditLog.builder()
                                .eventType(stopped ? AuditEventType.INTENT_PACK_ITEMS_SUSPENDED
                                                : AuditEventType.INTENT_PACK_ITEMS_RESUMED)
                                .module(AuditModule.INTENT)
                                .status(stopped ? AuditStatus.FAILURE : AuditStatus.SUCCESS)
                                .severity(stopped ? AuditSeverity.WARN : AuditSeverity.INFO)
                                .wsTenantName(cut(tenant, 255))
                                .intentDoor(doorValue(door))
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(payload))
                                .comment(cut(said, 1000))
                                .build(), RunStamp.NONE);
        }

        /** Build order step 44: a tenant's stored door disagrees with its own history; the history keeps deciding. */
        public void auditIntentDoorOutsideChange(String tenant, String clientId, long historyVersion,
                        Long storedVersion) {
                java.util.Map<String, Object> payload = new java.util.LinkedHashMap<>();
                payload.put("door", clientId != null ? clientId : "");
                payload.put("historyVersion", historyVersion);
                payload.put("storedVersion", storedVersion != null ? storedVersion : -1L);
                persistStamped(GatewayAuditLog.builder()
                                .eventType(AuditEventType.INTENT_DOOR_OUTSIDE_CHANGE)
                                .module(AuditModule.INTENT)
                                .status(AuditStatus.FAILURE)
                                .severity(AuditSeverity.WARN)
                                .wsTenantName(cut(tenant, 255))
                                .intentDoor(doorValue(clientId))
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(payload))
                                .comment("A stored door was changed outside the gateway; the gateway keeps using what "
                                                + "the door's history records")
                                .build(), RunStamp.NONE);
        }

        /**
         * Whether a door's change may turn its checks down: to Off; to Watch only from anything but Off; from its own On
         * or Watch only to following the tenant, or removed. The tenant's setting may be weaker or not, so leaving a
         * door's own On or Watch only counts, and so does a new door that starts below the tenant's possible On.
         */
        static boolean doorTurnedDown(String from, String to) {
                String f = from == null ? null : from.trim().toLowerCase(java.util.Locale.ROOT);
                String t = to == null ? null : to.trim().toLowerCase(java.util.Locale.ROOT);
                if (java.util.Objects.equals(f, t)) {
                        return false;
                }
                if ("off".equals(t)) {
                        return true;
                }
                if ("watch".equals(t)) {
                        return !"off".equals(f);
                }
                if (t == null || "follow".equals(t)) {
                        return "on".equals(f) || "watch".equals(f);
                }
                return false; // to On: never weaker
        }

        /** A door's setting for people: "Follows the tenant", "Off", "Watch only" or "On". */
        private static String doorSettingName(String setting) {
                return "follow".equalsIgnoreCase(setting) ? "follows the tenant" : stateName(setting);
        }

        /**
         * Intent engine M0b step 10: an admin opened a run's report ({@code INTENT_RUN_REPORT_VIEWED}) or saved it as a
         * file ({@code INTENT_RUN_REPORT_SAVED}). Written now, on the caller's thread, and flushed, so the report is
         * sent only once its record is in the database; throws when it can't be written, and the caller then refuses.
         * Filed under the run, so the run's own records show who looked at it.
         */
        public void recordRunReportAccess(AuditEventType type, String tenant, java.util.UUID runId, String adminSubject,
                        String adminName, String requestId) {
                if (type != AuditEventType.INTENT_RUN_REPORT_VIEWED && type != AuditEventType.INTENT_RUN_REPORT_SAVED) {
                        throw new IllegalArgumentException("Not a run report record: " + type);
                }
                boolean saved = type == AuditEventType.INTENT_RUN_REPORT_SAVED;
                GatewayAuditLog row = GatewayAuditLog.builder()
                                .eventType(type)
                                .module(AuditModule.INTENT)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .wsTenantName(cut(tenant, 255))
                                .correlationId(generateCorrelationId())
                                .requestId(cut(requestId, 64))
                                .protocol("HTTP")
                                .protocolMethod("admin")
                                .userIdentity(cut(adminName != null && !adminName.isBlank() ? adminName : adminSubject,
                                                255))
                                .authIdentity(cut(adminSubject, 255))
                                .runId(runId)
                                .comment(saved ? "Run report saved as a file" : "Run report viewed")
                                .timestamp(LocalDateTime.now())
                                .build();
                saveTimeline(row, true);
        }

        /** Off, Watch only, On: the order of strictness, for telling a step down from a step up. */
        private static int rank(String state) {
                if (state == null) {
                        return -1;
                }
                return switch (state.trim().toLowerCase(java.util.Locale.ROOT)) {
                        case "off" -> 0;
                        case "watch" -> 1;
                        case "on" -> 2;
                        default -> -1;
                };
        }

        /** The state as people read it. */
        private static String stateName(String state) {
                if (state == null) {
                        return "none";
                }
                return switch (state.trim().toLowerCase(java.util.Locale.ROOT)) {
                        case "off" -> "Off";
                        case "watch" -> "Watch only";
                        case "on" -> "On";
                        default -> state;
                };
        }

        /** The value cut to at most {@code max} characters (null stays null). */
        private static String cut(String s, int max) {
                return s == null || s.length() <= max ? s : s.substring(0, max);
        }

        @Async("auditExecutor")
        public void auditCapabilityAccessDenied(String sessionId, String correlationId,
                        String agentName, String capabilityName, String capabilityType,
                        LocalDateTime firedAt, Integer eventSequence) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.CAPABILITY_ACCESS_DENIED)
                                .module(AuditModule.CAPABILITY_PROFILES)
                                .status(AuditStatus.FAILURE)
                                .severity(AuditSeverity.WARN)
                                .sessionId(sessionId)
                                .correlationId(correlationId != null ? correlationId : generateCorrelationId())
                                .agentName(agentName)
                                .capabilityName(capabilityName)
                                .capabilityType(capabilityType)
                                .errorMessage("Capability access denied — no profile grants access")
                                .timestamp(firedAt)
                                .eventSequence(eventSequence)
                                .build());
        }

        @Async("auditExecutor")
        public void auditCapabilityAccessGranted(String sessionId, String correlationId,
                        String agentName, String capabilityName, String capabilityType,
                        LocalDateTime firedAt, Integer eventSequence) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.CAPABILITY_ACCESS_GRANTED)
                                .module(AuditModule.CAPABILITY_PROFILES)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .sessionId(sessionId)
                                .correlationId(correlationId != null ? correlationId : generateCorrelationId())
                                .agentName(agentName)
                                .capabilityName(capabilityName)
                                .capabilityType(capabilityType)
                                .timestamp(firedAt)
                                .eventSequence(eventSequence)
                                .build());
        }

        /**
         * A verified sign-in, recorded the first time it's presented on a session (and on every request with no session)
         * as its sender's: under {@code tenant}, the tenant the sign-in belongs to ({@code null} when it belongs to none),
         * with the address it came from, and never filled in from the session's owner, who may not be who sent it (M1
         * review: another sign-in's first request on a session was recorded with the owner's person, address and
         * tenant, and another tenant's claims landed in the owner's tenant). It names the sender's own person, or
         * service identity, found by its subject in its own tenant (M1 final review: with no person at all, every
         * sign-in lowered the tenant's share of records tied to a verified person).
         */
        @Async("auditExecutor")
        public void auditOAuth2AuthSuccess(String sessionId, String agentClientId, String subject,
                        List<String> roles, String tokenType, String userIdentity,
                        Map<String, Object> rawClaims, String requestId, String tenant, String sourceIp) {
                auditOAuth2AuthSuccess(sessionId, agentClientId, subject, roles, tokenType, userIdentity, rawClaims,
                                requestId, tenant, sourceIp, null, null);
        }

        /**
         * As above, at the time the pass was checked ({@code null}: now), and for an opening with the person or service
         * identity the gateway registered for the session ({@code null}: found by the sign-in's subject). Step 51: the
         * session door writes an opening's sign-in record once the session is registered, so a person's very first
         * sign-in names them. When the person is found under the other kind of identity than the pass read as (the
         * gateway checks each pass with the identity provider, which read it differently), the record names them and
         * says the kind the gateway settled on.
         */
        @Async("auditExecutor")
        public void auditOAuth2AuthSuccess(String sessionId, String agentClientId, String subject,
                        List<String> roles, String tokenType, String userIdentity,
                        Map<String, Object> rawClaims, String requestId, String tenant, String sourceIp,
                        LocalDateTime checkedAt, SignInPeople.Ids registered) {
                SignInPeople.Ids sender = registered != null && registered.kind() != null ? registered
                                : sendersPeople(subject, tokenType, tenant);
                persist(GatewayAuditLog.builder()
                                .timestamp(checkedAt)
                                .eventType(AuditEventType.OAUTH2_AUTH_SUCCESS)
                                .module(AuditModule.MCP_INBOUND)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .sessionId(sessionId)
                                .requestId(requestId)
                                .authMethod("OAUTH2")
                                .authIdentity(subject)
                                .agentClientId(agentClientId)
                                .agentRoles(roles)
                                .tokenType(sender.kind() != null ? sender.kind() : tokenType)
                                .userIdentity(userIdentity)
                                .agentName(agentClientId)
                                .sourceIp(sourceIp)
                                .wsTenantName(tenant)
                                .humanUserId(sender.humanUserId())
                                .nhiId(sender.nhiId())
                                .requestPayload(toJson(rawClaims))
                                .build(), true, false);
        }

        /** The sign-in's own person or service identity; none when it can't be found, so the record is still saved. */
        private SignInPeople.Ids sendersPeople(String subject, String tokenType, String tenant) {
                SignInPeople people = this.signInPeople;
                if (people == null) {
                        return SignInPeople.Ids.NONE;
                }
                try {
                        SignInPeople.Ids found = people.find(subject, tokenType, tenant);
                        return found != null ? found : SignInPeople.Ids.NONE;
                } catch (RuntimeException e) {
                        log.warn("Couldn't look up whose sign-in this is; recording it without a person: {}",
                                        e.getMessage());
                        return SignInPeople.Ids.NONE;
                }
        }

        @Async("auditExecutor")
        public void auditTokenClassificationOverride(
                        String sessionId, String agentName,
                        String jwtSignalType, String jwtSignal,
                        String introspectionType, String introspectionSignal,
                        String requestId) {
                String message = String.format(
                                "Introspection overrode JWT signal: %s (%s) → %s (%s)",
                                jwtSignalType, jwtSignal, introspectionType, introspectionSignal);
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.OAUTH2_TOKEN_CLASSIFICATION_OVERRIDE)
                                .module(AuditModule.MCP_INBOUND)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.WARN)
                                .sessionId(sessionId)
                                .requestId(requestId)
                                .agentName(agentName)
                                .tokenType(introspectionType)
                                .errorMessage(message)
                                .build());
        }

        private void persist(GatewayAuditLog auditLog) {
                persist(auditLog, true, true);
        }

        /**
         * A record of a request someone other than the session's owner sent on it (another sign-in, or another
         * tenant's): filed under the session's tenant, and never filled in from the session's owner, who didn't send
         * it (M1: such a record carried the owner's name, person and address, so it read as the owner's own).
         */
        private void persistNotTheOwners(GatewayAuditLog auditLog) {
                if (auditLog.getWsTenantName() == null && auditLog.getSessionId() != null) {
                        AuditIdentityContext ctx = sessionIdentityCache.get(auditLog.getSessionId());
                        if (ctx != null && ctx.wsTenantName() != null) {
                                auditLog.setWsTenantName(ctx.wsTenantName());
                        }
                }
                persist(auditLog, true, false);
        }

        /**
         * A row written outside a step, with its run and state set here from {@code run} and never from the log
         * context, so it can't borrow another request's.
         */
        private void persistStamped(GatewayAuditLog auditLog, RunStamp run) {
                stamp(auditLog, run);
                persist(auditLog, false, true);
        }

        /** Sets a row's run and state from {@code run}, never from the log context. */
        private static void stamp(GatewayAuditLog auditLog, RunStamp run) {
                RunStamp r = run != null ? run : RunStamp.NONE;
                auditLog.setRunId(r.runId());
                auditLog.setIntentMode(modeValue(r.intentMode()));
        }

        private void persist(GatewayAuditLog auditLog, boolean stampFromMdc, boolean fromSessionOwner) {
                try {
                        prepare(auditLog, stampFromMdc, fromSessionOwner);
                        saveTimeline(auditLog, false);
                        log.debug("Audit [{}] {} — {} | server={} capability={}",
                                        auditLog.getModule(),
                                        auditLog.getEventType(),
                                        auditLog.getStatus(),
                                        auditLog.getServerName(),
                                        auditLog.getCapabilityName());
                } catch (Exception e) {
                        noteDropped(auditLog.getWsTenantName());
                        log.error("Failed to persist audit log [{}] {}: {}",
                                        auditLog.getModule(), auditLog.getEventType(), e.getMessage(), e);
                }
        }

        /**
         * Everything a row gets before it's saved: its time, trace, run and intent state from the step, the sender
         * from the session, its tenant, its door's protocol, known secrets masked and every value fitted to its
         * column. The same for a row written in the background and one written in line (build order step 56).
         */
        private void prepare(GatewayAuditLog auditLog, boolean stampFromMdc, boolean fromSessionOwner) {
                if (auditLog.getTimestamp() == null) {
                        auditLog.setTimestamp(LocalDateTime.now());
                }

                // Stamp the request trace id from MDC (propagated into this async thread), so every
                // audit event of a request shares one trace_id — the whole-journey umbrella.
                if (auditLog.getTraceId() == null) {
                        String traceId = org.slf4j.MDC.get("traceId");
                        if (traceId != null) {
                                auditLog.setTraceId(traceId);
                        }
                }

                // A row written inside a step says which run it belongs to and which intent state decided
                // it, from the step's log context (copied into this async thread like the trace id). A value
                // the writer set itself is kept.
                if (stampFromMdc) {
                        if (auditLog.getIntentMode() == null) {
                                auditLog.setIntentMode(modeValue(org.slf4j.MDC.get(MDC_INTENT_MODE)));
                        }
                        if (auditLog.getModeVersion() == null) {
                                auditLog.setModeVersion(versionValue(org.slf4j.MDC.get(MDC_MODE_VERSION)));
                        }
                        if (auditLog.getModeSource() == null) {
                                auditLog.setModeSource(sourceValue(org.slf4j.MDC.get(MDC_MODE_SOURCE)));
                        }
                        if (auditLog.getIntentDoor() == null) {
                                auditLog.setIntentDoor(doorValue(org.slf4j.MDC.get(MDC_INTENT_DOOR)));
                        }
                        if (auditLog.getRunId() == null) {
                                auditLog.setRunId(uuidOrNull(org.slf4j.MDC.get(MDC_RUN_ID)));
                        }
                        if (auditLog.getStepEffect() == null) {
                                auditLog.setStepEffect(effectValue(org.slf4j.MDC.get(MDC_STEP_EFFECT)));
                        }
                        if (auditLog.getLabelId() == null && auditLog.getLabelVersion() == null) {
                                UUID labelId = uuidOrNull(org.slf4j.MDC.get(MDC_LABEL_ID));
                                Integer labelVersion = labelVersionValue(org.slf4j.MDC.get(MDC_LABEL_VERSION));
                                if (labelId != null && labelVersion != null) {
                                        auditLog.setLabelId(labelId);
                                        auditLog.setLabelVersion(labelVersion);
                                }
                        }
                }

                if (fromSessionOwner && auditLog.getSessionId() != null) {
                        AuditIdentityContext ctx = sessionIdentityCache.get(auditLog.getSessionId());
                        if (ctx != null) {
                                if (auditLog.getTokenType() == null) auditLog.setTokenType(ctx.tokenType());
                                if (auditLog.getUserIdentity() == null) auditLog.setUserIdentity(ctx.userIdentity());
                                if (auditLog.getHumanUserId() == null) auditLog.setHumanUserId(ctx.humanUserId());
                                if (auditLog.getNhiId() == null) auditLog.setNhiId(ctx.nhiId());
                                if (auditLog.getAuthMethod() == null) auditLog.setAuthMethod(ctx.authMethod());
                                if (auditLog.getAuthIdentity() == null) auditLog.setAuthIdentity(ctx.authIdentity());
                                if (auditLog.getAgentClientId() == null) auditLog.setAgentClientId(ctx.agentClientId());
                                if (auditLog.getAgentRoles() == null) auditLog.setAgentRoles(ctx.agentRoles());
                                if (auditLog.getSourceIp() == null) auditLog.setSourceIp(ctx.sourceIp());
                                if (auditLog.getWsTenantName() == null && ctx.wsTenantName() != null) {
                                        auditLog.setWsTenantName(ctx.wsTenantName());
                                }
                        }
                }

                if (auditLog.getWsTenantName() == null) {
                        String tenant = TenantContext.get();
                        if (tenant == null) {
                                // Request-scoped tenant captured into MDC at submission time — survives the
                                // stateless per-request identity eviction the long-lived session cache doesn't.
                                tenant = org.slf4j.MDC.get("wsTenant");
                        }
                        auditLog.setWsTenantName(tenant != null ? tenant : "system");
                }

                // Stamp the leg's protocol (A2A vs MCP) from MDC so the dashboard can filter/badge by protocol.
                String legProtocol = org.slf4j.MDC.get("protocol");
                if (legProtocol != null && !legProtocol.isBlank()) {
                	auditLog.setProtocol(legProtocol);
                }
                // A call's inputs are kept hidden, never in plain (build order step 58), before anything is fitted or
                // chained, so the chain seals the hidden form.
                auditLog.setRequestPayload(RecordInputs.mask(auditLog.getRequestPayload(), auditLog.getWsTenantName(),
                                inputMatcher));
                // Every value fits its column, so a long or unstorable value the sender chose can't make the save
                // fail and lose the record (M1 review).
                AuditMasking.mask(auditLog);   // known tool-server credentials, before fit copies any full value
                AuditColumns.fit(auditLog);
        }

        private void persistPdp(PdpAuditLog pdpLog) {
                try {
                        preparePdp(pdpLog);
                        RecordChain c = chain;
                        if (c != null) {
                                c.saveChained(pdpLog.getWsTenantName(), () -> pdpRepository.saveAndFlush(pdpLog),
                                                () -> List.of(RecordChain.Entry.ledger(pdpLog.getId())));
                        } else {
                                pdpRepository.save(pdpLog);
                        }
                        log.debug("PDP Audit [{}] {} — {} | subject={} resource={} decision={}",
                                        pdpLog.getEventType(),
                                        pdpLog.getStatus(),
                                        pdpLog.getCorrelationId(),
                                        pdpLog.getPdpSubject(),
                                        pdpLog.getPdpResource(),
                                        pdpLog.getPdpDecision());
                } catch (Exception e) {
                        noteDropped(pdpLog.getWsTenantName());
                        log.error("Failed to persist PDP audit log [{}] {}: {}",
                                        pdpLog.getEventType(), pdpLog.getCorrelationId(), e.getMessage(), e);
                }
        }

        /** Everything a decision-ledger row gets before it's saved, as for {@link #prepare}. */
        private void preparePdp(PdpAuditLog pdpLog) {
                // The decision ledger's rows say which run and intent state they belong to, as above.
                if (pdpLog.getIntentMode() == null) {
                        pdpLog.setIntentMode(modeValue(org.slf4j.MDC.get(MDC_INTENT_MODE)));
                }
                if (pdpLog.getModeVersion() == null) {
                        pdpLog.setModeVersion(versionValue(org.slf4j.MDC.get(MDC_MODE_VERSION)));
                }
                if (pdpLog.getModeSource() == null) {
                        pdpLog.setModeSource(sourceValue(org.slf4j.MDC.get(MDC_MODE_SOURCE)));
                }
                if (pdpLog.getIntentDoor() == null) {
                        pdpLog.setIntentDoor(doorValue(org.slf4j.MDC.get(MDC_INTENT_DOOR)));
                }
                if (pdpLog.getRunId() == null) {
                        pdpLog.setRunId(uuidOrNull(org.slf4j.MDC.get(MDC_RUN_ID)));
                }
                if (pdpLog.getStepEffect() == null) {
                        pdpLog.setStepEffect(effectValue(org.slf4j.MDC.get(MDC_STEP_EFFECT)));
                }
                if (pdpLog.getLabelId() == null && pdpLog.getLabelVersion() == null) {
                        UUID labelId = uuidOrNull(org.slf4j.MDC.get(MDC_LABEL_ID));
                        Integer labelVersion = labelVersionValue(org.slf4j.MDC.get(MDC_LABEL_VERSION));
                        if (labelId != null && labelVersion != null) {
                                pdpLog.setLabelId(labelId);
                                pdpLog.setLabelVersion(labelVersion);
                        }
                }
                if (pdpLog.getWsTenantName() == null) {
                        // Last-resort guard: the @PrePersist tenant listener can't fire on the async audit
                        // thread and pdp_audit_log.ws_tenant_name is NOT NULL — never let a null crash the row.
                        pdpLog.setWsTenantName("system");
                }
                pdpLog.setPdpContext(RecordInputs.mask(pdpLog.getPdpContext(), pdpLog.getWsTenantName(),
                                inputMatcher));   // as for the gateway's records (build order step 58)
                AuditMasking.mask(pdpLog);
                AuditColumns.fit(pdpLog);   // as for the gateway's records (M1 review)
        }

        private void noteDropped(String tenant) {
                AuditGapTracker g = gaps;
                if (g != null) {
                        g.noteDropped(AuditGapTracker.Reason.SAVE_FAILED, tenant, Instant.now());
                }
        }

        /** A state as stored: the state's name (any case in), or null for anything that isn't a state. */
        static String modeValue(String value) {
                return IntentMode.parse(value).map(Enum::name).orElse(null);
        }

        private static Long versionValue(String value) {
                try {
                        long v = value != null ? Long.parseLong(value.trim()) : -1L;
                        return v >= 0 ? v : null;
                } catch (NumberFormatException e) {
                        return null;
                }
        }

        /** What a step does, only as one of {@link #STEP_EFFECTS}: anything else is stored as not known. */
        static String effectValue(String value) {
                return value != null && STEP_EFFECTS.contains(value) ? value : null;
        }

        /** A label version only when it is one (1 or more, at most 9 digits); anything else is stored as none. */
        static Integer labelVersionValue(String value) {
                if (value == null || value.isEmpty() || value.length() > 9 || !value.chars().allMatch(Character::isDigit)) {
                        return null;
                }
                int v = Integer.parseInt(value);
                return v >= 1 ? v : null;
        }

        private static String sourceValue(String value) {
                return value != null && SOURCE_VALUE.matcher(value).matches() ? value : null;
        }

        /** A door's app id only when it is one: anything else is stored as no door, never as an error. */
        static String doorValue(String value) {
                return value != null && DOOR_VALUE.matcher(value).matches() ? value : null;
        }

        /** A run id only when it is a real id: anything else is stored as no run, never as an error. */
        static UUID uuidOrNull(String value) {
                if (value == null || value.length() != 36) {
                        return null;
                }
                try {
                        UUID u = UUID.fromString(value);
                        return u.toString().equalsIgnoreCase(value) ? u : null;
                } catch (IllegalArgumentException e) {
                        return null;
                }
        }

        @Async("auditExecutor")
        public void auditAuthConfigCreated(String authMode, String issuerUri, String idpName,
                        String classificationMode, String adminIdentity, String sourceIp) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.AUTH_CONFIG_CREATED)
                                .module(AuditModule.AUTH_CONFIG)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .correlationId(generateCorrelationId())
                                .sourceIp(sourceIp)
                                .requestPayload(toJson(Map.of(
                                                "authMode", authMode != null ? authMode : "",
                                                "issuerUri", issuerUri != null ? issuerUri : "",
                                                "idpDisplayName", idpName != null ? idpName : "",
                                                "tokenClassificationMode", classificationMode != null ? classificationMode : "",
                                                "adminIdentity", adminIdentity != null ? adminIdentity : "unknown",
                                                "sourceIp", sourceIp != null ? sourceIp : "unknown")))
                                .build());
        }

        @Async("auditExecutor")
        public void auditAuthConfigUpdated(Map<String, Object> changedFields,
                        String adminIdentity, String sourceIp) {
                Map<String, Object> payload = new java.util.LinkedHashMap<>(changedFields);
                payload.put("adminIdentity", adminIdentity != null ? adminIdentity : "unknown");
                payload.put("sourceIp", sourceIp != null ? sourceIp : "unknown");
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.AUTH_CONFIG_UPDATED)
                                .module(AuditModule.AUTH_CONFIG)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .correlationId(generateCorrelationId())
                                .sourceIp(sourceIp)
                                .requestPayload(toJson(payload))
                                .build());
        }

        @Async("auditExecutor")
        public void auditAuthConfigDeleted(String authMode, String issuerUri,
                        String adminIdentity, String sourceIp) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.AUTH_CONFIG_DELETED)
                                .module(AuditModule.AUTH_CONFIG)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.WARN)
                                .correlationId(generateCorrelationId())
                                .sourceIp(sourceIp)
                                .requestPayload(toJson(Map.of(
                                                "deletedAuthMode", authMode != null ? authMode : "",
                                                "deletedIssuerUri", issuerUri != null ? issuerUri : "",
                                                "adminIdentity", adminIdentity != null ? adminIdentity : "unknown",
                                                "sourceIp", sourceIp != null ? sourceIp : "unknown")))
                                .build());
        }

        @Async("auditExecutor")
        public void auditAuthModeChanged(String previousMode, String newMode,
                        int activeSessionCount, String adminIdentity, String sourceIp) {
                AuditSeverity severity = "none".equals(newMode) && "oauth2".equals(previousMode)
                                ? AuditSeverity.ERROR
                                : AuditSeverity.WARN;
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.AUTH_MODE_CHANGED)
                                .module(AuditModule.AUTH_CONFIG)
                                .status(AuditStatus.SUCCESS)
                                .severity(severity)
                                .correlationId(generateCorrelationId())
                                .sourceIp(sourceIp)
                                .requestPayload(toJson(Map.of(
                                                "previousMode", previousMode != null ? previousMode : "",
                                                "newMode", newMode != null ? newMode : "",
                                                "activeSessionCount", activeSessionCount,
                                                "adminIdentity", adminIdentity != null ? adminIdentity : "unknown",
                                                "sourceIp", sourceIp != null ? sourceIp : "unknown")))
                                .build());
        }

        @Async("auditExecutor")
        public void auditAuthConfigValidated(String issuerUri, boolean jwksReachable,
                        long latencyMs, int keyCount, String adminIdentity, String sourceIp) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.AUTH_CONFIG_VALIDATED)
                                .module(AuditModule.AUTH_CONFIG)
                                .status(jwksReachable ? AuditStatus.SUCCESS : AuditStatus.FAILURE)
                                .severity(AuditSeverity.INFO)
                                .correlationId(generateCorrelationId())
                                .sourceIp(sourceIp)
                                .durationMs(latencyMs)
                                .requestPayload(toJson(Map.of(
                                                "issuerUri", issuerUri != null ? issuerUri : "",
                                                "jwksReachable", jwksReachable,
                                                "latencyMs", latencyMs,
                                                "jwksKeyCount", keyCount,
                                                "adminIdentity", adminIdentity != null ? adminIdentity : "unknown",
                                                "sourceIp", sourceIp != null ? sourceIp : "unknown")))
                                .build());
        }

        @Async("auditExecutor")
        public void auditAuthConfigValidationFailed(String issuerUri, String errorMessage,
                        int httpStatus, long timeoutMs, String adminIdentity, String sourceIp) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.AUTH_CONFIG_VALIDATION_FAILED)
                                .module(AuditModule.AUTH_CONFIG)
                                .status(AuditStatus.FAILURE)
                                .severity(AuditSeverity.WARN)
                                .correlationId(generateCorrelationId())
                                .sourceIp(sourceIp)
                                .durationMs(timeoutMs)
                                .errorMessage(errorMessage)
                                .errorCode(httpStatus)
                                .requestPayload(toJson(Map.of(
                                                "issuerUri", issuerUri != null ? issuerUri : "",
                                                "errorMessage", errorMessage != null ? errorMessage : "",
                                                "httpStatus", httpStatus,
                                                "timeoutMs", timeoutMs,
                                                "adminIdentity", adminIdentity != null ? adminIdentity : "unknown",
                                                "sourceIp", sourceIp != null ? sourceIp : "unknown")))
                                .build());
        }

        @Async("auditExecutor")
        public void auditAuthJwksRefreshed(String issuerUri, int previousKeyCount,
                        int newKeyCount, String triggeredBy) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.AUTH_JWKS_REFRESHED)
                                .module(AuditModule.AUTH_CONFIG)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.INFO)
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(Map.of(
                                                "issuerUri", issuerUri != null ? issuerUri : "",
                                                "previousKeyCount", previousKeyCount,
                                                "newKeyCount", newKeyCount,
                                                "triggeredBy", triggeredBy != null ? triggeredBy : "unknown")))
                                .build());
        }

        @Async("auditExecutor")
        public void auditAuthGracePeriodStarted(String previousIssuer, String newIssuer,
                        int gracePeriodMinutes, int activeSessionCount) {
                persist(GatewayAuditLog.builder()
                                .eventType(AuditEventType.AUTH_GRACE_PERIOD_STARTED)
                                .module(AuditModule.AUTH_CONFIG)
                                .status(AuditStatus.SUCCESS)
                                .severity(AuditSeverity.WARN)
                                .correlationId(generateCorrelationId())
                                .requestPayload(toJson(Map.of(
                                                "previousIssuer", previousIssuer != null ? previousIssuer : "",
                                                "newIssuer", newIssuer != null ? newIssuer : "",
                                                "gracePeriodMinutes", gracePeriodMinutes,
                                                "activeSessionCount", activeSessionCount)))
                                .build());
        }

        private String generateCorrelationId() {
                return UUID.randomUUID().toString().replace("-", "").substring(0, 16);
        }

        private JsonNode toJson(Object value) {
                if (value == null) {
                        return null;
                }
                try {
                        return objectMapper.valueToTree(value);
                } catch (Exception e) {
                        log.warn("Failed to serialize audit payload: {}", e.getMessage());
                        return null;
                }
        }
}
