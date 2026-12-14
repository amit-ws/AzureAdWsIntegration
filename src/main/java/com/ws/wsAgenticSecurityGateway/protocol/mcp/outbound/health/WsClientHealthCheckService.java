package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.health;

import com.ws.wsAgenticSecurityGateway.audit.service.GatewayAuditService;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.HttpMcpTransport;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.LinkProblem;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSession;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSessionManager;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.ToolServerReconnector;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.ToolServerSessionLostException;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.repository.GatewayMcpServerSessionRepository;
import jakarta.annotation.PreDestroy;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;

import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * The regular check of the gateway's tool servers. Each interval it looks at every server's connection; a server that
 * has been quiet for a whole interval gets the protocol's own ping (not a tool call), so a server that restarted or went
 * away is found before a call needs it (engine plan section 19, Step 50). A connection found closed, by the ping or
 * otherwise, is handed to the reconnector, which brings it back by itself. Pings run on their own threads with a time
 * limit, so a server that doesn't answer never holds up the gateway's other scheduled work.
 */
@Service
@Slf4j
@ConditionalOnProperty(name = "ws.gateway.southbound.health-check-enabled",
        havingValue = "true", matchIfMissing = true)
public class WsClientHealthCheckService {

    /** Failed checks in a row after which a server is logged as unhealthy at error level. */
    static final int UNHEALTHY_AFTER = 3;

    private final McpSessionManager sessionManager;
    private final GatewayMcpServerSessionRepository serverSessionRepository;
    private final GatewayAuditService auditService;
    private final WsClientHealthProperties properties;

    private final Map<String, Integer> failureCounts = new ConcurrentHashMap<>();
    /** Servers whose ping still waits for its answer: no second ping is sent meanwhile. */
    private final Set<String> pinging = ConcurrentHashMap.newKeySet();
    private final ExecutorService pings;

    /** Brings back a connection found closed (Step 50); none until it is set. */
    private volatile ToolServerReconnector reconnector;

    public WsClientHealthCheckService(McpSessionManager sessionManager,
                                      GatewayMcpServerSessionRepository serverSessionRepository,
                                      GatewayAuditService auditService,
                                      WsClientHealthProperties properties) {
        this.sessionManager = sessionManager;
        this.serverSessionRepository = serverSessionRepository;
        this.auditService = auditService;
        this.properties = properties;
        AtomicInteger count = new AtomicInteger();
        this.pings = Executors.newCachedThreadPool(r -> {
            Thread t = new Thread(r, "tool-server-ping-" + count.incrementAndGet());
            t.setDaemon(true);
            return t;
        });
    }

    @Autowired(required = false)
    public void setReconnector(ToolServerReconnector reconnector) {
        this.reconnector = reconnector;
    }

    @PreDestroy
    void stop() {
        pings.shutdownNow();
    }

    /** One check of every server. No transaction is held across the pings: each record update has its own. */
    @Scheduled(fixedDelayString = "${ws.gateway.southbound.health-check-interval-seconds:120}000")
    public void checkHealth() {
        Map<String, McpSession> sessions = sessionManager.getAllSessions();
        if (sessions.isEmpty()) {
            return;
        }

        log.debug("WS Client-side health check: checking {} server(s)", sessions.size());

        for (Map.Entry<String, McpSession> entry : sessions.entrySet()) {
            String serverName = entry.getKey();
            McpSession session = entry.getValue();

            try {
                checkServerHealth(serverName, session);
            } catch (Exception e) {
                log.error("Error during health check for server '{}': {}",
                        serverName, e.getMessage());
            }
        }
    }

    void checkServerHealth(String serverName, McpSession session) {
        boolean healthy = false;
        String why = "The connection to the tool server is closed";

        try {
            healthy = session.isActive() && linkUp(session);
        } catch (Exception e) {
            log.warn("Health probe threw exception for server '{}': {}", serverName, e.getMessage());
        }

        if (healthy && properties.isPingWhenIdle() && quietForAnInterval(session)) {
            String noAnswer = ping(serverName, session);
            if (noAnswer != null) {
                healthy = false;
                why = noAnswer;
            }
        }

        if (!healthy && !linkUp(session)) {
            // The connection is closed: if nobody told the reconnector (a loss can go unreported), this check does.
            ToolServerReconnector links = reconnector;
            if (links != null) {
                links.foundClosed(session.getWsTenantName(), serverName);
            }
        }

        if (healthy) {
            Integer prev = failureCounts.remove(serverName);
            if (prev != null && prev > 0) {
                log.info("Server '{}' recovered after {} consecutive failure(s)", serverName, prev);
            }

            try {
                serverSessionRepository.updateHealthCheck(serverName, "HEALTHY", 0);
            } catch (Exception e) {
                log.debug("Failed to update health check status for '{}': {}", serverName, e.getMessage());
            }
        } else {
            int failures = failureCounts.merge(serverName, 1, Integer::sum);
            log.warn("Server '{}' health check failed (consecutive: {}): {}", serverName, failures, why);

            try {
                serverSessionRepository.updateHealthCheck(serverName, "UNHEALTHY", failures);
            } catch (Exception e) {
                log.debug("Failed to update health check status for '{}': {}", serverName, e.getMessage());
            }

            auditService.auditClientHealthCheckFailed(session.getSessionId(), serverName, failures, why);

            if (failures >= UNHEALTHY_AFTER) {
                log.error("Server '{}' has failed {} consecutive health checks — marked UNHEALTHY",
                        serverName, failures);
            }
        }
    }

    private static boolean linkUp(McpSession session) {
        HttpMcpTransport transport = session.getTransport();
        return transport != null && transport.isConnected();
    }

    /** Whether the server hasn't answered the gateway with success for a whole interval. */
    private boolean quietForAnInterval(McpSession session) {
        HttpMcpTransport transport = session.getTransport();
        long last = transport != null ? transport.lastSuccessAt() : 0;
        long interval = Math.max(1, properties.getHealthCheckIntervalSeconds()) * 1000L;
        return System.currentTimeMillis() - last >= interval;
    }

    /**
     * Sends the protocol's ping, waiting at most the ping time limit. Null when the server answered, even with an error
     * (it is there); otherwise why it didn't, in plain words. A server that no longer knows the gateway's session, or
     * can't be reached, is reported by the connection itself, and the reconnector brings it back.
     */
    String ping(String serverName, McpSession session) {
        if (!pinging.add(serverName)) {
            return "The tool server hasn't answered the gateway's last ping yet";
        }
        Future<?> answer;
        try {
            answer = pings.submit(() -> {
                try {
                    session.getClient().ping();
                } finally {
                    pinging.remove(serverName);
                }
            });
        } catch (RejectedExecutionException e) {
            pinging.remove(serverName);
            return null; // the gateway is stopping
        }
        try {
            answer.get(Math.max(1, properties.getPingTimeoutSeconds()), TimeUnit.SECONDS);
            log.debug("Server '{}' answered the gateway's ping", serverName);
            return null;
        } catch (TimeoutException e) {
            return "The tool server didn't answer the gateway's ping in time";
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return null;
        } catch (ExecutionException e) {
            Throwable cause = e.getCause();
            if (ToolServerSessionLostException.in(cause)) {
                return LinkProblem.SESSION_ENDED.words();
            }
            LinkProblem problem = LinkProblem.of(cause);
            if (problem == LinkProblem.UNREACHABLE || problem == LinkProblem.TIMED_OUT
                    || problem == LinkProblem.ADDRESS_NOT_FOUND) {
                return problem.words();
            }
            // The server answered, if only with an error (a server without ping, or a refusal): it is there.
            log.debug("Server '{}' answered the gateway's ping with an error: {}", serverName, problem.words());
            return null;
        }
    }
}
