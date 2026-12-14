package com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config;

import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.EndpointFingerprint;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.entity.GatewayServerConfigEntity;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.health.WsClientHealthProperties;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.service.ServerConfigService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.concurrent.atomic.AtomicInteger;

@Component
@Slf4j
@Order(1)
public class McpClientInitializer implements ApplicationRunner {

    private final ServerConfigService serverConfigService;
    private final McpSessionManager sessionManager;
    private final WsClientHealthProperties properties;

    public McpClientInitializer(ServerConfigService serverConfigService,
                                McpSessionManager sessionManager,
                                WsClientHealthProperties properties) {
        this.serverConfigService = serverConfigService;
        this.sessionManager = sessionManager;
        this.properties = properties;
    }

    @Override
    public void run(ApplicationArguments args) {
        sessionManager.cleanupOrphanedSessions();

        log.info("MCP CLIENT INITIALIZATION STARTED");

        try {
            log.info("Loading MCP server configurations from database...");
            List<GatewayServerConfigEntity> configs = serverConfigService.getStartupConfigs();

            if (configs.isEmpty()) {
                log.info("No auto-connect MCP servers configured. Skipping initialization.");
                log.info("Use POST /api/admin/mcp-servers to add server configurations.");
                return;
            }

            log.info("Found {} MCP server(s) for auto-connect", configs.size());

            // Every server connects at the same time, each on its own thread and under its own lock (engine plan
            // Step 50): one that is slow or can't be reached holds up neither the others nor the gateway's doors,
            // which open once all are connected or the wait below ends. Those still connecting finish in the
            // background; one that fails is tried again by the gateway by itself.
            int waitSeconds = Math.max(0, properties.getStartupWaitSeconds());
            AtomicInteger threads = new AtomicInteger();
            ExecutorService pool = Executors.newFixedThreadPool(Math.min(configs.size(), 8), r -> {
                Thread t = new Thread(r, "mcp-start-connect-" + threads.incrementAndGet());
                t.setDaemon(true);
                return t;
            });
            Map<String, Future<Boolean>> started = new LinkedHashMap<>();
            for (GatewayServerConfigEntity config : configs) {
                log.info("Connecting to server: {} (type {}, address {})", config.getServerName(), config.getType(),
                        EndpointFingerprint.originOf(config.getUrl())); // the origin only: a stored address can hold a key
                started.put(config.getServerName(), pool.submit(() -> connectOne(config)));
            }
            pool.shutdown(); // its threads end when their connects do

            long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(waitSeconds);
            int successCount = 0;
            int failureCount = 0;
            List<String> stillConnecting = new ArrayList<>();
            for (Map.Entry<String, Future<Boolean>> entry : started.entrySet()) {
                try {
                    long left = Math.max(0, deadline - System.nanoTime());
                    if (Boolean.TRUE.equals(entry.getValue().get(left, TimeUnit.NANOSECONDS))) {
                        successCount++;
                    } else {
                        failureCount++;
                    }
                } catch (TimeoutException e) {
                    stillConnecting.add(entry.getKey());
                } catch (ExecutionException e) {
                    failureCount++;
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    stillConnecting.add(entry.getKey());
                }
            }

            log.info("MCP CLIENT INITIALIZATION COMPLETED");
            log.info("Success: {} server(s)", successCount);
            if (failureCount > 0) {
                log.info("Failed:  {} server(s); the gateway tries them again by itself", failureCount);
            }
            if (!stillConnecting.isEmpty()) {
                log.info("Still connecting after {} s: {}; they finish in the background and the doors open now",
                        waitSeconds, String.join(", ", stillConnecting));
            }

            printConnectionSummary();

        } catch (Exception e) {
            log.error("MCP CLIENT INITIALIZATION FAILED");
            log.error("Error: {}", e.getMessage(), e);
        }
    }

    /** One server's connect at the start; false when it failed (the gateway then tries it again by itself). */
    private boolean connectOne(GatewayServerConfigEntity config) {
        try {
            serverConfigService.connectFromConfig(config);
            log.info("Server '{}' initialized successfully", config.getServerName());
            return true;
        } catch (Exception e) {
            log.error("Failed to initialize server '{}': {}", config.getServerName(), e.getMessage());
            return false;
        }
    }

    private void printConnectionSummary() {
        Map<String, McpSession> sessions = sessionManager.getAllSessions();

        if (sessions.isEmpty()) {
            log.info("No active MCP connections");
            return;
        }

        log.info("ACTIVE MCP CONNECTIONS:");
        log.info("-----------------------------------------------------------");

        sessions.forEach((name, session) -> {
            log.info("Server: {}", name);
            log.info("Status: {}", session.isActive() ? "ACTIVE" : "INACTIVE");

            if (session.getServerInfo() != null) {
                log.info("Name: {} v{}",
                        session.getServerInfo().name(),
                        session.getServerInfo().version());
            }

            log.info("Tools: {}", session.getToolCount());
            log.info("Connected: {}", session.getConnectedAt());
            log.info("-----------------------------------------------------------");
        });
    }
}
