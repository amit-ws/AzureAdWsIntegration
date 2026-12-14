package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.DeclaredCapability;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.capability.pin.McpDefinitions;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpServerConfig;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.config.McpSessionManager;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.service.McpClientService;
import io.modelcontextprotocol.spec.McpSchema;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.test.context.TestPropertySource;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executor;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;

/**
 * Result shapes checked and counted, end to end (engine plan build step 32, design Stage 7 and E5): a real gateway
 * session to a tool server on the loopback address, three direct calls of its check tools through the gateway's tool
 * client, and the counts on a fresh database: 1 matching, 1 not matching and 1 with no structured answer, each under
 * its tool's pin, shown on the kept tool records the dashboard reads. The answers themselves are returned as they came.
 */
@ThrowawayDatabaseTest
@TestPropertySource(properties = {"ws.gateway.intent.setup.enabled=true", "ws.gateway.intent.background-jobs=true"})
class ToolResultCheckLoopbackTest {

    private static final String TENANT = "result-check-" + UUID.randomUUID().toString().substring(0, 8);
    private static final String SERVER = "shape-checks-" + UUID.randomUUID().toString().substring(0, 8);
    private static final ObjectMapper JSON = new ObjectMapper();

    /** The listings are kept on the test's thread, so the tool records exist before the calls. */
    @MockBean(name = SetupExecutors.CAPABILITY_PIN_EXECUTOR)
    private Executor inline;

    @Autowired
    private McpSessionManager sessions;
    @Autowired
    private McpClientService mcp;
    @Autowired
    private IntentCapabilityResultCheckRepository checks;
    @Autowired
    private DeclarationsView view;

    private LoopbackToolServer server;

    @BeforeEach
    void start() throws Exception {
        doAnswer(inv -> {
            ((Runnable) inv.getArgument(0)).run();
            return null;
        }).when(inline).execute(any());
        server = LoopbackToolServer.start();
    }

    @AfterEach
    void stop() {
        try {
            sessions.disconnect(SERVER);
        } catch (RuntimeException ignored) {
            // the test may have failed before connecting
        }
        server.close();
        TenantContext.clear();
    }

    @Test
    @DisplayName("three direct calls of the check tools count 1 matching, 1 not matching and 1 missing")
    @SuppressWarnings("unchecked")
    void threeCallsOneOfEach() throws Exception {
        McpServerConfig config = new McpServerConfig();
        config.setUrl(server.url());
        sessions.connect(SERVER, config, TENANT);

        McpSchema.CallToolResult conforming = call(LoopbackToolServer.CONFORMING);
        McpSchema.CallToolResult wrong = call(LoopbackToolServer.WRONG);
        McpSchema.CallToolResult missing = call(LoopbackToolServer.MISSING);
        assertThat(conforming.structuredContent()).isEqualTo(Map.of("echo", "hello"));
        assertThat(wrong.structuredContent()).isEqualTo(Map.of("echo", 5));
        assertThat(missing.structuredContent()).isNull();

        List<IntentCapabilityResultCheckEntity> rows = counted(3);
        Map<String, IntentCapabilityResultCheckEntity> byKey = new HashMap<>();
        rows.forEach(r -> byKey.put(r.getUpstreamKeyS256(), r));
        IntentCapabilityResultCheckEntity c = byKey.get(pinOf(LoopbackToolServer.CONFORMING).upstreamKeyS256());
        IntentCapabilityResultCheckEntity w = byKey.get(pinOf(LoopbackToolServer.WRONG).upstreamKeyS256());
        IntentCapabilityResultCheckEntity m = byKey.get(pinOf(LoopbackToolServer.MISSING).upstreamKeyS256());
        assertThat(List.of(c.getConforming(), c.getNonconforming(), c.getMissingStructured(), c.getLastReason()))
                .containsExactly(1L, 0L, 0L, "CONFORMING");
        assertThat(List.of(w.getConforming(), w.getNonconforming(), w.getMissingStructured(), w.getLastReason()))
                .containsExactly(0L, 1L, 0L, "NOT_CONFORMING");
        assertThat(List.of(m.getConforming(), m.getNonconforming(), m.getMissingStructured(), m.getLastReason()))
                .containsExactly(0L, 0L, 1L, "NO_STRUCTURED_RESULT");
        assertThat(rows).allSatisfy(r -> {
            assertThat(r.getResults()).isEqualTo(1);
            assertThat(r.getUnchecked() + r.getToolErrors()).isZero();
            assertThat(r.getWsTenantName()).isEqualTo(TENANT);
            assertThat(r.getProtocol()).isEqualTo("MCP");
            assertThat(r.getOwnerName()).isEqualTo(SERVER);
        });
        assertThat(c.getPin()).isEqualTo(pinOf(LoopbackToolServer.CONFORMING).pin());
        assertThat(c.getLastConformingAt()).isNotNull();
        assertThat(c.getLastProblemAt()).isNull();
        assertThat(w.getLastProblemAt()).isNotNull();

        // a second matching answer adds to the same version's row
        call(LoopbackToolServer.CONFORMING);
        long deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        long results = 0;
        while (System.nanoTime() < deadline) {
            results = checks.findById(c.getId()).orElseThrow().getResults();
            if (results >= 2) {
                break;
            }
            Thread.sleep(50);
        }
        IntentCapabilityResultCheckEntity again = checks.findById(c.getId()).orElseThrow();
        assertThat(List.of(again.getResults(), again.getConforming())).containsExactly(2L, 2L);
        assertThat(checks.findByWsTenantNameAndProtocolAndOwnerName(TENANT, "MCP", SERVER)).hasSize(3);

        // the kept tool records carry the counts for the version each tool declares now
        Map<String, Object> owner = view.owner(TENANT, "MCP", SERVER);
        List<Map<String, Object>> items = (List<Map<String, Object>>) owner.get("items");
        Map<String, Map<String, Object>> shown = new HashMap<>();
        items.forEach(i -> shown.put((String) i.get("key"), (Map<String, Object>) i.get("resultChecks")));
        assertThat(shown.get(LoopbackToolServer.CONFORMING)).containsEntry("conforming", 2L)
                .containsEntry("results", 2L).containsEntry("lastReason", "CONFORMING");
        assertThat(shown.get(LoopbackToolServer.WRONG)).containsEntry("nonconforming", 1L)
                .containsEntry("results", 1L);
        assertThat(shown.get(LoopbackToolServer.MISSING)).containsEntry("missingStructured", 1L)
                .containsEntry("results", 1L);
    }

    private McpSchema.CallToolResult call(String tool) {
        return mcp.callToolResult("loopback-" + tool, SERVER, tool, JSON.createObjectNode().put("text", "hello"),
                LocalDateTime.now(), 1);
    }

    /** The tool's record as the listing kept it. */
    private static DeclaredCapability pinOf(String tool) {
        McpSchema.Tool listed = new McpSchema.Tool(tool, null, "A result check.",
                new McpSchema.JsonSchema("object", Map.of("text", Map.of("type", "string")), List.of("text"), null,
                        null, null),
                JSON.convertValue(LoopbackToolServer.outputShape(), Map.class), null, null);
        return McpDefinitions.tool("unused", listed);
    }

    /** Waits up to 10 seconds for the worker to count this many answers. */
    private List<IntentCapabilityResultCheckEntity> counted(long answers) throws InterruptedException {
        long deadline = System.nanoTime() + Duration.ofSeconds(10).toNanos();
        List<IntentCapabilityResultCheckEntity> rows = List.of();
        while (System.nanoTime() < deadline) {
            rows = checks.findByWsTenantNameAndProtocolAndOwnerName(TENANT, "MCP", SERVER);
            if (rows.stream().mapToLong(IntentCapabilityResultCheckEntity::getResults).sum() >= answers) {
                break;
            }
            Thread.sleep(50);
        }
        assertThat(rows.stream().mapToLong(IntentCapabilityResultCheckEntity::getResults).sum()).isEqualTo(answers);
        return rows;
    }
}
