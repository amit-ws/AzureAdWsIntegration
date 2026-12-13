package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilitySyncEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.ListingOutcome;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.entity.GatewayServerConfigEntity;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.repository.GatewayServerConfigRepository;
import com.ws.wsAgenticSecurityGateway.protocol.mcp.outbound.service.ServerConfigService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.data.domain.PageRequest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.DefaultTransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executor;
import java.util.concurrent.RejectedExecutionException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;

/**
 * An admin deletes a tool server while the writer's queue is full (engine M2, design E2): the removal is still kept,
 * written on the admin's thread after the delete commits, in a transaction of its own. Every row of the server is
 * marked removed, with one event each and one removal record.
 */
@ThrowawayDatabaseTest
@TestPropertySource(properties = {"ws.gateway.intent.setup.enabled=true", "ws.gateway.intent.background-jobs=true"})
class RemovalWhenQueueFullDbTest {

    private static final String TENANT = "setup-full-" + UUID.randomUUID().toString().substring(0, 8);
    private static final String SERVER = "full-queue-server";

    @MockBean(name = SetupExecutors.CAPABILITY_PIN_EXECUTOR)
    private Executor refusing;

    @Autowired
    private CapabilitySnapshotStore store;
    @Autowired
    private ServerConfigService configs;
    @Autowired
    private GatewayServerConfigRepository configRepository;
    @Autowired
    private IntentCapabilitySnapshotRepository snapshots;
    @Autowired
    private IntentCapabilityEventRepository events;
    @Autowired
    private IntentCapabilitySyncRepository syncs;
    @Autowired
    private PlatformTransactionManager transactions;

    @BeforeEach
    void fullQueue() {
        doThrow(new RejectedExecutionException("full")).when(refusing).execute(any());
    }

    @AfterEach
    void clear() {
        TenantContext.clear();
    }

    @Test
    void aDeleteWithTheQueueFullStillMarksEveryRowRemoved() {
        TransactionTemplate tx = new TransactionTemplate(transactions,
                new DefaultTransactionDefinition(TransactionDefinition.PROPAGATION_REQUIRES_NEW));
        tx.executeWithoutResult(s -> store.apply(new CapabilitySyncEvent(TENANT, "MCP", SERVER, null,
                CapabilitySyncEvent.Trigger.CONNECT, 1, Instant.now(), Map.of("TOOL", ListingOutcome.completed(2)),
                List.of(SnapshotDiffTest.server("1.0"), SnapshotDiffTest.tool("a", "Reads a"),
                        SnapshotDiffTest.tool("b", "Reads b")), List.of(), List.of(), "e1", "https://tools.example",
                "2025-06-18", null, null), Instant.now()));
        configRepository.save(GatewayServerConfigEntity.builder().wsTenantName(TENANT).serverName(SERVER)
                .type("http").url("https://tools.example/mcp").enabled(true).autoConnect(false).timeoutSeconds(30)
                .build());

        TenantContext.set(TENANT);
        configs.deleteServerConfig(SERVER);

        List<IntentCapabilitySnapshotEntity> rows =
                snapshots.findByWsTenantNameAndProtocolAndOwnerName(TENANT, "MCP", SERVER);
        assertThat(rows).hasSize(3).extracting(IntentCapabilitySnapshotEntity::getStatus).containsOnly("REMOVED");
        IntentCapabilitySyncEntity removal = syncs.findByWsTenantNameAndProtocolAndOwnerNameOrderByAppliedAtDesc(
                TENANT, "MCP", SERVER, PageRequest.of(0, 1)).get(0);
        assertThat(removal.getTrigger()).isEqualTo("ADMIN_REMOVE");
        assertThat(removal.isApplied()).isTrue();
        assertThat(events.findBySyncId(removal.getId())).hasSize(3)
                .extracting(IntentCapabilityEventEntity::getEventType).containsOnly("REMOVED");
    }
}
