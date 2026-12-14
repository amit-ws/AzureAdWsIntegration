package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpServer;
import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.common.context.TenantContext;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.capability.A2aAgentIngestionService;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.source.DiscoveredAgent;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.source.SelfDescribeAgentSource;
import com.ws.wsAgenticSecurityGateway.protocol.a2a.web.A2aAdminController;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.data.domain.PageRequest;
import org.springframework.test.context.TestPropertySource;

import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executor;
import java.util.function.Function;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;

/**
 * An imported agent across a restart (engine M2, plan step 28, design O2 and V22). An import is fingerprinted as
 * posted; the startup read then records what the agent serves, and every difference is a change with its member names,
 * the first-seen time kept; importing the posted card again changes them back. A startup read that fails changes no
 * item and writes only its listing record, with the reason.
 */
@ThrowawayDatabaseTest
@TestPropertySource(properties = {"ws.gateway.intent.setup.enabled=true", "ws.gateway.intent.background-jobs=true"})
class ImportThenRestartPinsDbTest {

    private static final String TENANT = "a2a-import-" + UUID.randomUUID().toString().substring(0, 8);
    private static final String AGENT = "ticket-desk-" + UUID.randomUUID().toString().substring(0, 8);
    private static final ObjectMapper JSON = new ObjectMapper();

    @MockBean(name = SetupExecutors.CAPABILITY_PIN_EXECUTOR)
    private Executor inline;

    @Autowired
    private A2aAdminController admin;
    @Autowired
    private A2aAgentIngestionService ingestion;
    @Autowired
    private SelfDescribeAgentSource agents;
    @Autowired
    private IntentCapabilitySnapshotRepository snapshots;
    @Autowired
    private IntentCapabilityEventRepository events;
    @Autowired
    private IntentCapabilitySyncRepository syncs;
    @Autowired
    private DeclarationsView view;

    private HttpServer server;
    private String served;

    @BeforeEach
    void start() throws Exception {
        doAnswer(inv -> {
            ((Runnable) inv.getArgument(0)).run();
            return null;
        }).when(inline).execute(any());
        server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> {
            byte[] body = served.getBytes(StandardCharsets.UTF_8);
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(body);
            }
        });
        server.start();
        served = card(true);
        TenantContext.set(TENANT);
    }

    @AfterEach
    void stop() {
        server.stop(0);
        TenantContext.clear();
    }

    @Test
    void theImportIsKeptAsPostedTheRestartAsServedAndAFailedReadChangesNothing() throws Exception {
        Map<String, Object> imported = admin.importCards(card(false)).getBody();
        assertThat(imported).containsEntry("registered", 1);
        Map<String, IntentCapabilitySnapshotEntity> first = rows();
        assertThat(first.keySet()).containsExactlyInAnyOrder("CARD/card", "SKILL/lookup", "SKILL/summarise");
        assertThat(first.values()).allMatch(r -> "ACTIVE".equals(r.getStatus()) && r.getChangeCount() == 0);
        assertThat(lastSync().getTrigger()).isEqualTo("ADMIN_IMPORT");

        DiscoveredAgent found = agents.discover().stream()
                .filter(a -> TENANT.equals(a.tenant()) && AGENT.equals(a.name())).findFirst().orElseThrow();
        assertThat(found.agentId()).isNotBlank();
        TenantContext.clear();
        ingestion.activate(found.tenant(), found.agentId(), found.name(), found.baseUrl());

        Map<String, IntentCapabilitySnapshotEntity> restarted = rows();
        assertThat(restarted.values()).allMatch(r -> "ACTIVE".equals(r.getStatus()) && r.getChangeCount() == 1);
        for (String key : first.keySet()) {
            assertThat(restarted.get(key).getFirstSeenAt()).isEqualTo(first.get(key).getFirstSeenAt());
            assertThat(restarted.get(key).getPin()).isNotEqualTo(first.get(key).getPin());
        }
        assertThat(latest(restarted.get("CARD/card"))).satisfies(e -> {
            assertThat(e.getEventType()).isEqualTo("CHANGED");
            assertThat(e.getChangedMembers().split(",")).containsExactlyInAnyOrder("defaultInputModes",
                    "defaultOutputModes");
        });
        for (String skill : List.of("SKILL/lookup", "SKILL/summarise")) {
            assertThat(latest(restarted.get(skill))).satisfies(e -> {
                assertThat(e.getEventType()).isEqualTo("CHANGED");
                assertThat(e.getChangedMembers().split(",")).containsExactlyInAnyOrder("inputModes", "outputModes");
            });
        }
        IntentCapabilitySyncEntity startup = lastSync();
        assertThat(startup.getTrigger()).isEqualTo("STARTUP");
        assertThat(startup.isApplied()).isTrue();
        assertThat(startup.getDeclaredVersion()).isEqualTo("0.3.0");
        assertThat(startup.getSignatureStatus()).isEqualTo("UNSIGNED");
        Map<String, Object> seen = view.owner(TENANT, "A2A", AGENT);
        @SuppressWarnings("unchecked")
        Map<String, Object> listed = (Map<String, Object>) seen.get("lastListing");
        assertThat(listed).containsEntry("trigger", "STARTUP").containsEntry("declaredVersion", "0.3.0")
                .containsEntry("signatureStatus", "UNSIGNED");
        assertThat(String.valueOf(((Map<?, ?>) seen.get("self")).get("declared")))
                .contains("\"version\":\"1.0.0\"").contains("\"signatureStatus\":\"UNSIGNED\"");
        assertThat((List<?>) seen.get("items")).hasSize(2);

        TenantContext.set(TENANT);
        admin.importCards(card(false));
        Map<String, IntentCapabilitySnapshotEntity> back = rows();
        for (String key : first.keySet()) {
            assertThat(back.get(key).getPin()).isEqualTo(first.get(key).getPin());
            assertThat(back.get(key).getChangeCount()).isEqualTo(2);
            assertThat(latest(back.get(key)).getEventType()).isEqualTo("CHANGED");
        }

        long eventsBefore = eventCount(back);
        int syncsBefore = allSyncs().size();
        server.stop(0);
        TenantContext.clear();
        ingestion.activate(found.tenant(), found.agentId(), found.name(), found.baseUrl());

        Map<String, IntentCapabilitySnapshotEntity> after = rows();
        for (String key : back.keySet()) {
            assertThat(after.get(key).getStatus()).isEqualTo("ACTIVE");
            assertThat(after.get(key).getPin()).isEqualTo(back.get(key).getPin());
            assertThat(after.get(key).getLastSeenAt()).isEqualTo(back.get(key).getLastSeenAt());
        }
        assertThat(eventCount(after)).isEqualTo(eventsBefore);
        assertThat(allSyncs()).hasSize(syncsBefore + 1);
        IntentCapabilitySyncEntity failed = lastSync();
        assertThat(failed.getTrigger()).isEqualTo("STARTUP");
        assertThat(failed.isApplied()).isTrue();
        assertThat(failed.getOutcomes()).isEqualTo("CARD=FETCH_FAILED;SKILL=FETCH_FAILED");
        assertThat(failed.getNotes()).contains("The agent's card address couldn't be reached.")
                .contains("The listing didn't finish, so nothing was marked as gone.");
        assertThat(failed.getGoneCount()).isZero();
        Map<?, ?> shown = (Map<?, ?>) view.owner(TENANT, "A2A", AGENT).get("lastListing");
        assertThat(shown.get("outcomes").toString()).contains("FETCH_FAILED");
        assertThat(String.valueOf(shown.get("notes"))).contains("The agent's card address couldn't be reached.");
    }

    private String card(boolean withModes) throws Exception {
        ObjectNode c = JSON.createObjectNode();
        c.put("name", AGENT);
        c.put("description", "Answers questions about tickets.");
        c.put("url", "http://127.0.0.1:" + server.getAddress().getPort() + "/");
        c.put("version", "1.0.0");
        c.put("protocolVersion", "0.3.0");
        c.put("preferredTransport", "JSONRPC");
        c.putObject("capabilities").put("streaming", false);
        if (withModes) {
            c.putArray("defaultInputModes").add("text/plain");
            c.putArray("defaultOutputModes").add("text/plain");
        }
        ObjectNode lookup = c.putArray("skills").addObject();
        lookup.put("id", "lookup").put("name", "Look up").put("description", "Finds a ticket.");
        lookup.putArray("tags").add("tickets");
        ObjectNode summarise = c.withArray("skills").addObject();
        summarise.put("id", "summarise").put("name", "Summarise").put("description", "Summarises a ticket.");
        summarise.putArray("tags").add("tickets");
        return JSON.writeValueAsString(c);
    }

    private Map<String, IntentCapabilitySnapshotEntity> rows() {
        return snapshots.findByWsTenantNameAndProtocolAndOwnerName(TENANT, "A2A", AGENT).stream()
                .collect(Collectors.toMap(r -> r.getKind() + "/" + r.getUpstreamKey(), Function.identity()));
    }

    private IntentCapabilityEventEntity latest(IntentCapabilitySnapshotEntity row) {
        return events.findBySnapshotIdAndWsTenantNameOrderByOccurredAtDesc(row.getId(), TENANT, PageRequest.of(0, 50)).get(0);
    }

    private long eventCount(Map<String, IntentCapabilitySnapshotEntity> rows) {
        return rows.values().stream()
                .mapToLong(r -> events.findBySnapshotIdAndWsTenantNameOrderByOccurredAtDesc(r.getId(), TENANT,
                        PageRequest.of(0, 50)).size())
                .sum();
    }

    private List<IntentCapabilitySyncEntity> allSyncs() {
        return syncs.findByWsTenantNameAndProtocolAndOwnerNameOrderByAppliedAtDesc(TENANT, "A2A", AGENT,
                PageRequest.of(0, 50));
    }

    private IntentCapabilitySyncEntity lastSync() {
        return allSyncs().stream().max(Comparator.comparing(IntentCapabilitySyncEntity::getAppliedAt)
                .thenComparing(IntentCapabilitySyncEntity::getListingSeq)).orElseThrow();
    }
}
