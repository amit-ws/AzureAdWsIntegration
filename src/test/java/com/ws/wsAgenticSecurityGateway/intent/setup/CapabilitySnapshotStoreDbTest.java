package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilityOwnerRemovedEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilitySyncEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.ListingOutcome;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.DeclaredCapability;
import com.ws.wsAgenticSecurityGateway.common.crypto.KnownSecrets;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.data.domain.PageRequest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * On a real PostgreSQL started from an empty database, with the setup on (engine M2, Stage 3): the gateway starts
 * with the records' unique keys in place, a listing kept twice changes nothing but its last-seen time, every version
 * of a declaration is kept once, a declaration holding a configured key is kept without it, and the admin's read
 * shows only the admin's own tenant.
 */
@ThrowawayDatabaseTest
@TestPropertySource(properties = {"ws.gateway.intent.setup.enabled=true", "ws.gateway.intent.background-jobs=true"})
class CapabilitySnapshotStoreDbTest {

    private static final String TENANT = "setup-db-" + UUID.randomUUID().toString().substring(0, 8);
    private static final String KEY_VALUE = "SetupDbTestKey0123456789";

    @Autowired
    private CapabilitySnapshotStore store;
    @Autowired
    private DeclarationsView view;
    @Autowired
    private IntentCapabilitySnapshotRepository snapshots;
    @Autowired
    private IntentCapabilityDefinitionRepository definitions;
    @Autowired
    private IntentCapabilityEventRepository events;
    @Autowired
    private IntentCapabilitySyncRepository syncs;
    @Autowired
    private SetupGate gate;
    @Autowired
    private PlatformTransactionManager transactions;

    @AfterEach
    void forgetKeys() {
        KnownSecrets.forgetAllForTests();
    }

    @Test
    void theGatewayStartsWithTheKeysInPlace() {
        assertThat(gate.isOpen()).isTrue();
        assertThat(snapshots.countSetupKeys()).isEqualTo(CapabilitySnapshotStore.SETUP_KEYS).isEqualTo(3);
    }

    @Test
    void aListingKeptTwiceChangesNothingButLastSeen() {
        String owner = "replay";
        keep(listing(owner, 1, SnapshotDiffTest.server("1.0"), SnapshotDiffTest.tool("a", "Reads a")));
        List<IntentCapabilitySnapshotEntity> first = rows(owner);
        long eventsBefore = eventCount(first);

        keep(listing(owner, 2, SnapshotDiffTest.server("1.0"), SnapshotDiffTest.tool("a", "Reads a")));
        List<IntentCapabilitySnapshotEntity> second = rows(owner);

        assertThat(second).hasSize(2);
        assertThat(eventCount(second)).isEqualTo(eventsBefore).isEqualTo(2);
        for (IntentCapabilitySnapshotEntity row : second) {
            IntentCapabilitySnapshotEntity was = first.stream().filter(r -> r.getId().equals(row.getId()))
                    .findFirst().orElseThrow();
            assertThat(row.getFirstSeenAt()).isEqualTo(was.getFirstSeenAt());
            assertThat(row.getLastSeenAt()).isAfterOrEqualTo(was.getLastSeenAt());
            assertThat(row.getPin()).isEqualTo(was.getPin());
            assertThat(definitions.countBySnapshotId(row.getId())).isEqualTo(1);
        }
        List<IntentCapabilitySyncEntity> kept = syncs.findByWsTenantNameAndProtocolAndOwnerNameOrderByAppliedAtDesc(
                TENANT, "MCP", owner, PageRequest.of(0, 10));
        assertThat(kept).hasSize(2).allSatisfy(s -> assertThat(s.isApplied()).isTrue());
        assertThat(kept.get(0).getUnchangedCount()).isEqualTo(2);
    }

    @Test
    void everyVersionIsKeptOnceWithItsChange() {
        String owner = "versions";
        keep(listing(owner, 1, SnapshotDiffTest.tool("a", "Reads a")));
        keep(listing(owner, 2, SnapshotDiffTest.tool("a", "Reads a, then sends it")));
        keep(listing(owner, 3, SnapshotDiffTest.tool("a", "Reads a")));

        IntentCapabilitySnapshotEntity row = rows(owner).get(0);
        assertThat(definitions.countBySnapshotId(row.getId())).as("two versions, the first kept once").isEqualTo(2);
        assertThat(row.getChangeCount()).isEqualTo(2);
        List<IntentCapabilityEventEntity> history = events.findBySnapshotIdAndWsTenantNameOrderByOccurredAtDesc(
                row.getId(), TENANT, PageRequest.of(0, 10));
        assertThat(history).extracting(IntentCapabilityEventEntity::getEventType)
                .containsExactlyInAnyOrder("NEW", "CHANGED", "CHANGED");
        assertThat(history).filteredOn(e -> e.getEventType().equals("CHANGED"))
                .extracting(IntentCapabilityEventEntity::getChangedMembers).containsOnly("description");
    }

    @Test
    void aConfiguredKeyInADeclarationIsKeptWithoutIt() {
        KnownSecrets.learn("https://tools.example/mcp?apikey=" + KEY_VALUE, Map.of(), Map.of());
        String owner = "keyed";
        DeclaredCapability tool = SnapshotDiffTest.tool("a", "Calls with key " + KEY_VALUE);
        keep(listing(owner, 1, tool));

        IntentCapabilitySnapshotEntity row = rows(owner).get(0);
        assertThat(row.getPin()).as("the pin covers the declaration as read").isEqualTo(tool.pin());
        IntentCapabilityDefinitionEntity d =
                definitions.findBySnapshotIdAndDeclaredS256(row.getId(), row.getDeclaredS256()).orElseThrow();
        assertThat(d.getDefinitionText()).contains(KnownSecrets.MARKER).doesNotContain(KEY_VALUE);
        IntentCapabilitySyncEntity sync = syncs.findByWsTenantNameAndProtocolAndOwnerNameOrderByAppliedAtDesc(
                TENANT, "MCP", owner, PageRequest.of(0, 1)).get(0);
        assertThat(sync.getNotes()).contains(CapabilitySnapshotStore.CREDENTIAL_REMOVED);
    }

    @Test
    void anAdminReadsItsOwnTenantOnly() {
        String owner = "readable";
        keep(listing(owner, 1, SnapshotDiffTest.server("2.0"), SnapshotDiffTest.tool("a", "Reads a")));

        Map<String, Object> mine = view.owner(TENANT, "MCP", owner);
        assertThat(mine.get("keeping")).isEqualTo(true);
        assertThat(((Map<?, ?>) mine.get("self")).get("kind")).isEqualTo("SERVER");
        assertThat(String.valueOf(((Map<?, ?>) mine.get("self")).get("declared"))).contains("2.0");
        List<?> items = (List<?>) mine.get("items");
        assertThat(items).hasSize(1);
        Map<?, ?> a = (Map<?, ?>) items.get(0);
        assertThat(a.get("key")).isEqualTo("a");
        assertThat(a.get("definition").toString()).contains("Reads a");
        Map<?, ?> listing = (Map<?, ?>) mine.get("lastListing");
        assertThat(listing.get("trigger")).isEqualTo("CONNECT");
        assertThat(listing.get("outcomes").toString()).contains("COMPLETED");

        UUID id = (UUID) a.get("id");
        Map<String, Object> history = view.history(TENANT, id).orElseThrow();
        assertThat((List<?>) history.get("events")).singleElement()
                .satisfies(e -> assertThat(((Map<?, ?>) e).get("trigger")).isEqualTo("CONNECT"));

        assertThat((List<?>) view.owner("someone-else", "MCP", owner).get("items")).isEmpty();
        assertThat(view.history("someone-else", id)).isEmpty();
        Map<?, ?> listed = ((List<?>) view.owners(TENANT).get("owners")).stream().map(o -> (Map<?, ?>) o)
                .filter(o -> owner.equals(o.get("owner"))).findFirst().orElseThrow();
        assertThat(listed.get("active")).as("the server's own row isn't an item, as in the owner's view").isEqualTo(1L);
        assertThat(((Map<?, ?>) mine.get("counts")).get("active")).isEqualTo(1L);
        assertThat(view.owners("someone-else").get("owners").toString()).doesNotContain(owner);
    }

    @Test
    void aRemovalMarksEveryRowAndKeepsItsOwnRecord() {
        String owner = "removable";
        keep(listing(owner, 1, SnapshotDiffTest.server("1.0"), SnapshotDiffTest.tool("a", "Reads a")));

        new TransactionTemplate(transactions, requiresNew()).executeWithoutResult(s -> store.remove(
                new CapabilityOwnerRemovedEvent(TENANT, "MCP", owner, 2, Instant.now()), Instant.now()));

        assertThat(rows(owner)).extracting(IntentCapabilitySnapshotEntity::getStatus).containsOnly("REMOVED");
        IntentCapabilitySyncEntity sync = syncs.findByWsTenantNameAndProtocolAndOwnerNameOrderByAppliedAtDesc(
                TENANT, "MCP", owner, PageRequest.of(0, 1)).get(0);
        assertThat(sync.getTrigger()).isEqualTo("ADMIN_REMOVE");
        assertThat(sync.getRemovedCount()).isEqualTo(2);
        assertThat(events.findBySyncId(sync.getId())).hasSize(2)
                .extracting(IntentCapabilityEventEntity::getEventType).containsOnly("REMOVED");
    }

    @Test
    void aServerFoundGoneByTheNightlyCheckIsRemovedTheSameWayAndSaysWhoFoundIt() {
        String owner = "gone-overnight";
        keep(listing(owner, 1, SnapshotDiffTest.server("1.0"), SnapshotDiffTest.tool("a", "Reads a")));

        new TransactionTemplate(transactions, requiresNew()).executeWithoutResult(s -> store.remove(
                new CapabilityOwnerRemovedEvent(TENANT, "MCP", owner, 2, Instant.now(),
                        CapabilitySyncEvent.Trigger.NIGHTLY_REMOVE), Instant.now()));

        assertThat(rows(owner)).extracting(IntentCapabilitySnapshotEntity::getStatus).containsOnly("REMOVED");
        IntentCapabilitySyncEntity sync = syncs.findByWsTenantNameAndProtocolAndOwnerNameOrderByAppliedAtDesc(
                TENANT, "MCP", owner, PageRequest.of(0, 1)).get(0);
        assertThat(sync.getTrigger()).isEqualTo("NIGHTLY_REMOVE");
        assertThat(sync.getRemovedCount()).isEqualTo(2);
        assertThat(syncs.findFirstByWsTenantNameAndProtocolAndOwnerNameAndAppliedTrueAndTriggerNotInOrderByAppliedAtDesc(
                TENANT, "MCP", owner, CapabilitySnapshotStore.REMOVALS))
                .as("the last listing is the one before the removal")
                .hasValueSatisfying(l -> assertThat(l.getTrigger()).isEqualTo("CONNECT"));
    }

    // ── helpers ─────────────────────────────────────────

    private void keep(CapabilitySyncEvent event) {
        new TransactionTemplate(transactions, requiresNew()).executeWithoutResult(s ->
                store.apply(event, Instant.now()));
    }

    private static org.springframework.transaction.support.DefaultTransactionDefinition requiresNew() {
        return new org.springframework.transaction.support.DefaultTransactionDefinition(
                TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    private List<IntentCapabilitySnapshotEntity> rows(String owner) {
        return snapshots.findByWsTenantNameAndProtocolAndOwnerName(TENANT, "MCP", owner).stream()
                .sorted(java.util.Comparator.comparing(IntentCapabilitySnapshotEntity::getKind).reversed())
                .toList();
    }

    private long eventCount(List<IntentCapabilitySnapshotEntity> rows) {
        return rows.stream().mapToLong(r -> events.findBySnapshotIdAndWsTenantNameOrderByOccurredAtDesc(
                r.getId(), TENANT, PageRequest.of(0, 100)).size()).sum();
    }

    private static CapabilitySyncEvent listing(String owner, long sequence, DeclaredCapability... items) {
        return new CapabilitySyncEvent(TENANT, "MCP", owner, null, CapabilitySyncEvent.Trigger.CONNECT, sequence,
                Instant.now(), Map.of("TOOL", ListingOutcome.completed(1)), List.of(items), List.of(), List.of(),
                "e1", "https://tools.example", "2025-06-18", null, null);
    }
}
