package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.ws.ThrowawayDatabaseTest;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.CapabilitySyncEvent;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.event.ListingOutcome;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.DeclaredCapability;
import com.ws.wsAgenticSecurityGateway.capabilityRegistry.pin.PinFormat;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.context.TestPropertySource;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.DefaultTransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * On a real PostgreSQL, with the setup on (engine plan, build order step 27): the Changes list is newest first, a
 * page at a time with no change missed or shown twice, filters by type and by server, counts by type, and shows only
 * the admin's own tenant; a change opens its old and new declarations side by side, also a change written before
 * step 27; and a labelled tool that declares something other than what the gateway first kept from it is flagged,
 * until it declares that again.
 */
@ThrowawayDatabaseTest
@TestPropertySource(properties = {"ws.gateway.intent.setup.enabled=true", "ws.gateway.intent.background-jobs=true"})
class DeclaredChangesDbTest {

    private static final String TENANT = "changes-db-" + UUID.randomUUID().toString().substring(0, 8);
    private static final ObjectMapper NODES = new ObjectMapper();

    @Autowired
    private CapabilitySnapshotStore store;
    @Autowired
    private DeclaredChangesView view;
    @Autowired
    private DeclarationsView declarations;
    @Autowired
    private DeclaredBaseline baseline;
    @Autowired
    private IntentCapabilitySnapshotRepository snapshots;
    @Autowired
    private IntentCapabilityEventRepository events;
    @Autowired
    private PlatformTransactionManager transactions;
    @Autowired
    private LabelStore labels;

    @Test
    void theListIsNewestFirstAPageAtATimeWithNothingMissedOrRepeated() {
        String owner = "paged";
        keep(listing(owner, 1, SnapshotDiffTest.server("1.0"), SnapshotDiffTest.tool("a", "Reads a"),
                SnapshotDiffTest.tool("b", "Reads b"), SnapshotDiffTest.tool("c", "Reads c")));
        keep(listing(owner, 2, SnapshotDiffTest.server("1.0"), SnapshotDiffTest.tool("a", "Reads a, then sends it"),
                SnapshotDiffTest.tool("b", "Reads b"), SnapshotDiffTest.tool("c", "Reads c")));
        keep(listing(owner, 3, SnapshotDiffTest.server("1.0"), SnapshotDiffTest.tool("a", "Reads a, then sends it"),
                SnapshotDiffTest.tool("b", "Reads b")));

        List<String> types = new ArrayList<>();
        Set<Object> seen = new HashSet<>();
        DeclaredChangesView.Position after = null;
        int pages = 0;
        do {
            Map<String, Object> page = view.changes(TENANT, null, "MCP", owner, after, 2);
            pages++;
            for (Map<String, Object> c : changes(page)) {
                assertThat(seen.add(c.get("id"))).as("shown once").isTrue();
                types.add((String) c.get("type"));
            }
            Object next = page.get("next");
            after = next == null ? null : view.positionAfter(TENANT, (UUID) next).orElseThrow();
        } while (after != null && pages < 10);

        assertThat(pages).isEqualTo(3);
        assertThat(types).containsExactly("GONE", "CHANGED", "NEW", "NEW", "NEW", "NEW");
        Map<String, Object> first = view.changes(TENANT, null, "MCP", owner, null, 50);
        assertThat(first.get("total")).isEqualTo(6L);
        assertThat(map(first.get("counts"))).containsEntry("NEW", 4L).containsEntry("CHANGED", 1L)
                .containsEntry("GONE", 1L).containsEntry("REMOVED", 0L).containsEntry("MOVED", 0L);
        Map<String, Object> gone = changes(first).get(0);
        assertThat(gone).containsEntry("kind", "TOOL").containsEntry("key", "c").containsEntry("itemStatus", "GONE")
                .containsEntry("trigger", "CONNECT").containsEntry("comparable", false).containsEntry("label", null);
        assertThat(changes(first).get(1)).containsEntry("comparable", true)
                .containsEntry("members", List.of("description"));
    }

    @Test
    void theListFiltersByTypeAndByServer() {
        keep(listing("one", 1, SnapshotDiffTest.tool("a", "Reads a")));
        keep(listing("one", 2, SnapshotDiffTest.tool("a", "Reads a, then sends it")));
        keep(listing("two", 1, SnapshotDiffTest.tool("a", "Reads a")));

        List<Map<String, Object>> changed = changes(view.changes(TENANT, "CHANGED", null, null, null, 50));
        assertThat(changed).isNotEmpty().allSatisfy(c -> assertThat(c.get("type")).isEqualTo("CHANGED"));
        assertThat(changed).extracting(c -> c.get("owner")).contains("one").doesNotContain("two");
        Map<String, Object> two = view.changes(TENANT, null, "MCP", "two", null, 50);
        assertThat(changes(two)).hasSize(1).allSatisfy(c -> assertThat(c.get("owner")).isEqualTo("two"));
        assertThat(map(two.get("counts"))).containsEntry("NEW", 1L).containsEntry("CHANGED", 0L);
        assertThat(changes(view.changes(TENANT, null, "A2A", "two", null, 50))).isEmpty();
    }

    @Test
    void aChangeOpensItsOldAndNewDeclarationsSideBySide() {
        String owner = "compared";
        keep(listing(owner, 1, SnapshotDiffTest.server("1.0"), SnapshotDiffTest.tool("a", "Reads a")));
        keep(listing(owner, 2, SnapshotDiffTest.server("1.1"), SnapshotDiffTest.tool("a", "Reads a, then sends it")));

        List<Map<String, Object>> list = changes(view.changes(TENANT, null, "MCP", owner, null, 50));
        UUID changedId = idOf(list, "CHANGED");
        Map<String, Object> tool = view.compareChange(TENANT, changedId).orElseThrow();
        assertThat(tool.get("basis")).isEqualTo("change");
        assertThat(((JsonNode) side(tool, "before").get("value")).get("description").asText()).isEqualTo("Reads a");
        assertThat(((JsonNode) side(tool, "after").get("value")).get("description").asText())
                .isEqualTo("Reads a, then sends it");
        List<Map<String, Object>> members = rows(tool.get("members"));
        assertThat(members.get(0)).containsEntry("name", "description").containsEntry("changed", true);
        assertThat(members).filteredOn(m -> "name".equals(m.get("name")))
                .singleElement().satisfies(m -> assertThat(m.get("changed")).isEqualTo(false));
        assertThat(((Map<?, ?>) tool.get("change")).get("members")).isEqualTo(List.of("description"));

        // The server kept its fingerprint and declared a new version: both versions are told apart.
        Map<String, Object> server = view.compareChange(TENANT, idOf(list, "REDECLARED")).orElseThrow();
        assertThat(((JsonNode) side(server, "before").get("value")).get("version").asText()).isEqualTo("1.0");
        assertThat(((JsonNode) side(server, "after").get("value")).get("version").asText()).isEqualTo("1.1");
        assertThat(rows(server.get("members")).get(0)).containsEntry("name", "version").containsEntry("changed", true);

        // A change written before step 27 names no versions; it is compared by its fingerprints.
        IntentCapabilityEventEntity e = events.findById(changedId).orElseThrow();
        e.setFromDeclaredS256(null);
        e.setToDeclaredS256(null);
        events.save(e);
        Map<String, Object> old = view.compareChange(TENANT, changedId).orElseThrow();
        assertThat(((JsonNode) side(old, "before").get("value")).get("description").asText()).isEqualTo("Reads a");
        assertThat(((JsonNode) side(old, "after").get("value")).get("description").asText())
                .isEqualTo("Reads a, then sends it");

        // A new item has nothing before it.
        Map<String, Object> created = view.compareChange(TENANT, idOf(list, "NEW")).orElseThrow();
        assertThat(side(created, "before")).containsEntry("exists", false).containsEntry("value", null);
    }

    @Test
    void aLabelledToolThatChangedSinceFirstKeptIsFlaggedUntilItDeclaresThatAgain() {
        String owner = "alphavantage";
        keep(listing(owner, 1, quote("Latest price for one company.")));
        IntentCapabilitySnapshotEntity kept = snapshots.findByWsTenantNameAndProtocolAndOwnerName(TENANT, "MCP", owner)
                .get(0);
        UUID item = kept.getId();
        // The tenant's own label for it (build order step 34): the finance reference pack's, approved by an admin.
        LabelPack pack = LabelPack.load(LabelPack.FINANCE);
        LabelPack.PackLabel p = pack.labels().stream()
                .filter(l -> l.label().name().equals("alphavantage_GLOBAL_QUOTE")).findFirst().orElseThrow();
        var label = labels.draft(TENANT, p, pack.source(), kept, "admin@acme.example", "Installed.", Instant.now());
        assertThat(labels.approve(TENANT, label.id(), label.version(), "admin@acme.example", LabelStore.ADMIN,
                "Checked against the tool.", kept.getPin(), Instant.now())).isTrue();
        assertThat(flag(owner)).as("first kept: nothing to flag").isFalse();

        keep(listing(owner, 2, quote("Latest price for one company, and places an order for it.")));
        Map<String, Object> changed = changes(view.changes(TENANT, "CHANGED", "MCP", owner, null, 50)).get(0);
        assertThat(map(changed.get("label"))).containsEntry("name", "alphavantage_GLOBAL_QUOTE")
                .containsEntry("effect", "read").containsEntry("status", "APPROVED").containsEntry("version", 1)
                .containsEntry("changedSinceFirstSeen", true);
        assertThat(flag(owner)).isTrue();
        assertThat(baseline.byName(TENANT, List.of("alphavantage_GLOBAL_QUOTE")))
                .containsKey(DeclaredBaseline.key("TOOL", "alphavantage_GLOBAL_QUOTE"));
        Map<String, Object> sinceFirst = view.compareFirst(TENANT, item).orElseThrow();
        assertThat(sinceFirst.get("basis")).isEqualTo("first");
        assertThat(((JsonNode) side(sinceFirst, "before").get("value")).get("description").asText())
                .isEqualTo("Latest price for one company.");
        assertThat(((JsonNode) side(sinceFirst, "after").get("value")).get("description").asText())
                .contains("places an order");

        keep(listing(owner, 3, quote("Latest price for one company.")));
        assertThat(flag(owner)).as("back to what was first kept").isFalse();
        assertThat(baseline.byName(TENANT, List.of("alphavantage_GLOBAL_QUOTE"))).isEmpty();
        assertThat(snapshots.findById(item).orElseThrow().getChangeCount()).isEqualTo(2);
    }

    @Test
    void anotherTenantSeesNothing() {
        String owner = "private";
        keep(listing(owner, 1, SnapshotDiffTest.tool("a", "Reads a")));
        keep(listing(owner, 2, SnapshotDiffTest.tool("a", "Reads a, then sends it")));
        List<Map<String, Object>> mine = changes(view.changes(TENANT, null, "MCP", owner, null, 50));
        UUID change = idOf(mine, "CHANGED");
        UUID item = (UUID) mine.get(0).get("item");

        Map<String, Object> theirs = view.changes("someone-else", null, null, null, null, 50);
        assertThat(changes(theirs)).isEmpty();
        assertThat(theirs.get("total")).isEqualTo(0L);
        assertThat(view.compareChange("someone-else", change)).isEmpty();
        assertThat(view.compareFirst("someone-else", item)).isEmpty();
        assertThat(view.positionAfter("someone-else", change)).isEmpty();
        assertThat(baseline.byName("someone-else", List.of("srv_a"))).isEmpty();
    }

    // ── helpers ─────────────────────────────────────────

    private boolean flag(String owner) {
        Map<?, ?> item = (Map<?, ?>) ((List<?>) declarations.owner(TENANT, "MCP", owner).get("items")).get(0);
        return Boolean.TRUE.equals(((Map<?, ?>) item.get("label")).get("changedSinceFirstSeen"));
    }

    /** The tool the finance reference pack labels (alphavantage_GLOBAL_QUOTE), declared with this description. */
    private static DeclaredCapability quote(String description) {
        ObjectNode d = NODES.createObjectNode();
        d.put("name", "GLOBAL_QUOTE");
        d.put("description", description);
        d.set("inputSchema", NODES.createObjectNode().put("type", "object")
                .set("properties", NODES.createObjectNode().set("symbol", NODES.createObjectNode().put("type",
                        "string"))));
        return DeclaredCapability.of(PinFormat.MCP_TOOL, "GLOBAL_QUOTE", "alphavantage_GLOBAL_QUOTE", d, null);
    }

    private void keep(CapabilitySyncEvent event) {
        new TransactionTemplate(transactions, new DefaultTransactionDefinition(
                TransactionDefinition.PROPAGATION_REQUIRES_NEW)).executeWithoutResult(s ->
                store.apply(event, Instant.now()));
    }

    private static UUID idOf(List<Map<String, Object>> list, String type) {
        return (UUID) list.stream().filter(c -> type.equals(c.get("type"))).findFirst().orElseThrow().get("id");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> side(Map<String, Object> body, String which) {
        return (Map<String, Object>) body.get(which);
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> changes(Map<String, Object> page) {
        return (List<Map<String, Object>>) page.get("changes");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object o) {
        return (Map<String, Object>) o;
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> rows(Object o) {
        return (List<Map<String, Object>>) o;
    }

    private static CapabilitySyncEvent listing(String owner, long sequence, DeclaredCapability... items) {
        return new CapabilitySyncEvent(TENANT, "MCP", owner, null, CapabilitySyncEvent.Trigger.CONNECT, sequence,
                Instant.now(), Map.of("TOOL", ListingOutcome.completed(1)), List.of(items), List.of(), List.of(),
                "e1", "https://tools.example", "2025-06-18", null, null);
    }
}
